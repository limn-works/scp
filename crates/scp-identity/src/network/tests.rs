//! `NodeNetwork` over a scripted node set: the §9.6.3 acceptance clauses a
//! reader runs (rows F1 to F21), adoption across a restart (F39), a
//! tampered store (F40), `node_list`, `fallback_set` and `read_policy`.

use scp_protocol::crypto::anchored_key::FreshState;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::{Identifier, KeyCondition, NodeUrl};
use scp_kel::{RoutingKind, SourceExhaustion, node_list_routing_id, routing_id};
use scp_platform::Storage;
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::in_memory::InMemoryStorage;
use scp_protocol::context::chain::{RecordSigRequest, RecordSigRequestConfig, SigningAssignment};
use scp_protocol::context::genesis::{
    CommitmentMismatch, OperatorSet, ReaderGenesis, genesis_hash_from_commitment,
};
use scp_protocol::context::host_assignment::{
    HOST_ASSIGNMENT_LEN, HostAssignment, current_assignment,
};
use scp_protocol::context::submission::HeldGenesis;
use scp_protocol::node::{
    NodeListConfig, NodeListError, NodeListPointer, NodeListPointerConfig, NodeListRecord,
    NodeListRejection, NodeListSource, PageBlob, PageQuery, PersistedListError, ReadFailure,
    ReceivedNodeListRecord, RefreshOutcome, ShortRead, encode_key_event_frame,
};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, key_id, wrap_key_id};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::backend::IdentityBackend;

type Store = Arc<EncryptingAdapter<InMemoryStorage>>;

fn store() -> Store {
    Arc::new(EncryptingAdapter::new(
        InMemoryStorage::new(),
        Zeroizing::new([3; 32]),
    ))
}

// --- a scripted node set ---------------------------------------------------

/// The blobs each node serves, by node URL and routing id.
type Served = BTreeMap<(String, [u8; 32]), Vec<Vec<u8>>>;

/// The blobs each node serves per routing id, each node's `.well-known/scp`
/// document, and the nodes that answer nothing.
#[derive(Default)]
struct Nodes {
    served: Mutex<Served>,
    documents: Mutex<BTreeMap<String, Vec<u8>>>,
    unreachable: Mutex<Vec<String>>,
    /// The time each node takes to answer each page, on tokio's clock.
    delays: Mutex<BTreeMap<String, std::time::Duration>>,
    /// The node and routing id of every QUERY any node was sent, in order.
    queried: Mutex<Vec<(String, [u8; 32])>>,
    /// The URL of every node a QUERY was sent to, in order.
    asked: Mutex<Vec<String>>,
}

#[derive(Clone, Default)]
struct Source(Arc<Nodes>);

impl Source {
    fn serve(&self, url: &str, routing: [u8; 32], blob: Vec<u8>) {
        self.0
            .served
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((url.to_owned(), routing))
            .or_default()
            .push(blob);
    }

    fn clear(&self) {
        self.0
            .served
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn document(&self, url: &str, document: &[u8]) {
        self.0
            .documents
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(url.to_owned(), document.to_vec());
    }

    fn silence(&self, url: &str) {
        self.0
            .unreachable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.to_owned());
    }

    /// How many QUERYs any node was sent at `routing`.
    fn queries_at(&self, routing: [u8; 32]) -> usize {
        self.0
            .queried
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, queried)| *queried == routing)
            .count()
    }

    /// The URL of every node a QUERY was sent to, in the order sent.
    fn asked_urls(&self) -> Vec<String> {
        self.0
            .asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// How many QUERYs `url` was sent at `routing`.
    fn queries_to(&self, url: &str, routing: [u8; 32]) -> usize {
        self.0
            .queried
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(node, queried)| node == url && *queried == routing)
            .count()
    }

    /// How many QUERYs any node was sent.
    fn query_count(&self) -> usize {
        self.0
            .queried
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Makes `url` answer every page `delay` after it is asked.
    fn delay(&self, url: &str, delay: std::time::Duration) {
        self.0
            .delays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(url.to_owned(), delay);
    }

    fn reachable(&self, url: &NodeUrl) -> bool {
        !self
            .0
            .unreachable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|silent| silent == url.as_str())
    }
}

impl NodeListSource for Source {
    type Error = &'static str;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, &'static str>> + Send {
        self.0
            .queried
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((url.as_str().to_owned(), query.routing_id));
        self.0
            .asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.as_str().to_owned());
        let page = if self.reachable(url) {
            let served = self
                .0
                .served
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(served
                .get(&(url.as_str().to_owned(), query.routing_id))
                .map_or_default(|blobs| {
                    blobs
                        .iter()
                        .enumerate()
                        .map(|(at, blob)| PageBlob {
                            blob_id: Sha256::digest(blob).into(),
                            stored_at: u64::try_from(at).unwrap_or(u64::MAX),
                            blob: blob.clone(),
                        })
                        .filter(|blob| {
                            query
                                .after
                                .is_none_or(|after| (blob.stored_at, blob.blob_id) > after)
                        })
                        .take(2)
                        .collect()
                }))
        } else {
            Err("the node answered nothing")
        };
        let delay = self
            .0
            .delays
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(url.as_str())
            .copied();
        async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            page
        }
    }
}

impl WellKnownSource for Source {
    type FetchError = &'static str;

    fn well_known(
        &self,
        url: &NodeUrl,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, &'static str>> + Send {
        let answer = if self.reachable(url) {
            Ok(self
                .0
                .documents
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(url.as_str())
                .cloned())
        } else {
            Err("the node answered nothing")
        };
        std::future::ready(answer)
    }
}

/// These tests read nodes and publish nothing; a PUBLISH reaches no node.
impl NodePublisher for Source {
    type PublishError = &'static str;

    fn publish_retained(
        &self,
        _url: &NodeUrl,
        _routing_id: [u8; 32],
        _blob: Vec<u8>,
    ) -> impl Future<Output = Result<PublishAnswer, &'static str>> + Send {
        std::future::ready(Err("the scripted node set answers no PUBLISH"))
    }
}

const NODE: &str = "wss://n.example.com/scp/v1";
const OTHER: &str = "wss://m.example.com/scp/v1";
const LISTED_A: &str = "wss://a.example.com/scp/v1";
const LISTED_B: &str = "wss://b.example.com/scp/v1";

// --- operators, contexts and records -------------------------------------

/// One operator with two host pairs installed; its assignment names the
/// first unless a test says otherwise.
#[derive(Clone)]
struct Op {
    log: Identity,
    active: u8,
    hosts: [(u8, u8); 2],
}

fn op(seed: u8) -> TestResult<Op> {
    let hosts = [
        (seed.wrapping_add(3), seed.wrapping_add(4)),
        (seed.wrapping_add(5), seed.wrapping_add(6)),
    ];
    Ok(Op {
        log: incept(seed, seed.wrapping_add(1), seed.wrapping_add(2))?.install_hosts(&hosts)?,
        active: seed.wrapping_add(1),
        hosts,
    })
}

impl Op {
    fn id(&self) -> Identifier {
        self.log.identifier
    }
}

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

    /// The pointer at this context with `NODE` as its bootstrap node. The
    /// scripted nodes are named by host, so it skips the two address rules.
    fn pointer(&self, min_list_sequence: u64) -> TestResult<NodeListPointer> {
        Ok(NodeListPointer::with_any_address(NodeListPointerConfig {
            genesis_hash: self.genesis_hash(),
            bootstrap: vec![NodeUrl::new(NODE)?],
            min_list_sequence,
        })?)
    }

    /// `op`'s assignment of host pair `host` at its head and `assign_seq`.
    fn assignment(&self, op: &Op, host: usize, assign_seq: u64) -> TestResult<HostAssignment> {
        let (key_seed, wrap_seed) = op.hosts[host];
        let mut assignment = HostAssignment {
            operator: op.id(),
            assign_seq,
            host_key_id: key_id(key_seed)?,
            host_wrap_key_id: wrap_key_id(wrap_seed)?,
            key_state_head: op.log.head,
            // The all-zero field carries no signature; the line below
            // replaces it, because the preimage leaves the field out.
            signature: ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES])?,
        };
        // `#active` signs the whole assignment preimage (§9.5).
        assignment.signature = ScpSignature::from_composite(&key(op.active)?.sign(
            &assignment.signed_preimage(&self.genesis_hash()),
            SignatureContext::Active,
        )?)?;
        Ok(assignment)
    }

    fn unsigned(
        &self,
        sequence: u64,
        urls: &[&str],
        assignments: Vec<HostAssignment>,
    ) -> TestResult<NodeListRecord> {
        Ok(NodeListRecord::new(NodeListConfig {
            operator_set: self.set,
            rest_digest: self.rest,
            sequence,
            assignments,
            urls: urls
                .iter()
                .map(|url| NodeUrl::new(url))
                .collect::<Result<_, _>>()?,
        })?)
    }

    /// The record at `sequence` naming `urls`, carrying each signer's
    /// assignment of its first host pair, signed through `RecordSigRequest`
    /// by each signer under that assignment.
    fn record(&self, sequence: u64, urls: &[&str], signers: &[&Op]) -> TestResult<Vec<u8>> {
        let assignments = signers
            .iter()
            .map(|op| self.assignment(op, 0, 0))
            .collect::<TestResult<Vec<_>>>()?;
        self.signed(sequence, urls, &assignments, signers)
    }

    /// The record over `assignments`, each of `signers` signing under the
    /// assignment the record carries for it.
    fn signed(
        &self,
        sequence: u64,
        urls: &[&str],
        assignments: &[HostAssignment],
        signers: &[&Op],
    ) -> TestResult<Vec<u8>> {
        let mut record = self.unsigned(sequence, urls, assignments.to_vec())?;
        let held = HeldGenesis::for_testing(self.genesis_hash());
        let mut signers = signers.to_vec();
        signers.sort_by_key(|op| op.id());
        let mut sigs = Vec::new();
        for signer in signers {
            let state = signer.log.resolved()?;
            let carried = assignments
                .iter()
                .find(|assignment| assignment.operator == signer.id())
                .ok_or("no carried assignment")?;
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
            let mut host = None;
            for (seed, _) in &signer.hosts {
                if key_id(*seed)? == carried.host_key_id {
                    host = Some(*seed);
                }
            }
            let host = host.ok_or("the assignment names no host pair of the signer")?;
            // The host key signs the whole `signer_digest` preimage (§9.5).
            let signature = ScpSignature::from_composite(
                &key(host)?.sign(&request.signed_preimage(), SignatureContext::Host)?,
            )?;
            sigs.push(request.signed(signature)?);
        }
        for sig in sigs {
            record.push_signature(sig)?;
        }
        Ok(record.encode_frame())
    }
}

/// `operator ‖ host_key_id ‖ key_state_head ‖ signature field`, the host
/// key's composite signature over the whole `signer_digest` preimage for
/// `node_list_digest` under `SCP-HOST-SIGNATURE-V1`, written by hand
/// (`05-contexts.md` §5.16.5 "Record signature"; §9.5).
fn raw_sig(
    digest: &[u8; 32],
    operator: &Identifier,
    host_seed: u8,
    head: &[u8; 32],
) -> TestResult<Vec<u8>> {
    let host_key_id = key_id(host_seed)?;
    let mut preimage = b"SCP-CONTEXT-RECORD-SIG-V1:".to_vec();
    preimage.extend_from_slice(digest);
    preimage.extend_from_slice(operator.as_bytes());
    preimage.extend_from_slice(&host_key_id);
    preimage.extend_from_slice(head);
    let signature =
        ScpSignature::from_composite(&key(host_seed)?.sign(&preimage, SignatureContext::Host)?)?;
    let mut sig = operator.as_bytes().to_vec();
    sig.extend_from_slice(&host_key_id);
    sig.extend_from_slice(head);
    sig.extend_from_slice(signature.as_bytes());
    Ok(sig)
}

/// `record`'s frame with its `BE32(0)` signature count replaced by `sigs`,
/// sorted.
fn with_sigs(record: &NodeListRecord, mut sigs: Vec<Vec<u8>>) -> TestResult<Vec<u8>> {
    let mut frame = record.encode_frame();
    frame.truncate(frame.len() - 4);
    sigs.sort();
    frame.extend_from_slice(&u32::try_from(sigs.len())?.to_be_bytes());
    for sig in sigs {
        frame.extend_from_slice(&sig);
    }
    Ok(frame)
}

/// Serves each operator's whole log at `url`.
fn serve_logs(source: &Source, url: &str, ops: &[&Op]) -> TestResult {
    for op in ops {
        let units: Vec<&[u8]> = op.log.units().iter().map(Vec::as_slice).collect();
        source.serve(
            url,
            routing_id(RoutingKind::KeyEvents, &op.id()),
            encode_key_event_frame(&op.id(), 0, &units)?,
        );
    }
    Ok(())
}

/// Serves `frame` at `ctx`'s `scp:nls:` routing id on `url`.
fn serve_frame(source: &Source, url: &str, ctx: &Ctx, frame: Vec<u8>) {
    source.serve(url, node_list_routing_id(&ctx.genesis_hash()), frame);
}

/// The held list of `net`; every network these tests build with a pointer
/// carries one.
/// The error is a `&str`, so a fetch held across an await stays `Send`.
fn fetch<S, C>(net: &NodeNetwork<S, C>) -> Result<NodeListFetch<'_, S, C>, &'static str> {
    net.node_list_fetch()
        .ok_or("the network carries no pointer")
}

/// A network over `source` and `store` for `ctx`'s pointer at
/// `min_list_sequence`.
async fn network(
    source: &Source,
    store: &Store,
    ctx: &Ctx,
    min_list_sequence: u64,
) -> TestResult<NodeNetwork<Store, Source>> {
    let pointer = ctx.pointer(min_list_sequence)?;
    Ok(NodeNetwork::with_pointer(Arc::clone(store), source.clone(), pointer).await?)
}

/// One refresh over `frame` served on `NODE` beside every operator's log,
/// for a fresh network: its outcome and the refusals it gave.
async fn refresh_one(
    ctx: &Ctx,
    ops: &[&Op],
    frame: Vec<u8>,
) -> TestResult<(RefreshOutcome, Vec<NodeListRejection>)> {
    let source = Source::default();
    serve_logs(&source, NODE, ops)?;
    serve_frame(&source, NODE, ctx, frame);
    let net = network(&source, &store(), ctx, 1).await?;
    let report = fetch(&net)?.refresh_node_list().await?;
    Ok((
        report.outcome,
        report
            .rejected
            .into_iter()
            .map(|(_, rejection)| rejection)
            .collect(),
    ))
}

async fn refused_with(
    ctx: &Ctx,
    ops: &[&Op],
    frame: Vec<u8>,
) -> TestResult<Vec<NodeListRejection>> {
    let (outcome, rejected) = refresh_one(ctx, ops, frame).await?;
    assert_eq!(outcome, RefreshOutcome::NoneAccepted { dropped: None });
    Ok(rejected)
}

/// Byte offsets of a one-operator record's frame: the 33-byte prefix, then
/// `BE32(threshold) ‖ BE32(n) ‖ n × operator ‖ leaf`.
const AT_GENESIS_HASH: usize = 1;
const AT_THRESHOLD: usize = 33;
const AT_COUNT: usize = 37;
const AT_FIRST_OPERATOR: usize = 41;

const fn at_leaf(n: usize) -> usize {
    AT_FIRST_OPERATOR + 32 * n
}

const fn at_assignments(n: usize) -> usize {
    at_leaf(n) + 32 + 32 + 8 + 4
}

// --- the trait and node_list ----------------------------------------------

fn implements_backend<B: IdentityBackend>(_: &B) {}

/// Criterion 1: `NodeNetwork` is the trait's implementor.
#[tokio::test]
async fn node_network_implements_identity_backend() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let net = network(&Source::default(), &store(), &ctx, 1).await?;
    implements_backend(&net);
    Ok(())
}

/// Criterion 10: a network that adopted nothing holds no list.
#[tokio::test]
async fn node_list_none_before_adoption() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let net = network(&Source::default(), &store(), &ctx, 1).await?;
    assert!(net.node_list().is_none());
    let report = fetch(&net)?.refresh_node_list().await?;
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: None }
    );
    assert!(net.node_list().is_none());
    Ok(())
}

/// Criterion 10: after a refresh adopts a record, `node_list` returns it.
#[tokio::test]
async fn node_list_after_adoption() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    let frame = ctx.record(1, &[LISTED_A, LISTED_B], &[&a])?;
    serve_frame(&source, NODE, &ctx, frame.clone());
    let net = network(&source, &store(), &ctx, 1).await?;
    let report = fetch(&net)?.refresh_node_list().await?;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    let list = net.node_list().ok_or("no list")?;
    assert_eq!(list.record().encode_frame(), frame);
    assert_eq!(
        list.urls(),
        &[NodeUrl::new(LISTED_A)?, NodeUrl::new(LISTED_B)?]
    );
    Ok(())
}

// --- fallback_set -----------------------------------------------------------

/// The production constructor holds exactly the build's pointer: the
/// fetch view exists precisely when `release_pointer()` gives one, and
/// carries that pointer (`03-identity.md` §3.10.10 "Construction").
///
/// Mutant: `new` passes `None` whatever the constant holds.
#[tokio::test]
async fn new_holds_the_release_pointer() -> TestResult {
    let net = NodeNetwork::new(store(), Source::default()).await?;
    let held = net.node_list_fetch().map(|fetch| fetch.pointer().clone());
    assert_eq!(held, release_pointer()?);
    Ok(())
}

/// A build with no pointer has no fetch view, sends no QUERY while it is
/// built, holds no list, and a restart over the same store holds none
/// either (`09-security-model.md` §9.6.4). The store holds a list a network
/// under a test pointer adopted, and the source would answer, so a reader
/// that read the store or sent a query would fail this test.
///
/// Mutant: `from_release` loads a pointer's state for `None`, or queries
/// the source while it is built.
#[tokio::test]
async fn absent_pointer_fetches_nothing() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(
        &source,
        NODE,
        &ctx,
        ctx.record(1, &[LISTED_A, LISTED_B], &[&a])?,
    );
    let store = store();
    let pointed = network(&source, &store, &ctx, 1).await?;
    fetch(&pointed)?.refresh_node_list().await?;
    if pointed.node_list().is_none() {
        return Err("the network under the test pointer adopted no list".into());
    }
    drop(pointed);
    let asked = source.query_count();
    assert!(asked > 0);
    let net = NodeNetwork::from_release(Arc::clone(&store), source.clone(), None).await?;
    assert!(net.node_list_fetch().is_none());
    assert!(net.node_list().is_none());
    assert_eq!(source.query_count(), asked);
    let restarted = NodeNetwork::from_release(Arc::clone(&store), source.clone(), None).await?;
    assert!(restarted.node_list_fetch().is_none());
    assert!(restarted.node_list().is_none());
    assert_eq!(source.query_count(), asked);
    Ok(())
}

async fn adopted_list(urls: &[&str]) -> TestResult<AcceptedNodeList> {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, ctx.record(1, urls, &[&a])?);
    let net = network(&source, &store(), &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    Ok(net.node_list().ok_or("no list")?)
}

/// A service record of operator `0x10` naming `urls` as its `SCPNode`
/// entries, signed by its `#active` key and verified under its state.
fn service_record(urls: &[&str]) -> TestResult<scp_protocol::node::VerifiedServiceRecord> {
    use scp_protocol::node::{
        SCP_NODE_TYPE, ServiceEntry, ServiceRecord, decode_service_record_frame,
        encode_service_record, encode_service_record_frame,
    };
    let a = op(0x10)?;
    let record = ServiceRecord {
        identifier: a.id(),
        sequence: 1,
        entries: urls
            .iter()
            .enumerate()
            .map(|(at, url)| ServiceEntry {
                id: format!("#node-{at}"),
                entry_type: SCP_NODE_TYPE.to_owned(),
                service_endpoint: (*url).to_owned(),
            })
            .collect(),
    };
    let encoded = encode_service_record(&record)?;
    let signature = ScpSignature::from_composite(&key(a.active)?.sign(
        encoded.signed_preimage().as_bytes(),
        SignatureContext::Active,
    )?)?;
    let signed = encode_service_record_frame(encoded, &signature, &a.log.retained()?)?;
    Ok(decode_service_record_frame(signed.frame())?.verify(&a.log.resolved()?)?)
}

/// Criterion 10: the fallback set leaves out the URLs the record names.
#[tokio::test]
async fn fallback_set_excludes_record_urls() -> TestResult {
    let list = adopted_list(&[LISTED_A, LISTED_B]).await?;
    let record = service_record(&[LISTED_A])?;
    assert_eq!(
        fallback_set(&list, Some(&record)),
        vec![NodeUrl::new(LISTED_B)?]
    );
    Ok(())
}

/// Criterion 10: with no record, the fallback set is the whole list.
#[tokio::test]
async fn fallback_set_whole_list_when_record_absent() -> TestResult {
    let list = adopted_list(&[LISTED_A, LISTED_B]).await?;
    assert_eq!(
        fallback_set(&list, None),
        vec![NodeUrl::new(LISTED_A)?, NodeUrl::new(LISTED_B)?]
    );
    Ok(())
}

/// Criterion 10: where the record names every listed URL, the fallback set
/// is the whole list.
#[tokio::test]
async fn fallback_set_whole_list_when_exclusion_empties_it() -> TestResult {
    let list = adopted_list(&[LISTED_A, LISTED_B]).await?;
    let record = service_record(&[LISTED_B, LISTED_A])?;
    assert_eq!(
        fallback_set(&list, Some(&record)),
        vec![NodeUrl::new(LISTED_A)?, NodeUrl::new(LISTED_B)?]
    );
    Ok(())
}

// --- read_policy ----------------------------------------------------------

/// Criterion 10, §18.3.3: a document with no `node_config`, no document,
/// and an undecodable document each declare no policy.
#[tokio::test]
async fn read_policy_none_without_node_config() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    source.document(NODE, br#"{"name":"n"}"#);
    source.document(OTHER, br#"{"node_config":{"max_blob_size":"big"}}"#);
    let net = network(&source, &store(), &ctx, 1).await?;
    assert_eq!(net.read_policy(&NodeUrl::new(NODE)?).await?, None);
    assert_eq!(net.read_policy(&NodeUrl::new(OTHER)?).await?, None);
    assert_eq!(net.read_policy(&NodeUrl::new(LISTED_A)?).await?, None);
    Ok(())
}

/// Criterion 10: `read_policy` reads `max_blob_size` and
/// `rate_limit_publish` from `node_config`; a term the node leaves out is
/// absent.
#[tokio::test]
async fn read_policy_reads_max_blob_size() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    source.document(
        NODE,
        br#"{"node_config":{"max_blob_size":65536,"rate_limit_subscribe":100}}"#,
    );
    source.document(
        OTHER,
        br#"{"node_config":{"max_blob_size":1024,"rate_limit_publish":0}}"#,
    );
    let net = network(&source, &store(), &ctx, 1).await?;
    assert_eq!(
        net.read_policy(&NodeUrl::new(NODE)?).await?,
        Some(DeclaredWritePolicy {
            max_blob_size: Some(65_536),
            rate_limit_publish: None
        })
    );
    assert_eq!(
        net.read_policy(&NodeUrl::new(OTHER)?).await?,
        Some(DeclaredWritePolicy {
            max_blob_size: Some(1024),
            rate_limit_publish: Some(0)
        })
    );
    Ok(())
}

/// A node that answers nothing is `NodeUnreachable`, not an absent policy.
#[tokio::test]
async fn read_policy_unreachable_node_is_an_error() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    source.document(NODE, br#"{"node_config":{"max_blob_size":1}}"#);
    source.silence(NODE);
    let net = network(&source, &store(), &ctx, 1).await?;
    assert_eq!(
        net.read_policy(&NodeUrl::new(NODE)?).await,
        Err(IdentityError::NodeUnreachable)
    );
    Ok(())
}

// --- step 1 ---------------------------------------------------------------

/// F1: a record of another context, served at the pointer's routing id.
#[tokio::test]
async fn step1_pointer_mismatch_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let other = Ctx::with_rest(1, &[&a], [0x5e; 32])?;
    let frame = other.record(1, &[LISTED_A], &[&a])?;
    assert_eq!(
        refused_with(&ctx, &[&a], frame).await?,
        vec![NodeListRejection::Commitment(CommitmentMismatch)]
    );
    Ok(())
}

/// F2: a record whose own `genesis_hash` field differs from what its set
/// and remainder recompute.
#[tokio::test]
async fn step1_record_field_mismatch_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    frame[AT_GENESIS_HASH] ^= 1;
    assert_eq!(
        refused_with(&ctx, &[&a], frame).await?,
        vec![NodeListRejection::Decode(NodeListError::GenesisMismatch(
            CommitmentMismatch
        ))]
    );
    Ok(())
}

/// Whether every refusal is an operator-set decode refusal.
fn operator_set_refused(rejected: &[NodeListRejection]) -> bool {
    !rejected.is_empty()
        && rejected.iter().all(|rejection| {
            matches!(
                rejection,
                NodeListRejection::Decode(NodeListError::OperatorSet(_))
            )
        })
}

/// F3: an operator count of 0.
#[tokio::test]
async fn step1_n_zero_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    frame[AT_COUNT..AT_COUNT + 4].copy_from_slice(&0u32.to_be_bytes());
    assert!(operator_set_refused(
        &refused_with(&ctx, &[&a], frame).await?
    ));
    Ok(())
}

/// F3: an operator count of 17.
#[tokio::test]
async fn step1_n_seventeen_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    frame[AT_COUNT..AT_COUNT + 4].copy_from_slice(&17u32.to_be_bytes());
    assert!(operator_set_refused(
        &refused_with(&ctx, &[&a], frame).await?
    ));
    Ok(())
}

/// A two-operator record over `a` and `b` whose operator bytes `edit`
/// rewrites: the sorted ids sit at the first two operator slots.
async fn two_operator_set_edit(
    edit: impl FnOnce(&mut Vec<u8>, [u8; 32], [u8; 32]),
) -> TestResult<Vec<NodeListRejection>> {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a, &b])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    let mut ids = [*a.id().as_bytes(), *b.id().as_bytes()];
    ids.sort_unstable();
    edit(&mut frame, ids[0], ids[1]);
    refused_with(&ctx, &[&a, &b], frame).await
}

/// F4: a repeated operator.
#[tokio::test]
async fn step1_repeated_operator_refused() -> TestResult {
    let rejected = two_operator_set_edit(|frame, low, _| {
        frame[AT_FIRST_OPERATOR + 32..AT_FIRST_OPERATOR + 64].copy_from_slice(&low);
    })
    .await?;
    assert!(operator_set_refused(&rejected));
    Ok(())
}

/// F4: unsorted operators.
#[tokio::test]
async fn step1_unsorted_operators_refused() -> TestResult {
    let rejected = two_operator_set_edit(|frame, low, high| {
        frame[AT_FIRST_OPERATOR..AT_FIRST_OPERATOR + 32].copy_from_slice(&high);
        frame[AT_FIRST_OPERATOR + 32..AT_FIRST_OPERATOR + 64].copy_from_slice(&low);
    })
    .await?;
    assert!(operator_set_refused(&rejected));
    Ok(())
}

/// F5: a threshold of 0.
#[tokio::test]
async fn step1_threshold_zero_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    frame[AT_THRESHOLD..AT_THRESHOLD + 4].copy_from_slice(&0u32.to_be_bytes());
    assert!(operator_set_refused(
        &refused_with(&ctx, &[&a], frame).await?
    ));
    Ok(())
}

/// F5: a threshold of `n` + 1.
#[tokio::test]
async fn step1_threshold_above_n_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    frame[AT_THRESHOLD..AT_THRESHOLD + 4].copy_from_slice(&2u32.to_be_bytes());
    assert!(operator_set_refused(
        &refused_with(&ctx, &[&a], frame).await?
    ));
    Ok(())
}

/// F6: a `leaf_operator` outside the set.
#[tokio::test]
async fn step1_leaf_operator_outside_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    frame[at_leaf(1)] ^= 1;
    assert!(operator_set_refused(
        &refused_with(&ctx, &[&a], frame).await?
    ));
    Ok(())
}

// --- step 2 ---------------------------------------------------------------

/// F7: an assignment naming an operator the set does not list.
#[tokio::test]
async fn step2_assignment_outside_set_refused() -> TestResult {
    let (a, outside) = (op(0x10)?, op(0x50)?);
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    let at = at_assignments(1);
    frame[at..at + 32].copy_from_slice(outside.id().as_bytes());
    assert_eq!(
        refused_with(&ctx, &[&a], frame).await?,
        vec![NodeListRejection::Decode(NodeListError::OperatorNotInSet)]
    );
    Ok(())
}

/// F8: two assignments of one operator.
#[tokio::test]
async fn step2_two_assignments_one_operator_refused() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a, &b])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a, &b])?;
    let first = at_assignments(2);
    let first_operator: [u8; 32] = frame[first..first + 32].try_into()?;
    let second = first + HOST_ASSIGNMENT_LEN;
    frame[second..second + 32].copy_from_slice(&first_operator);
    assert_eq!(
        refused_with(&ctx, &[&a, &b], frame).await?,
        vec![NodeListRejection::Decode(
            NodeListError::DuplicateAssignmentOperator
        )]
    );
    Ok(())
}

/// F9: threshold 2 of 3 and one valid record signature.
#[tokio::test]
async fn step2_below_threshold_refused() -> TestResult {
    let (a, b, c) = (op(0x10)?, op(0x30)?, op(0x50)?);
    let ctx = Ctx::new(2, &[&a, &b, &c])?;
    let frame = ctx.signed(
        1,
        &[LISTED_A],
        &[ctx.assignment(&a, 0, 0)?, ctx.assignment(&b, 0, 0)?],
        &[&a],
    )?;
    assert_eq!(
        refused_with(&ctx, &[&a, &b, &c], frame).await?,
        vec![NodeListRejection::BelowThreshold {
            counted: 1,
            threshold: 2
        }]
    );
    Ok(())
}

/// F10: two record signatures, the second by an operator whose host key is
/// not the one its assignment names, count as one operator; and one
/// operator's signature carried twice is refused before it counts twice.
///
/// Mutant (run, then restored): the decoder admits a repeated signer, so
/// the operator is counted twice and the second frame is adopted.
#[tokio::test]
async fn step2_signatures_count_distinct_operators() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(2, &[&a, &b])?;
    let record = ctx.unsigned(
        1,
        &[LISTED_A],
        vec![ctx.assignment(&a, 0, 0)?, ctx.assignment(&b, 0, 0)?],
    )?;
    let digest = record.node_list_digest();
    let frame = with_sigs(
        &record,
        vec![
            raw_sig(&digest, &a.id(), a.hosts[0].0, &a.log.head)?,
            raw_sig(&digest, &b.id(), b.hosts[1].0, &b.log.head)?,
        ],
    )?;
    assert_eq!(
        refused_with(&ctx, &[&a, &b], frame).await?,
        vec![NodeListRejection::BelowThreshold {
            counted: 1,
            threshold: 2
        }]
    );
    let once = raw_sig(&digest, &a.id(), a.hosts[0].0, &a.log.head)?;
    let twice = with_sigs(&record, vec![once.clone(), once])?;
    assert_eq!(
        refused_with(&ctx, &[&a, &b], twice).await?,
        vec![NodeListRejection::Decode(
            NodeListError::DuplicateSignatureOperator
        )]
    );
    Ok(())
}

/// F11: a record signature under a host key no carried assignment names
/// does not count.
#[tokio::test]
async fn step2_sig_under_unnamed_host_key_not_counted() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let record = ctx.unsigned(1, &[LISTED_A], vec![ctx.assignment(&a, 0, 0)?])?;
    let digest = record.node_list_digest();
    let frame = with_sigs(
        &record,
        vec![raw_sig(&digest, &a.id(), a.hosts[1].0, &a.log.head)?],
    )?;
    assert_eq!(
        refused_with(&ctx, &[&a], frame).await?,
        vec![NodeListRejection::BelowThreshold {
            counted: 0,
            threshold: 1
        }]
    );
    Ok(())
}

/// F12: a record signature whose host key the operator's settled log lists
/// `Retired` does not count.
#[tokio::test]
async fn step2_sig_under_retired_host_key_not_counted() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let frame = ctx.record(1, &[LISTED_A], &[&a])?;
    let retired = Op {
        log: a
            .log
            .clone()
            .drop_host(a.hosts[0].0, KeyCondition::Retired)?,
        ..a.clone()
    };
    assert_eq!(
        refused_with(&ctx, &[&retired], frame).await?,
        vec![NodeListRejection::BelowThreshold {
            counted: 0,
            threshold: 1
        }]
    );
    Ok(())
}

/// F17: a record signed by a threshold of identities outside the genesis
/// set, every signature valid, is refused.
#[tokio::test]
async fn record_signed_by_outside_operators_refused() -> TestResult {
    let (a, b, x, y) = (op(0x10)?, op(0x30)?, op(0x50)?, op(0x70)?);
    let ctx = Ctx::new(2, &[&a, &b])?;
    let record = ctx.unsigned(1, &[LISTED_A], Vec::new())?;
    let digest = record.node_list_digest();
    let frame = with_sigs(
        &record,
        vec![
            raw_sig(&digest, &x.id(), x.hosts[0].0, &x.log.head)?,
            raw_sig(&digest, &y.id(), y.hosts[0].0, &y.log.head)?,
        ],
    )?;
    let rejected = refused_with(&ctx, &[&a, &b, &x, &y], frame).await?;
    assert_eq!(rejected.len(), 1);
    Ok(())
}

/// F18: the operator signs assignment A2 above A1; the reader accepted a
/// record carrying A2; a node serves a record at sequence 2^64 − 1 carrying
/// A1, which is refused whatever its sequence.
///
/// Mutant (run, then restored): the current-assignment check of step 2
/// skipped, so the record at 2^64 − 1 is adopted.
#[tokio::test]
async fn superseded_assignment_refused_whatever_sequence() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    let a2 = ctx.assignment(&a, 1, 1)?;
    serve_frame(
        &source,
        NODE,
        &ctx,
        ctx.signed(1, &[LISTED_A], &[a2], &[&a])?,
    );
    let net = network(&source, &store(), &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    let a1 = ctx.assignment(&a, 0, 0)?;
    serve_frame(
        &source,
        NODE,
        &ctx,
        ctx.signed(u64::MAX, &[LISTED_B], &[a1], &[&a])?,
    );
    let report = fetch(&net)?.refresh_node_list().await?;
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);
    assert!(
        report.rejected.iter().any(|(_, rejection)| *rejection
            == NodeListRejection::NotCurrentAssignment { operator: a.id() })
    );
    assert_eq!(net.node_list().map(|list| list.sequence()), Some(1));
    Ok(())
}

// --- step 3 ---------------------------------------------------------------

/// F13: a URL not in its canonical form.
#[tokio::test]
async fn step3_url_not_canonical_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    let at = frame
        .windows(LISTED_A.len())
        .position(|window| window == LISTED_A.as_bytes())
        .ok_or("no URL bytes")?;
    frame[at + 6] = b'A';
    assert_eq!(
        refused_with(&ctx, &[&a], frame).await?,
        vec![NodeListRejection::Decode(NodeListError::UrlNotCanonical)]
    );
    Ok(())
}

/// F13: URLs not strictly ascending.
#[tokio::test]
async fn step3_url_order_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A, LISTED_B], &[&a])?;
    let find = |frame: &[u8], url: &str| {
        frame
            .windows(url.len())
            .position(|window| window == url.as_bytes())
            .ok_or("no URL bytes")
    };
    let (first, second) = (find(&frame, LISTED_A)?, find(&frame, LISTED_B)?);
    frame[first + 6] = b'b';
    frame[second + 6] = b'a';
    assert_eq!(
        refused_with(&ctx, &[&a], frame).await?,
        vec![NodeListRejection::Decode(NodeListError::UrlOrder)]
    );
    Ok(())
}

/// F16: one byte after the last record signature.
#[tokio::test]
async fn record_with_trailing_byte_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let mut frame = ctx.record(1, &[LISTED_A], &[&a])?;
    frame.push(0);
    assert_eq!(
        refused_with(&ctx, &[&a], frame).await?,
        vec![NodeListRejection::Decode(NodeListError::TrailingBytes(1))]
    );
    Ok(())
}

/// F14: a record below the persisted floor.
#[tokio::test]
async fn step3_below_floor_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, ctx.record(3, &[LISTED_A], &[&a])?);
    let net = network(&source, &store(), &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    serve_frame(&source, NODE, &ctx, ctx.record(2, &[LISTED_B], &[&a])?);
    let report = fetch(&net)?.refresh_node_list().await?;
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);
    assert!(report.rejected.iter().any(|(_, rejection)| *rejection
        == NodeListRejection::BelowFloor {
            sequence: 2,
            floor: 3
        }));
    Ok(())
}

/// F15: a record below `min_list_sequence`.
#[tokio::test]
async fn step3_below_release_floor_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, ctx.record(4, &[LISTED_A], &[&a])?);
    let net = network(&source, &store(), &ctx, 5).await?;
    let report = fetch(&net)?.refresh_node_list().await?;
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: None }
    );
    assert_eq!(
        report.rejected,
        vec![(
            Some(NodeUrl::new(NODE)?),
            NodeListRejection::BelowReleaseFloor {
                sequence: 4,
                min_list_sequence: 5
            }
        )]
    );
    Ok(())
}

/// F19: the adopted record at sequence 9 is signed under host key K; the
/// operator's log drops K; the nodes also serve sequence 5 under the new
/// key. The refresh drops 9 and its floor and adopts 5.
///
/// Mutant (run, then restored): the floor of the dropped record kept, so 5
/// is refused and no list is held.
#[tokio::test]
async fn dropped_host_key_unbinds_floor() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    let nine = ctx.record(9, &[LISTED_A], &[&a])?;
    serve_frame(&source, NODE, &ctx, nine.clone());
    let net = network(&source, &store(), &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    let new_host = (0x1D, 0x1E);
    let rotated = Op {
        log: a
            .log
            .clone()
            .rotate_host(a.hosts[0].0, new_host.0, new_host.1)?,
        hosts: [new_host, a.hosts[1]],
        ..a.clone()
    };
    source.clear();
    serve_logs(&source, NODE, &[&rotated])?;
    serve_frame(&source, NODE, &ctx, nine);
    serve_frame(
        &source,
        NODE,
        &ctx,
        ctx.record(5, &[LISTED_B], &[&rotated])?,
    );
    let report = fetch(&net)?.refresh_node_list().await?;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 5,
            dropped: Some(9)
        }
    );
    assert_eq!(net.node_list().map(|list| list.sequence()), Some(5));
    Ok(())
}

/// Two passing records of `a` at sequence 1, lower digest first.
fn two_at_one_sequence(ctx: &Ctx, a: &Op) -> TestResult<(Vec<u8>, Vec<u8>)> {
    let one = ctx.record(1, &[LISTED_A], &[a])?;
    let two = ctx.record(1, &[LISTED_B], &[a])?;
    let digest = |frame: &[u8]| -> TestResult<[u8; 32]> {
        Ok(ReceivedNodeListRecord::decode_frame(frame)?.node_list_digest())
    };
    Ok(if digest(&one)? < digest(&two)? {
        (one, two)
    } else {
        (two, one)
    })
}

/// F20: the reader receives the higher digest, then the lower, and ends on
/// the lower.
///
/// Mutant (run, then restored): the first-received record preferred at one
/// sequence, so the reader stays on the higher digest.
#[tokio::test]
async fn equal_sequence_lower_digest_wins_late() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let (low, high) = two_at_one_sequence(&ctx, &a)?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, high);
    let net = network(&source, &store(), &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    serve_frame(&source, NODE, &ctx, low.clone());
    fetch(&net)?.refresh_node_list().await?;
    assert_eq!(
        net.node_list().map(|list| list.record().encode_frame()),
        Some(low)
    );
    Ok(())
}

/// F21: the same two records in one refresh; the reader ends on the lower.
#[tokio::test]
async fn equal_sequence_lower_digest_wins_together() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let (low, high) = two_at_one_sequence(&ctx, &a)?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, high);
    serve_frame(&source, NODE, &ctx, low.clone());
    let net = network(&source, &store(), &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    assert_eq!(
        net.node_list().map(|list| list.record().encode_frame()),
        Some(low)
    );
    Ok(())
}

// --- persistence ----------------------------------------------------------

/// F39: a network rebuilt over the same store holds the adopted record, its
/// floor and the operator heads before any fetch.
#[tokio::test]
async fn adoption_survives_restart() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, ctx.record(2, &[LISTED_A], &[&a])?);
    let store = store();
    let net = network(&source, &store, &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    let held = fetch(&net)?.held();
    let silent = Source::default();
    silent.silence(NODE);
    let rebuilt = network(&silent, &store, &ctx, 1).await?;
    assert_eq!(fetch(&rebuilt)?.held(), held);
    assert_eq!(rebuilt.node_list(), net.node_list());
    assert!(fetch(&rebuilt)?.load_refusal().is_none());
    let floor = fetch(&rebuilt)?
        .held()
        .operators()
        .get(&a.id())
        .map(|floor| floor.head);
    assert_eq!(floor, Some(a.log.head));
    Ok(())
}

/// A release that raises `min_list_sequence` past the persisted record
/// drops that record alone when the network is rebuilt: every operator
/// floor stays, and [`NodeNetwork::dropped_record`] names why
/// (`09-security-model.md` §9.6.3 step 3).
///
/// Mutant (run, then restored): `with_pointer` drops `decoded.dropped`, so
/// the network reports no reason.
#[tokio::test]
async fn raised_release_floor_drops_the_record_and_keeps_the_floors() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, ctx.record(2, &[LISTED_A], &[&a])?);
    let store = store();
    let net = network(&source, &store, &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    let floors = fetch(&net)?.held().operators().clone();
    assert!(!floors.is_empty());
    let rebuilt = network(&source, &store, &ctx, 3).await?;
    assert!(rebuilt.node_list().is_none());
    assert_eq!(fetch(&rebuilt)?.held().operators(), &floors);
    assert!(fetch(&rebuilt)?.load_refusal().is_none());
    assert_eq!(
        fetch(&rebuilt)?.dropped_record(),
        Some(&NodeListRejection::BelowReleaseFloor {
            sequence: 2,
            min_list_sequence: 3
        })
    );
    Ok(())
}

/// F40: persisted bytes altered: the load refuses them and holds no list,
/// and the next refresh adopts again.
#[tokio::test]
async fn tampered_persisted_list_refused() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_frame(&source, NODE, &ctx, ctx.record(2, &[LISTED_A], &[&a])?);
    let store = store();
    let net = network(&source, &store, &ctx, 1).await?;
    fetch(&net)?.refresh_node_list().await?;
    let key = list::state_key(&ctx.genesis_hash());
    let mut bytes = store.retrieve(&key).await?.ok_or("nothing persisted")?;
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    bytes.push(0);
    store.store(&key, &bytes).await?;
    let rebuilt = network(&source, &store, &ctx, 1).await?;
    assert!(rebuilt.node_list().is_none());
    assert_eq!(
        fetch(&rebuilt)?.load_refusal(),
        Some(&PersistedListError::TrailingBytes(1))
    );
    let report = fetch(&rebuilt)?.refresh_node_list().await?;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 2,
            dropped: None
        }
    );
    Ok(())
}

/// A source that answers nothing is reported unexhausted with its error.
#[tokio::test]
async fn refresh_reports_an_unreachable_source() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    source.silence(NODE);
    let net = network(&source, &store(), &ctx, 1).await?;
    let report = fetch(&net)?.refresh_node_list().await?;
    assert_eq!(
        report.unexhausted,
        vec![ShortRead {
            url: NodeUrl::new(NODE)?,
            routing_id: node_list_routing_id(&ctx.genesis_hash()),
            exhaustion: SourceExhaustion::Failed,
            failure: Some(ReadFailure::Port("the node answered nothing")),
        }]
    );
    Ok(())
}

/// §9.18.17: a source that never answers a page is dropped at the page
/// deadline, counted from the send, with `PageDeadline`; the refresh ends
/// there, and the next refresh runs and is bounded the same way.
///
/// Mutant: the reader awaits the page with no deadline, so the refresh
/// waits out the source's hour.
#[tokio::test(start_paused = true)]
async fn a_source_silent_past_the_page_deadline_is_dropped() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    source.delay(NODE, std::time::Duration::from_secs(3600));
    let net = network(&source, &store(), &ctx, 1).await?;
    for _ in 0..2 {
        let started = tokio::time::Instant::now();
        let report = fetch(&net)?.refresh_node_list().await?;
        let took = started.elapsed();
        assert!(took >= scp_protocol::node::PAGE_DEADLINE, "{took:?}");
        assert!(took < scp_protocol::node::PAGE_DEADLINE * 2, "{took:?}");
        assert!(
            report
                .unexhausted
                .iter()
                .any(|read| read.url.as_str() == NODE
                    && read.exhaustion == SourceExhaustion::Failed
                    && read.failure == Some(ReadFailure::PageDeadline))
        );
    }
    Ok(())
}

/// §9.7.4.2 R9, §9.18.17: a source that answers every page 29 seconds
/// after it is asked, inside the page deadline, is dropped at the walk
/// deadline: its walk ends unexhausted with `WalkDeadline`, and the
/// refresh ends within `SOURCE_WALK_DEADLINE_SECS` of its first query.
///
/// Mutant: the run gives every page the whole page deadline, so the walk
/// reads all its pages and ends exhausted.
#[tokio::test(start_paused = true)]
async fn a_source_slow_inside_the_page_deadline_is_dropped_at_the_walk_deadline() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Source::default();
    let list_id = node_list_routing_id(&ctx.genesis_hash());
    for at in 0u8..20 {
        source.serve(NODE, list_id, vec![at]);
    }
    source.delay(NODE, std::time::Duration::from_secs(29));
    let net = network(&source, &store(), &ctx, 1).await?;
    let started = tokio::time::Instant::now();
    let report = fetch(&net)?.refresh_node_list().await?;
    let took = started.elapsed();
    assert!(took >= scp_protocol::node::WALK_DEADLINE, "{took:?}");
    assert!(
        took < scp_protocol::node::WALK_DEADLINE + scp_protocol::node::PAGE_DEADLINE,
        "{took:?}"
    );
    assert_eq!(source.queries_at(list_id), 5);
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

mod chain_fetch;
mod resolution;
