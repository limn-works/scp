//! The browser client's node-list refresh (`09-security-model.md` §9.6.3,
//! "The fetch"), over a scripted node set that answers each QUERY frame the
//! client's socket sink takes with the BLOB frames and the `query_complete`
//! EVENT a node sends, which the test hands to `ScpClient::handle_node_frame`
//! with the id of the socket that received them.
//!
//! The scripted nodes answer QUERY only: the node-list refresh opens no
//! subscription, so the relay model of `tests/common` (subscriptions,
//! publisher echo, backfill) has nothing to model here.
#![cfg(feature = "testing")]

use scp_protocol::crypto::anchored_key::FreshState;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use scp_client::testing::{ClosedNodeSockets, ManualTimer};
use scp_client::{
    LocalSigner, MemoryStorage, NodeListReadError, NodeListReader, NodeListReaderTestConfig,
    NodeListTimer, NodePageError, NodeSocketId, NodeSocketPort, NodeSocketSource,
    NodeSocketSourceConfig, RelaySink, ScpClient, ScpClientConfig, Storage,
};
use scp_clock::{Clock, TestClock};
use scp_crypto::SignatureContext;
use scp_crypto::signature_field::ScpSignature;
use scp_did::NodeUrl;
use scp_kel::{RoutingKind, node_list_routing_id, routing_id};
use scp_protocol::context::chain::{RecordSigRequest, RecordSigRequestConfig, SigningAssignment};
use scp_protocol::context::genesis::{OperatorSet, ReaderGenesis, genesis_hash_from_commitment};
use scp_protocol::context::host_assignment::{HostAssignment, current_assignment};
use scp_protocol::context::submission::HeldGenesis;
use scp_protocol::node::address::AddressRefusal;
use scp_protocol::node::{
    NODE_LIST_POINTER, NodeListConfig, NodeListPointer, NodeListPointerConfig, NodeListRecord,
    NodeListSource, NodeListState, PAGE_DEADLINE, PageBlob, PageQuery, PageRead, ReadFailure,
    RefreshOutcome, RefreshRun, WALK_DEADLINE, encode_key_event_frame,
};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, key_id, wrap_key_id};
use scp_relay_client::{ClientMessage, NodeEvent, RelayMessage};
use sha2::{Digest, Sha256};

const NODE: &str = "wss://n.example.com/scp/v1";
const NODE_B: &str = "wss://m.example.com/scp/v1";
const LOOPBACK: &str = "ws://127.0.0.1:1/scp/v1";
const LISTED_A: &str = "wss://a.example.com/scp/v1";
const LISTED_B: &str = "wss://b.example.com/scp/v1";
const DID: &str = "did:key:z6MkNodeListBrowserPortFixtureAAAAAAAAAAAAA";
/// The wall-clock second both drivers resolve the operators at.
const NOW_SECS: u64 = 1_800_000_000;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// --- a scripted node set ---------------------------------------------------

/// The blobs each node serves, by node URL and routing id.
type Served = BTreeMap<(String, [u8; 32]), Vec<Vec<u8>>>;

/// The blobs each node serves per routing id, the sockets the client opened
/// (each URL with the id it was opened under) and closed, the QUERY frames
/// it sent, and the answer frames not yet handed to the client, each with
/// the id of the socket it arrived on.
#[derive(Default)]
struct Nodes {
    served: Mutex<Served>,
    opens: Mutex<Vec<(String, NodeSocketId)>>,
    closes: Mutex<Vec<NodeSocketId>>,
    /// The node and routing id of every QUERY a socket took, in order.
    queries: Mutex<Vec<(String, [u8; 32])>>,
    outbox: Mutex<Vec<(NodeSocketId, Vec<u8>)>>,
    /// The nodes that answer a QUERY with one frame that answers no page.
    stalled: Mutex<Vec<String>>,
}

#[derive(Clone, Default)]
struct Scripted(Arc<Nodes>);

impl Scripted {
    fn serve(&self, url: &str, routing: [u8; 32], blob: Vec<u8>) {
        locked(&self.0.served)
            .entry((url.to_owned(), routing))
            .or_default()
            .push(blob);
    }

    /// The page a node serves: every blob at `routing` on `url` after the
    /// cursor, each stored at its index, at most `limit` of them.
    fn page(
        &self,
        url: &str,
        routing: [u8; 32],
        after: Option<(u64, [u8; 32])>,
        limit: usize,
    ) -> Vec<PageBlob> {
        locked(&self.0.served)
            .get(&(url.to_owned(), routing))
            .map_or_default(|blobs| {
                blobs
                    .iter()
                    .enumerate()
                    .map(|(at, blob)| PageBlob {
                        blob_id: Sha256::digest(blob).into(),
                        stored_at: u64::try_from(at).unwrap_or(u64::MAX),
                        blob: blob.clone(),
                    })
                    .filter(|blob| after.is_none_or(|after| (blob.stored_at, blob.blob_id) > after))
                    .take(limit)
                    .collect()
            })
    }

    /// The URL of every socket opened, in order.
    fn opens(&self) -> Vec<String> {
        locked(&self.0.opens)
            .iter()
            .map(|(url, _)| url.clone())
            .collect()
    }

    /// The id of the socket opened last.
    fn last_socket(&self) -> TestResult<NodeSocketId> {
        Ok(locked(&self.0.opens)
            .last()
            .ok_or("no socket was opened")?
            .1)
    }

    fn closes(&self) -> Vec<NodeSocketId> {
        locked(&self.0.closes).clone()
    }

    fn take_outbox(&self) -> Vec<(NodeSocketId, Vec<u8>)> {
        std::mem::take(&mut *locked(&self.0.outbox))
    }

    /// Makes `url` answer each QUERY with one frame that answers no page.
    fn stall(&self, url: &str) {
        locked(&self.0.stalled).push(url.to_owned());
    }
}

/// The sink of one scripted socket: each QUERY it takes queues the node's
/// answer frames.
struct ScriptedSocket {
    url: String,
    id: NodeSocketId,
    nodes: Scripted,
}

impl RelaySink for ScriptedSocket {
    fn send(&self, frame: Vec<u8>) -> Result<(), String> {
        let Ok(ClientMessage::Query {
            ref_id,
            routing_id,
            since,
            after_blob,
            limit,
        }) = ClientMessage::from_bytes(&frame)
        else {
            return Err("the scripted node takes QUERY only".to_owned());
        };
        locked(&self.nodes.0.queries).push((self.url.clone(), routing_id));
        if locked(&self.nodes.0.stalled).contains(&self.url) {
            let unrelated = unrelated_frame().map_err(|e| e.to_string())?;
            locked(&self.nodes.0.outbox).push((self.id, unrelated));
            return Ok(());
        }
        let limit = usize::try_from(limit.unwrap_or(100)).unwrap_or(usize::MAX);
        let page = self
            .nodes
            .page(&self.url, routing_id, since.zip(after_blob), limit);
        let mut frames = Vec::new();
        for blob in &page {
            frames.push(
                RelayMessage::Blob {
                    routing_id,
                    blob_id: blob.blob_id,
                    recipient_hint: None,
                    blob_ttl: None,
                    stored_at: blob.stored_at,
                    blob: blob.blob.clone(),
                }
                .to_bytes()
                .map_err(|e| e.to_string())?,
            );
        }
        frames.push(
            RelayMessage::Event {
                ref_id,
                event: NodeEvent::QueryComplete {
                    count: u32::try_from(page.len()).unwrap_or(u32::MAX),
                },
            }
            .to_bytes()
            .map_err(|e| e.to_string())?,
        );
        locked(&self.nodes.0.outbox).extend(frames.into_iter().map(|frame| (self.id, frame)));
        Ok(())
    }
}

impl NodeSocketPort for Scripted {
    fn open(&self, url: &NodeUrl, socket: NodeSocketId) -> Result<Arc<dyn RelaySink>, String> {
        locked(&self.0.opens).push((url.as_str().to_owned(), socket));
        Ok(Arc::new(ScriptedSocket {
            url: url.as_str().to_owned(),
            id: socket,
            nodes: self.clone(),
        }))
    }

    fn close(&self, socket: NodeSocketId) {
        locked(&self.0.closes).push(socket);
    }
}

/// The scripted nodes as the native path reads them: each page answered at
/// once, through the port the native `NodeNetwork` reads through.
impl NodeListSource for Scripted {
    type Error = NodePageError;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, NodePageError>> + Send {
        std::future::ready(Ok(self.page(
            url.as_str(),
            query.routing_id,
            query.after,
            100,
        )))
    }
}

/// A sink for the participant path, which these tests never use.
struct NoParticipantSocket;

impl RelaySink for NoParticipantSocket {
    fn send(&self, _frame: Vec<u8>) -> Result<(), String> {
        Err("no participant socket".to_owned())
    }
}

// --- operators, contexts and records -------------------------------------

/// One operator with one host pair installed.
struct Op {
    log: Identity,
    active: u8,
    host: u8,
}

fn op(seed: u8) -> TestResult<Op> {
    let hosts = [(seed.wrapping_add(3), seed.wrapping_add(4))];
    Ok(Op {
        log: incept(seed, seed.wrapping_add(1), seed.wrapping_add(2))?.install_hosts(&hosts)?,
        active: seed.wrapping_add(1),
        host: hosts[0].0,
    })
}

struct Ctx {
    set: OperatorSet,
    rest: [u8; 32],
}

impl Ctx {
    fn new(op: &Op) -> TestResult<Self> {
        let id = op.log.identifier;
        Ok(Self {
            set: OperatorSet::new(1, &[id], id)?,
            rest: [0x5d; 32],
        })
    }

    fn genesis_hash(&self) -> [u8; 32] {
        genesis_hash_from_commitment(&self.set, &self.rest)
    }

    /// The pointer at this context over `bootstrap`, sorted as §9.6.3
    /// requires. The scripted nodes are named by host or loopback, so it
    /// skips the two address rules.
    fn pointer(&self, bootstrap: &[&str]) -> TestResult<NodeListPointer> {
        let mut bootstrap: Vec<NodeUrl> = bootstrap
            .iter()
            .map(|url| NodeUrl::new(url))
            .collect::<Result<_, _>>()?;
        bootstrap.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        Ok(NodeListPointer::with_any_address(NodeListPointerConfig {
            genesis_hash: self.genesis_hash(),
            bootstrap,
            min_list_sequence: 1,
        })?)
    }

    /// The record at `sequence` naming `urls`, carrying `op`'s assignment of
    /// its host pair and signed under it through `RecordSigRequest`.
    fn record(&self, op: &Op, sequence: u64, urls: &[&str]) -> TestResult<Vec<u8>> {
        let mut assignment = HostAssignment {
            operator: op.log.identifier,
            assign_seq: 0,
            host_key_id: key_id(op.host)?,
            host_wrap_key_id: wrap_key_id(op.host.wrapping_add(1))?,
            key_state_head: op.log.head,
            signature: sign(op.active, b"unsigned", SignatureContext::Active)?,
        };
        assignment.signature = sign(
            op.active,
            &assignment.signed_preimage(&self.genesis_hash()),
            SignatureContext::Active,
        )?;
        let mut record = NodeListRecord::new(NodeListConfig {
            operator_set: self.set,
            rest_digest: self.rest,
            sequence,
            assignments: vec![assignment.clone()],
            urls: urls
                .iter()
                .map(|url| NodeUrl::new(url))
                .collect::<Result<_, _>>()?,
        })?;
        let held = HeldGenesis::for_testing(self.genesis_hash());
        let state = op.log.resolved()?;
        let current = current_assignment(
            ReaderGenesis::Held(&held),
            &[assignment.accept_current(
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
        let signature = sign(op.host, &request.signed_preimage(), SignatureContext::Host)?;
        record.push_signature(request.signed(signature)?)?;
        Ok(record.encode_frame())
    }
}

/// The composite signature of the test key `seed` over the whole `preimage`
/// under `context` (`09-security-model.md` §9.5).
fn sign(seed: u8, preimage: &[u8], context: SignatureContext) -> TestResult<ScpSignature> {
    Ok(ScpSignature::from_composite(
        &key(seed)?.sign(preimage, context)?,
    )?)
}

/// Serves `op`'s whole log on `url`.
fn serve_log(nodes: &Scripted, url: &str, op: &Op) -> TestResult {
    let units: Vec<&[u8]> = op.log.units().iter().map(Vec::as_slice).collect();
    nodes.serve(
        url,
        routing_id(RoutingKind::KeyEvents, &op.log.identifier),
        encode_key_event_frame(&op.log.identifier, 0, &units)?,
    );
    Ok(())
}

// --- the two drivers -------------------------------------------------------

/// A client over `storage` whose node sockets are `nodes`, and a reader
/// over its inbox accepting under `pointer` with `configured` configured.
fn browser(
    nodes: &Scripted,
    storage: &Arc<dyn Storage>,
    pointer: NodeListPointer,
    configured: Vec<NodeUrl>,
) -> TestResult<(ScpClient, NodeListReader)> {
    let client = ScpClient::new(ScpClientConfig {
        signer: Arc::new(LocalSigner::active(DID)),
        storage: Arc::clone(storage),
        clock: Arc::new(TestClock::new(NOW_SECS)),
        relay_sink: Arc::new(NoParticipantSocket),
        node_sockets: Arc::new(ClosedNodeSockets::default()),
        timer: std::sync::Arc::new(ManualTimer::default()),
    })?;
    let reader = reader_over(&client, nodes, storage, pointer, configured)?;
    Ok((client, reader))
}

/// A reader over `client`'s inbox, reading `nodes` and accepting under
/// `pointer`.
fn reader_over(
    client: &ScpClient,
    nodes: &Scripted,
    storage: &Arc<dyn Storage>,
    pointer: NodeListPointer,
    configured: Vec<NodeUrl>,
) -> TestResult<NodeListReader> {
    let clock: Arc<dyn Clock> = Arc::new(TestClock::new(NOW_SECS));
    Ok(NodeListReader::with_pointer(NodeListReaderTestConfig {
        storage: Arc::clone(storage),
        clock,
        source: NodeSocketSource::new(NodeSocketSourceConfig {
            inbox: client.node_inbox(),
            sockets: Arc::new(nodes.clone()),
            configured,
        }),
        pointer,
    })?)
}

/// Polls `future` to its end, handing the client every frame the scripted
/// nodes queued, under the id of the socket it arrived on, whenever the
/// future waits.
fn drive<F: Future>(future: F, client: &ScpClient, nodes: &Scripted) -> TestResult<F::Output> {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100_000 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return Ok(output);
        }
        let frames = nodes.take_outbox();
        if frames.is_empty() {
            return Err("the refresh waits and no node frame is queued".into());
        }
        for (socket, frame) in frames {
            client.handle_node_frame(socket, &frame)?;
        }
    }
    Err("the refresh did not end".into())
}

/// The state a direct run of `RefreshRun` ends on over the same served
/// blobs, fed each page as the port answers it; a refused page ends the
/// reads and `finish` still runs, as both readers do.
fn native(nodes: &Scripted, pointer: &NodeListPointer) -> TestResult<NodeListState> {
    let mut state = NodeListState::default();
    let mut run = RefreshRun::new(pointer, &state);
    let mut cx = Context::from_waker(Waker::noop());
    while let Some(request) = run.next_request(Duration::ZERO) {
        let Poll::Ready(page) = pin!(nodes.query_page(&request.url, request.query)).poll(&mut cx)
        else {
            return Err("the scripted port answers at once".into());
        };
        if run
            .feed(PageRead::Answered { page }, Duration::ZERO)
            .is_err()
        {
            break;
        }
    }
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(NOW_SECS);
    run.finish(&mut state, now);
    Ok(state)
}

// --- the tests -------------------------------------------------------------

/// A refresh over the browser socket adopts the record a direct run of the
/// procedure adopts from the same served frames, persists it, and a reader
/// rebuilt over the same storage holds it before any fetch.
///
/// Mutant (run, then restored): `NodeInbox::take` takes no frame, so no
/// page is answered and the refresh waits with no frame queued.
#[test]
fn browser_port_refresh_adopts() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_log(&nodes, NODE, &a)?;
    let frame = ctx.record(&a, 1, &[LISTED_A, LISTED_B])?;
    nodes.serve(
        NODE,
        node_list_routing_id(&ctx.genesis_hash()),
        frame.clone(),
    );
    let pointer = ctx.pointer(&[NODE])?;

    let native_state = native(&nodes, &pointer)?;
    let native_list = native_state
        .adopted()
        .ok_or("the native driver adopted nothing")?;
    assert_eq!(native_list.record().encode_frame(), frame);

    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let (client, reader) = browser(&nodes, &storage, pointer.clone(), Vec::new())?;
    assert!(reader.node_list().is_none());
    let report = drive(
        reader.refresh_node_list(&ManualTimer::default()),
        &client,
        &nodes,
    )??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert!(report.unexhausted.is_empty(), "{:?}", report.unexhausted);
    assert_eq!(reader.held(), native_state);
    let list = reader
        .node_list()
        .ok_or("the browser reader adopted nothing")?;
    assert_eq!(list.record().encode_frame(), frame);
    assert_eq!(
        list.urls(),
        &[NodeUrl::new(LISTED_A)?, NodeUrl::new(LISTED_B)?]
    );
    // Every QUERY went to the one source, over one socket, closed at the end.
    assert_eq!(nodes.opens(), vec![NODE.to_owned()]);
    assert_eq!(nodes.closes(), vec![nodes.last_socket()?]);

    // The restart is a new holder of the store, once this one let it go.
    drop(reader);
    drop(client);
    let (_restarted_client, restarted) = browser(&nodes, &storage, pointer, Vec::new())?;
    assert!(restarted.load_refusal().is_none());
    assert_eq!(restarted.held(), native_state);
    Ok(())
}

/// The fetch bound counts records that pass step 1 and the byte bound
/// counts every blob, on the browser path through the procedure's own
/// walk: 600 blobs that fail step 1, then one record, and the record is
/// adopted (`09-security-model.md` §9.6.3, "The fetch").
///
/// Mutant (run, then restored, in `PageWalk::feed_records`): count a blob
/// against the record bound before `step_one` runs; the walk stops at 576
/// blobs and nothing is adopted.
#[test]
fn browser_port_counts_records_not_refused_blobs() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_log(&nodes, NODE, &a)?;
    let list_routing = node_list_routing_id(&ctx.genesis_hash());
    for at in 0..600_u32 {
        nodes.serve(NODE, list_routing, at.to_be_bytes().to_vec());
    }
    let frame = ctx.record(&a, 1, &[LISTED_A])?;
    nodes.serve(NODE, list_routing, frame.clone());

    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let report = drive(
        reader.refresh_node_list(&ManualTimer::default()),
        &client,
        &nodes,
    )??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert!(report.unreported_refusals > 0);
    let list = reader.node_list().ok_or("nothing adopted")?;
    assert_eq!(list.record().encode_frame(), frame);
    Ok(())
}

/// Row F45: an address-literal host the dial-time address rule refuses is
/// refused before the URL reaches the socket port, an IPv4-mapped address
/// judged by the IPv4 address it embeds (`09-security-model.md` §9.13).
///
/// Mutant (run, then restored): `NodeSocketSource::judge` returns `Ok`
/// for every URL; the port records both opens.
#[test]
fn browser_refuses_literal_before_open() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let query = PageQuery {
        routing_id: [7; 32],
        after: None,
    };
    for url in ["ws://127.0.0.1:1/scp/v1", "ws://[64:ff9b::a00:5]/scp/v1"] {
        let answer = drive(
            reader.source().query_page(&NodeUrl::new(url)?, query),
            &client,
            &nodes,
        )?;
        assert_eq!(
            answer,
            Err(NodePageError::Refused(AddressRefusal::NotGloballyReachable)),
            "{url}"
        );
    }
    assert_eq!(nodes.opens(), [] as [String; 0]);
    assert!(locked(&nodes.0.queries).is_empty());

    // A refresh whose sources are those literals opens nothing either, and
    // reports each source short with the refusal. The store admits one
    // client, so the first one lets it go.
    drop(reader);
    drop(client);
    let (client, reader) = browser(
        &nodes,
        &storage,
        ctx.pointer(&["ws://127.0.0.1:1/scp/v1", "ws://[64:ff9b::a00:5]/scp/v1"])?,
        Vec::new(),
    )?;
    let report = drive(
        reader.refresh_node_list(&ManualTimer::default()),
        &client,
        &nodes,
    )??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: None }
    );
    assert_eq!(report.unexhausted.len(), 2);
    assert!(report.unexhausted.iter().all(|short| short.failure
        == Some(ReadFailure::Port(NodePageError::Refused(
            AddressRefusal::NotGloballyReachable
        )))));
    assert_eq!(nodes.opens(), [] as [String; 0]);
    Ok(())
}

/// Row F45: a host name reaches the socket port unjudged, and a literal the
/// deployer configured skips the refusal (`09-security-model.md` §9.13).
///
/// Mutant (run alone, then restored): `NodeSocketSource::judge` refuses
/// every host name that is not configured; the name never reaches the port,
/// and this test fails with every other test whose node has a name.
///
/// Both sockets stay open until the source closes them, as a refresh holds
/// one socket per source.
#[test]
fn browser_passes_name_unjudged() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let loopback = NodeUrl::new("ws://127.0.0.1:1/scp/v1")?;
    let (client, reader) = browser(
        &nodes,
        &storage,
        ctx.pointer(&[NODE])?,
        vec![loopback.clone()],
    )?;
    let query = PageQuery {
        routing_id: [7; 32],
        after: None,
    };
    let name = NodeUrl::new("wss://node.example/scp/v1")?;
    assert_eq!(
        drive(reader.source().query_page(&name, query), &client, &nodes)?,
        Ok(Vec::new())
    );
    assert_eq!(
        drive(
            reader.source().query_page(&loopback, query),
            &client,
            &nodes
        )?,
        Ok(Vec::new())
    );
    assert_eq!(
        nodes.opens(),
        vec![name.as_str().to_owned(), loopback.as_str().to_owned()]
    );
    assert_eq!(nodes.closes(), [] as [NodeSocketId; 0]);
    reader.source().close();
    assert_eq!(nodes.closes().len(), 2);
    Ok(())
}

/// A BLOB frame at `routing` holding `blob`.
fn blob_frame(routing: [u8; 32], blob: &[u8]) -> TestResult<Vec<u8>> {
    Ok(RelayMessage::Blob {
        routing_id: routing,
        blob_id: Sha256::digest(blob).into(),
        recipient_hint: None,
        blob_ttl: None,
        stored_at: 1,
        blob: blob.to_vec(),
    }
    .to_bytes()?)
}

/// A `query_complete` EVENT for the page `ref_id` with `count`.
fn complete_frame(ref_id: &str, count: u32) -> TestResult<Vec<u8>> {
    Ok(RelayMessage::Event {
        ref_id: Some(ref_id.to_owned()),
        event: NodeEvent::QueryComplete { count },
    }
    .to_bytes()?)
}

/// A `query_complete` EVENT for a `ref` no page carries: a frame the node
/// socket receives that answers no page.
fn unrelated_frame() -> TestResult<Vec<u8>> {
    complete_frame("unrelated", 0)
}

/// An `ERR` for the page `ref_id`.
fn err_frame(ref_id: &str) -> TestResult<Vec<u8>> {
    Ok(RelayMessage::Err {
        ref_id: Some(ref_id.to_owned()),
        code: 4290,
        msg: "slow down".to_owned(),
    }
    .to_bytes()?)
}

const QUERY: PageQuery = PageQuery {
    routing_id: [7; 32],
    after: None,
};

/// A socket the embedder reports ended fails the page in flight on it with
/// `Closed`, and a page the node answers `ERR` fails with the code;
/// neither is read as an empty page.
#[test]
fn ended_socket_and_err_fail_the_page() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let ctx = Ctx::new(&op(0x10)?)?;
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let mut cx = Context::from_waker(Waker::noop());

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    let first = nodes.last_socket()?;
    client.node_socket_ended(first);
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Closed))
    );

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    // The end closed the first socket, so the second page opened another.
    let second = nodes.last_socket()?;
    assert_ne!(first, second);
    client.handle_node_frame(second, &err_frame("n1")?)?;
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Rejected { code: 4290 }))
    );
    assert_eq!(nodes.opens(), vec![NODE.to_owned(), NODE.to_owned()]);
    Ok(())
}

/// A BLOB whose `blob_id` is not SHA-256 of its bytes, and a
/// `query_complete` whose `count` differs from the BLOBs sent, each fail
/// the page.
#[test]
fn corrupt_blob_and_count_mismatch_fail_the_page() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let ctx = Ctx::new(&op(0x10)?)?;
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let mut cx = Context::from_waker(Waker::noop());
    let corrupt = RelayMessage::Blob {
        routing_id: QUERY.routing_id,
        blob_id: [0; 32],
        recipient_hint: None,
        blob_ttl: None,
        stored_at: 1,
        blob: b"served".to_vec(),
    }
    .to_bytes()?;

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    let socket = nodes.last_socket()?;
    client.handle_node_frame(socket, &corrupt)?;
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Malformed))
    );

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    client.handle_node_frame(socket, &blob_frame(QUERY.routing_id, b"served")?)?;
    client.handle_node_frame(socket, &complete_frame("n1", 2)?)?;
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::CountMismatch {
            served: 1,
            count: 2
        }))
    );
    // Both pages went over the one socket to the node.
    assert_eq!(nodes.opens(), vec![NODE.to_owned()]);
    Ok(())
}

/// A node-list page takes a frame only from the socket it was sent on
/// (`09-security-model.md` §9.6.3, reading from more than one source): a
/// BLOB at the page's routing id, a `query_complete` and an `ERR` with the
/// page's `ref`, each handed in through `handle_relay_frame` or under
/// another open node socket's id, leave the page unsettled, and the page
/// then settles from its own socket's frames alone.
///
/// Mutants (each run alone, then restored): `NodeInbox::take` drops the
/// socket-id comparison, and the other socket's BLOB and `query_complete`
/// settle the page; `handle_relay_frame` offers its frames to the inbox
/// again, and the participant socket's BLOB and `query_complete` settle
/// the page.
#[test]
fn page_takes_frames_only_from_its_own_socket() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let ctx = Ctx::new(&op(0x10)?)?;
    let (mut client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let mut cx = Context::from_waker(Waker::noop());
    let served = PageBlob {
        blob_id: Sha256::digest(b"served").into(),
        stored_at: 1,
        blob: b"served".to_vec(),
    };
    let blob = blob_frame(QUERY.routing_id, &served.blob)?;
    let err = err_frame("n1")?;

    // A socket to another source, open beside the page's own.
    assert_eq!(
        drive(
            reader.source().query_page(&NodeUrl::new(LISTED_A)?, QUERY),
            &client,
            &nodes
        )?,
        Ok(Vec::new())
    );
    let other = nodes.last_socket()?;

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    // The scripted node's own answer is set aside; this test speaks for it.
    nodes.take_outbox();
    let own = nodes.last_socket()?;
    assert_ne!(own, other);

    // The participant socket: the BLOB's routing id names no context and
    // `query_complete` is a control frame, so both are dropped; the `ERR`
    // reaches the participant path's diagnostic, not the page.
    client.handle_relay_frame(&blob)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    client.handle_relay_frame(&complete_frame("n1", 0)?)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    assert!(client.handle_relay_frame(&err).is_err());
    assert!(page.as_mut().poll(&mut cx).is_pending());

    // The other node socket.
    for frame in [&blob, &complete_frame("n1", 0)?, &err] {
        client.handle_node_frame(other, frame)?;
        assert!(page.as_mut().poll(&mut cx).is_pending());
    }

    // The page's own socket: one BLOB, then a count of one, so no frame
    // above was counted.
    client.handle_node_frame(own, &blob)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    client.handle_node_frame(own, &complete_frame("n1", 1)?)?;
    assert_eq!(page.as_mut().poll(&mut cx), Poll::Ready(Ok(vec![served])));
    Ok(())
}

/// A frame from a node socket that the page in flight does not take is
/// dropped and reaches no participant handler: an `ERR` under a `ref` the
/// page does not carry, which the participant path reports as a transport
/// error, is accepted silently on the page's socket, and the page stays
/// unsettled. A frame that does not decode is a codec error that quotes
/// none of the frame's bytes.
///
/// Mutant (run alone, then restored): `handle_node_frame` passes an untaken
/// frame on to `handle_relay_frame`, and the `ERR` comes back as an error;
/// `page_takes_frames_only_from_its_own_socket` fails under it too.
#[test]
fn untaken_node_frame_reaches_no_participant_handler() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let ctx = Ctx::new(&op(0x10)?)?;
    let (mut client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let mut cx = Context::from_waker(Waker::noop());
    let stray = err_frame("x9")?;
    // The participant path reports this frame.
    assert!(client.handle_relay_frame(&stray).is_err());

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    let socket = nodes.last_socket()?;
    client.handle_node_frame(socket, &stray)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    // With no page in flight the frame is dropped too.
    client.node_socket_ended(socket);
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Closed))
    );
    client.handle_node_frame(socket, &stray)?;
    // `{"op": "EVIL\n"}`: an unknown tag holding a newline.
    let tagged = [0x81, 0xa2, b'o', b'p', 0xa5, b'E', b'V', b'I', b'L', b'\n'];
    for frame in [&b"not a frame"[..], &tagged[..]] {
        let text = client
            .handle_node_frame(socket, frame)
            .err()
            .ok_or("an undecodable frame was accepted")?
            .to_string();
        assert!(!text.contains("EVIL") && !text.contains('\n'), "{text}");
    }
    Ok(())
}

/// A refresh over two sources keeps one socket open to each from its first
/// page to its end, across every phase of the run, and closes both at the
/// end.
///
/// Mutant (run alone, then restored): `NodeSocketSource::socket` closes
/// every other open socket before it opens one, so the run reopens a source
/// in each phase.
#[test]
fn a_refresh_over_two_sources_opens_each_once() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    // A record lists its URLs in ascending order.
    let frame = ctx.record(&a, 1, &[NODE_B, NODE])?;
    for url in [NODE, NODE_B] {
        serve_log(&nodes, url, &a)?;
        nodes.serve(
            url,
            node_list_routing_id(&ctx.genesis_hash()),
            frame.clone(),
        );
    }
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE, NODE_B])?, Vec::new())?;
    let report = drive(
        reader.refresh_node_list(&ManualTimer::default()),
        &client,
        &nodes,
    )??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert!(report.unexhausted.is_empty(), "{:?}", report.unexhausted);
    let mut opens = nodes.opens();
    opens.sort();
    assert_eq!(opens, vec![NODE_B.to_owned(), NODE.to_owned()]);
    let mut opened: Vec<NodeSocketId> = locked(&nodes.0.opens).iter().map(|(_, id)| *id).collect();
    opened.sort();
    let mut closed = nodes.closes();
    closed.sort();
    assert_eq!(closed, opened);
    Ok(())
}

/// Reads one page from `NODE` and closes the source's sockets, as a refresh
/// ends: returns the id of the socket the client closed.
fn closed_socket(
    nodes: &Scripted,
    client: &ScpClient,
    reader: &NodeListReader,
) -> TestResult<NodeSocketId> {
    assert_eq!(
        drive(
            reader.source().query_page(&NodeUrl::new(NODE)?, QUERY),
            client,
            nodes
        )?,
        Ok(Vec::new())
    );
    let closed = nodes.last_socket()?;
    reader.source().close();
    assert_eq!(nodes.closes(), vec![closed]);
    Ok(closed)
}

/// The end of a socket the client closed, reported after a new socket to
/// the same URL is open, leaves the new socket's page unsettled and the new
/// socket open: the page settles from the new socket, and the next page to
/// the URL opens nothing.
///
/// Mutant (run alone, then restored): `NodeInbox::socket_ended` matches an
/// end without its id, as a URL match does when both sockets name one URL;
/// the new page fails `Closed`.
#[test]
fn a_closed_sockets_end_leaves_the_new_socket_alone() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let ctx = Ctx::new(&op(0x10)?)?;
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let closed = closed_socket(&nodes, &client, &reader)?;
    let url = NodeUrl::new(NODE)?;
    let mut cx = Context::from_waker(Waker::noop());

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    let open = nodes.last_socket()?;
    assert_ne!(open, closed);
    client.node_socket_ended(closed);
    assert!(page.as_mut().poll(&mut cx).is_pending());
    client.handle_node_frame(open, &complete_frame("n1", 0)?)?;
    assert_eq!(page.as_mut().poll(&mut cx), Poll::Ready(Ok(Vec::new())));
    assert_eq!(
        drive(reader.source().query_page(&url, QUERY), &client, &nodes)?,
        Ok(Vec::new())
    );
    assert_eq!(nodes.opens(), vec![NODE.to_owned(), NODE.to_owned()]);
    Ok(())
}

/// A BLOB at the page's routing id from a socket the client closed leaves
/// the page untouched: the page then settles from its own socket with a
/// count of zero.
///
/// Mutant (run alone, then restored): `NodeInbox::take` matches a frame
/// without its socket id, as a URL match does when both sockets name one
/// URL; the BLOB is counted and the page fails `CountMismatch`.
#[test]
fn a_closed_sockets_blob_leaves_the_page_untouched() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let ctx = Ctx::new(&op(0x10)?)?;
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let closed = closed_socket(&nodes, &client, &reader)?;
    let mut cx = Context::from_waker(Waker::noop());

    let url = NodeUrl::new(NODE)?;
    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    let open = nodes.last_socket()?;
    client.handle_node_frame(closed, &blob_frame(QUERY.routing_id, b"late")?)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    client.handle_node_frame(open, &complete_frame("n1", 0)?)?;
    assert_eq!(page.as_mut().poll(&mut cx), Poll::Ready(Ok(Vec::new())));
    Ok(())
}

/// Serves `op`'s log and a record at sequence 1 listing `urls` on `NODE`.
fn serve_node(nodes: &Scripted, ctx: &Ctx, op: &Op, urls: &[&str]) -> TestResult {
    serve_log(nodes, NODE, op)?;
    nodes.serve(
        NODE,
        node_list_routing_id(&ctx.genesis_hash()),
        ctx.record(op, 1, urls)?,
    );
    Ok(())
}

/// One refresh runs at a time over one client's inbox: a second reader
/// over the same client is refused while the first has a page in flight,
/// opens no socket and replaces no page, and the first refresh then
/// completes.
///
/// Mutant (run alone, then restored): the inbox's flag never refuses, as a
/// flag on each reader does for a second reader; the second refresh runs.
#[test]
fn two_readers_over_one_client_run_one_refresh() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let (client, first) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let second = reader_over(&client, &nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let mut cx = Context::from_waker(Waker::noop());
    let idle = ManualTimer::default();

    let mut refresh = pin!(first.refresh_node_list(&idle));
    assert!(refresh.as_mut().poll(&mut cx).is_pending());
    let queries = locked(&nodes.0.queries).len();
    assert!(matches!(
        pin!(second.refresh_node_list(&idle)).poll(&mut cx),
        Poll::Ready(Err(NodeListReadError::RefreshInFlight))
    ));
    assert_eq!(nodes.opens(), vec![NODE.to_owned()]);
    assert_eq!(locked(&nodes.0.queries).len(), queries);

    let report = drive(refresh.as_mut(), &client, &nodes)??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert!(report.unexhausted.is_empty(), "{:?}", report.unexhausted);
    Ok(())
}

/// A refresh whose future is dropped with a page in flight closes the
/// socket it opened, and the next refresh's first page is not failed by
/// the dropped page's late BLOBs: the next refresh adopts the record.
///
/// Mutant (run alone, then restored): `RefreshScope` closes no socket on
/// drop; the port records no close, and the next refresh reuses the socket,
/// whose late BLOBs fail its first page.
#[test]
fn a_dropped_refresh_closes_its_sockets() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let mut cx = Context::from_waker(Waker::noop());
    let idle = ManualTimer::default();

    {
        let mut refresh = pin!(reader.refresh_node_list(&idle));
        assert!(refresh.as_mut().poll(&mut cx).is_pending());
    }
    let dropped = nodes.last_socket()?;
    assert_eq!(nodes.closes(), vec![dropped]);
    // The dropped page's answer, still on its way: BLOBs, then the count.
    let late = nodes.take_outbox();
    assert!(late.len() > 1);

    let mut refresh = pin!(reader.refresh_node_list(&idle));
    assert!(refresh.as_mut().poll(&mut cx).is_pending());
    for (socket, frame) in late {
        assert_eq!(socket, dropped);
        client.handle_node_frame(socket, &frame)?;
    }
    let report = drive(refresh.as_mut(), &client, &nodes)??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert!(report.unexhausted.is_empty(), "{:?}", report.unexhausted);
    Ok(())
}

/// A URL the dial-time address rule refuses, listed in a record the reader
/// adopted, reaches no socket on the next refresh (`09-security-model.md`
/// §9.13 names an accepted `NodeListRecord` among the URL sources): the
/// refresh reports it short with the refusal.
///
/// Mutant (run alone, then restored): `NodeSocketSource::judge` returns
/// `Ok` for every URL; the port records an open for the literal.
#[test]
fn a_refused_literal_in_an_adopted_record_reaches_no_socket() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LOOPBACK, LISTED_A])?;
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    drive(
        reader.refresh_node_list(&ManualTimer::default()),
        &client,
        &nodes,
    )??;
    let list = reader.node_list().ok_or("nothing adopted")?;
    assert!(list.urls().iter().any(|url| url.as_str() == LOOPBACK));

    let report = drive(
        reader.refresh_node_list(&ManualTimer::default()),
        &client,
        &nodes,
    )??;
    assert!(!nodes.opens().iter().any(|url| url == LOOPBACK));
    assert!(
        report
            .unexhausted
            .iter()
            .any(|short| short.url.as_str() == LOOPBACK
                && short.failure
                    == Some(ReadFailure::Port(NodePageError::Refused(
                        AddressRefusal::NotGloballyReachable
                    ))))
    );
    Ok(())
}

/// How the first `open` of a [`Misbehaving`] port goes wrong.
enum FirstOpen {
    /// The embedder reports the socket's end from inside `open`, then
    /// returns the sink.
    EndsInside,
    /// `open` returns an error.
    Fails,
}

/// A port over `nodes` whose first `open` goes wrong as `first` says.
struct Misbehaving {
    nodes: Scripted,
    client: Mutex<Option<Arc<ScpClient>>>,
    first: Mutex<Option<FirstOpen>>,
}

impl NodeSocketPort for Misbehaving {
    fn open(&self, url: &NodeUrl, socket: NodeSocketId) -> Result<Arc<dyn RelaySink>, String> {
        let first = locked(&self.first).take();
        let sink = self.nodes.open(url, socket)?;
        match first {
            Some(FirstOpen::EndsInside) => {
                let client = locked(&self.client)
                    .clone()
                    .ok_or("no client to report to")?;
                client.node_socket_ended(socket);
                Ok(sink)
            }
            Some(FirstOpen::Fails) => Err("the embedder opened no socket".to_owned()),
            None => Ok(sink),
        }
    }

    fn close(&self, socket: NodeSocketId) {
        self.nodes.close(socket);
    }
}

/// A client, a reader over its inbox accepting under `NODE`, and the
/// misbehaving port the reader reads through, which reports to the client.
fn misbehaving(
    nodes: &Scripted,
    ctx: &Ctx,
    first: FirstOpen,
) -> TestResult<(Arc<ScpClient>, NodeListReader)> {
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let clock: Arc<dyn Clock> = Arc::new(TestClock::new(NOW_SECS));
    let client = Arc::new(ScpClient::new(ScpClientConfig {
        signer: Arc::new(LocalSigner::active(DID)),
        storage: Arc::clone(&storage),
        clock: Arc::clone(&clock),
        relay_sink: Arc::new(NoParticipantSocket),
        node_sockets: Arc::new(ClosedNodeSockets::default()),
        timer: std::sync::Arc::new(ManualTimer::default()),
    })?);
    let port = Arc::new(Misbehaving {
        nodes: nodes.clone(),
        client: Mutex::new(Some(Arc::clone(&client))),
        first: Mutex::new(Some(first)),
    });
    let reader = NodeListReader::with_pointer(NodeListReaderTestConfig {
        storage,
        clock,
        source: NodeSocketSource::new(NodeSocketSourceConfig {
            inbox: client.node_inbox(),
            sockets: port,
            configured: Vec::new(),
        }),
        pointer: ctx.pointer(&[NODE])?,
    })?;
    Ok((client, reader))
}

/// An end the embedder reports from inside `open`, before `open` returns,
/// is not lost: the sink `open` returns is never installed, the port's
/// `close` is called for that id, the page fails `Closed`, the open set is
/// empty, and the next refresh on the client runs and adopts.
///
/// Mutant (run alone, then restored): `socket` inserts the id only after
/// `open` returns, with no reservation; the end finds no entry, the dead
/// socket is installed, and the page waits on it.
#[test]
fn an_end_reported_inside_open_fails_the_page_closed() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let (client, reader) = misbehaving(&nodes, &ctx, FirstOpen::EndsInside)?;
    let mut cx = Context::from_waker(Waker::noop());

    let url = NodeUrl::new(NODE)?;
    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Closed))
    );
    let ended = nodes.last_socket()?;
    assert_eq!(nodes.closes(), vec![ended]);
    // The open set is empty: closing the source closes nothing more.
    reader.source().close();
    assert_eq!(nodes.closes(), vec![ended]);
    assert!(locked(&nodes.0.queries).is_empty());

    let report = drive(
        reader.refresh_node_list(&ManualTimer::default()),
        &client,
        &nodes,
    )??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert_ne!(nodes.last_socket()?, ended);
    Ok(())
}

/// An `open` that returns an error leaves no entry for its id: the page
/// fails `Open`, and the next page to the same URL opens a socket again.
///
/// Mutant (run alone, then restored): the reservation is never removed;
/// the next page finds the stale entry and fails `Open` with no open.
#[test]
fn an_open_that_fails_leaves_no_entry() -> TestResult {
    let ctx = Ctx::new(&op(0x10)?)?;
    let nodes = Scripted::default();
    let (_client, reader) = misbehaving(&nodes, &ctx, FirstOpen::Fails)?;
    let mut cx = Context::from_waker(Waker::noop());
    let url = NodeUrl::new(NODE)?;

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Open))
    );
    let failed = nodes.last_socket()?;

    let mut page = pin!(reader.source().query_page(&url, QUERY));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    assert_eq!(nodes.opens(), vec![NODE.to_owned(), NODE.to_owned()]);
    assert_ne!(nodes.last_socket()?, failed);
    Ok(())
}

// --- the client's cadence --------------------------------------------------

/// A client under `pointer` whose node sockets are `nodes` and whose
/// refresh cadence runs on `timer`.
fn cadenced(
    nodes: &Scripted,
    timer: &Arc<ManualTimer>,
    pointer: NodeListPointer,
) -> TestResult<ScpClient> {
    Ok(ScpClient::with_node_list_pointer(
        ScpClientConfig {
            signer: Arc::new(LocalSigner::active(DID)),
            storage: Arc::new(MemoryStorage::new()),
            clock: Arc::new(TestClock::new(NOW_SECS)),
            relay_sink: Arc::new(NoParticipantSocket),
            node_sockets: Arc::new(nodes.clone()),
            timer: Arc::clone(timer) as Arc<dyn scp_client::NodeListTimer>,
        },
        pointer,
    )?)
}

/// Polls `timer`'s tasks, handing the client every frame the nodes queue,
/// until no frame is queued, and returns how many tasks still wait.
fn settle(timer: &ManualTimer, client: &ScpClient, nodes: &Scripted) -> TestResult<usize> {
    for _ in 0..100_000 {
        let pending = timer.run();
        let frames = nodes.take_outbox();
        if frames.is_empty() {
            return Ok(pending);
        }
        for (socket, frame) in frames {
            client.handle_node_frame(socket, &frame)?;
        }
    }
    Err("the cadence did not settle".into())
}

/// How many QUERYs `NODE` took at `ctx`'s `scp:nls:` routing id.
fn list_queries(nodes: &Scripted, ctx: &Ctx) -> usize {
    let routing = node_list_routing_id(&ctx.genesis_hash());
    locked(&nodes.0.queries)
        .iter()
        .filter(|(url, queried)| url == NODE && *queried == routing)
        .count()
}

/// The interval the cadence must sleep between refreshes (§9.18.17).
const INTERVAL: Duration = Duration::from_secs(scp_kel::constants::SELF_OBSERVATION_INTERVAL);

/// How many sleeps of the interval the cadence asked `timer` for; the
/// reader's page deadlines are the other sleeps.
fn interval_sleeps(timer: &ManualTimer) -> usize {
    timer
        .sleeps()
        .into_iter()
        .filter(|sleep| *sleep == INTERVAL)
        .count()
}

/// A client built under a pointer hands its timer one task, which queries
/// the `scp:nls:` routing id when first polled, before the timer fires,
/// adopts the list, and then sleeps `SELF_OBSERVATION_INTERVAL`
/// (`09-security-model.md` §9.6.3 "The fetch"). One refresh reads the
/// node until it reports exhaustion, so it may send more than one QUERY.
///
/// Mutants: `build` spawns no cadence; the cadence sleeps before its first
/// refresh.
#[test]
fn client_refreshes_at_launch() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    assert_eq!(timer.spawned(), 1);
    assert_eq!(list_queries(&nodes, &ctx), 0);
    assert_eq!(settle(&timer, &client, &nodes)?, 1);
    assert!(list_queries(&nodes, &ctx) >= 1);
    assert_eq!(interval_sleeps(&timer), 1);
    assert_eq!(client.node_list().map(|list| list.sequence()), Some(1));
    assert_eq!(timer.failures(), [] as [NodeListReadError; 0]);
    Ok(())
}

/// Each time the interval passes the cadence refreshes again: a record at
/// sequence 2 served after the first refresh is adopted once the timer
/// fires, and the cadence sleeps the interval again.
///
/// Mutant: the cadence returns after its first refresh.
#[test]
fn client_refreshes_each_interval() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    settle(&timer, &client, &nodes)?;
    let launch = list_queries(&nodes, &ctx);
    nodes.serve(
        NODE,
        node_list_routing_id(&ctx.genesis_hash()),
        ctx.record(&a, 2, &[LISTED_A])?,
    );
    settle(&timer, &client, &nodes)?;
    assert_eq!(
        list_queries(&nodes, &ctx),
        launch,
        "no refresh before the timer fires"
    );
    timer.advance(INTERVAL);
    assert_eq!(settle(&timer, &client, &nodes)?, 1);
    assert!(list_queries(&nodes, &ctx) > launch);
    assert_eq!(client.node_list().map(|list| list.sequence()), Some(2));
    assert_eq!(interval_sleeps(&timer), 2);
    Ok(())
}

/// The cadence holds the reader weakly: once the client is dropped, a
/// fired timer ends the task and no refresh runs.
///
/// Mutant: the cadence holds the reader strongly.
#[test]
fn dropped_client_ends_the_cadence() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    settle(&timer, &client, &nodes)?;
    let queries = locked(&nodes.0.queries).len();
    let opens = nodes.opens().len();
    drop(client);
    timer.advance(INTERVAL);
    assert_eq!(timer.run(), 0);
    assert_eq!(locked(&nodes.0.queries).len(), queries);
    assert_eq!(nodes.opens().len(), opens);
    Ok(())
}

/// A refresh the cadence runs, which no caller awaits, reports its failure
/// to the timer's `refresh_failed`: with a caller's refresh in flight the
/// cadence's is refused `RefreshInFlight`, and the cadence still sleeps
/// the interval. A caller's second refresh meanwhile is refused with
/// `NodeListRefreshInFlight` (SCP-CTX-2158).
///
/// Mutant: the cadence drops the error.
#[test]
fn a_cadence_failure_reaches_the_timer() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    let mut cx = Context::from_waker(Waker::noop());
    let mut manual = pin!(client.refresh_node_list());
    assert!(manual.as_mut().poll(&mut cx).is_pending());
    assert!(matches!(
        pin!(client.refresh_node_list()).poll(&mut cx),
        Poll::Ready(Err(scp_client::ClientError::NodeListRefreshInFlight))
    ));
    assert_eq!(timer.run(), 1);
    assert_eq!(timer.failures(), vec![NodeListReadError::RefreshInFlight]);
    assert_eq!(interval_sleeps(&timer), 1);
    Ok(())
}

/// The production constructor reads the build's pointer: a build with no
/// pointer spawns no cadence, opens no node socket, holds no list, and its
/// refresh resolves to `None` (`09-security-model.md` §9.6.4) until the
/// client is closed, and fails with `ClientClosed` after; a build with one
/// spawns exactly one cadence.
///
/// Mutant: `new` spawns the cadence for the absent state.
#[test]
fn absent_pointer_client_opens_no_socket() -> TestResult {
    let nodes = Scripted::default();
    let timer = Arc::new(ManualTimer::default());
    let client = ScpClient::new(ScpClientConfig {
        signer: Arc::new(LocalSigner::active(DID)),
        storage: Arc::new(MemoryStorage::new()),
        clock: Arc::new(TestClock::new(NOW_SECS)),
        relay_sink: Arc::new(NoParticipantSocket),
        node_sockets: Arc::new(nodes.clone()),
        timer: Arc::clone(&timer) as Arc<dyn scp_client::NodeListTimer>,
    })?;
    if NODE_LIST_POINTER.is_some() {
        assert_eq!(timer.spawned(), 1);
        return Ok(());
    }
    assert_eq!(timer.spawned(), 0);
    let refreshed = drive(client.refresh_node_list(), &client, &nodes)??;
    assert!(refreshed.is_none());
    assert!(client.node_list().is_none());
    assert_eq!(nodes.opens(), [] as [String; 0]);
    client.close();
    assert!(matches!(
        drive(client.refresh_node_list(), &client, &nodes)?,
        Err(scp_client::ClientError::ClientClosed)
    ));
    Ok(())
}

// --- the deadlines and close ---------------------------------------------

/// The time a scripted node takes to answer: just inside the page deadline.
const SLOW: Duration = Duration::from_secs(29);

/// §9.18.17: a source that sends a frame answering no page inside every
/// page deadline is dropped at the deadline counted from the send, which
/// no received frame restarts; the refresh ends, the cadence sleeps its
/// interval, and the next interval refreshes again.
///
/// Mutant: the reader restarts the page's sleep on every frame the socket
/// receives, so the page never passes its deadline and the cadence never
/// sleeps.
#[test]
fn a_source_chattering_inside_the_deadline_is_dropped_at_it() -> TestResult {
    let ctx = Ctx::new(&op(0x10)?)?;
    let nodes = Scripted::default();
    nodes.stall(NODE);
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    assert_eq!(settle(&timer, &client, &nodes)?, 1);
    assert_eq!(list_queries(&nodes, &ctx), 1);
    let socket = nodes.last_socket()?;
    timer.advance(SLOW);
    client.handle_node_frame(socket, &unrelated_frame()?)?;
    timer.run();
    assert_eq!(interval_sleeps(&timer), 0, "the page is still in flight");
    timer.advance(PAGE_DEADLINE.saturating_sub(SLOW));
    client.handle_node_frame(socket, &unrelated_frame()?)?;
    assert_eq!(settle(&timer, &client, &nodes)?, 1);
    assert_eq!(interval_sleeps(&timer), 1, "the page passed its deadline");
    assert_eq!(timer.failures(), [] as [NodeListReadError; 0]);
    assert!(nodes.closes().contains(&socket));
    timer.advance(INTERVAL);
    settle(&timer, &client, &nodes)?;
    assert_eq!(list_queries(&nodes, &ctx), 2, "the next interval refreshed");
    Ok(())
}

/// §9.7.4.2 R9, §9.18.17: a source that answers each page 29 seconds after
/// it is asked, inside the page deadline, is dropped at the walk deadline:
/// four pages in, the fifth gets what remains of `WALK_DEADLINE` and passes
/// it, and the walk ends unexhausted with `WalkDeadline`.
///
/// Mutant: the run gives every page the whole page deadline, so the walk
/// reads every page and ends exhausted.
#[test]
fn a_source_slow_inside_the_deadline_is_dropped_at_the_walk_deadline() -> TestResult {
    let ctx = Ctx::new(&op(0x10)?)?;
    let nodes = Scripted::default();
    let list_id = node_list_routing_id(&ctx.genesis_hash());
    for at in 0u16..700 {
        nodes.serve(NODE, list_id, at.to_be_bytes().to_vec());
    }
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let timer = ManualTimer::default();
    let mut cx = Context::from_waker(Waker::noop());
    let mut refresh = pin!(reader.refresh_node_list(&timer));
    let mut answered = 0;
    let report = loop {
        if let Poll::Ready(report) = refresh.as_mut().poll(&mut cx) {
            break report?;
        }
        let frames = nodes.take_outbox();
        timer.advance(SLOW);
        if let Poll::Ready(report) = refresh.as_mut().poll(&mut cx) {
            break report?;
        }
        for (socket, frame) in frames {
            client.handle_node_frame(socket, &frame)?;
        }
        answered += 1;
        if answered > 10 {
            return Err("the walk ran past its deadline".into());
        }
    };
    assert_eq!(answered, 4);
    assert_eq!(list_queries(&nodes, &ctx), 5);
    // The walk ran 116 s on the timer's clock by the fifth query, so the
    // fifth page had 4 s of the walk left.
    assert_eq!(timer.now(), SLOW * 5);
    assert!(SLOW * 4 < WALK_DEADLINE && SLOW * 5 > WALK_DEADLINE);
    assert!(
        report
            .unexhausted
            .iter()
            .any(|short| short.url.as_str() == NODE
                && short.routing_id == list_id
                && short.exhaustion == scp_kel::SourceExhaustion::StoppedAtFetchBound
                && short.failure == Some(ReadFailure::WalkDeadline))
    );
    Ok(())
}

/// `ScpClient::close` during the cadence's refresh: the refresh in flight
/// fails `Closed`, which ends the cadence's task, the socket it opened is
/// closed through the port, and no interval refreshes again; a caller's
/// refresh after the close fails with `ClientClosed`.
///
/// Mutant: `close` closes the sockets and leaves the inbox open, so the
/// cadence's next interval queries the node.
#[test]
fn closing_the_client_mid_refresh_ends_the_cadence() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    assert_eq!(timer.run(), 1);
    let socket = nodes.last_socket()?;
    let queries = locked(&nodes.0.queries).len();
    client.close();
    assert_eq!(nodes.closes(), vec![socket]);
    for (socket, frame) in nodes.take_outbox() {
        client.handle_node_frame(socket, &frame)?;
    }
    assert_eq!(timer.run(), 0, "the cadence's task ended");
    assert_eq!(timer.failures(), [] as [NodeListReadError; 0]);
    assert_eq!(interval_sleeps(&timer), 0);
    timer.advance(INTERVAL);
    assert_eq!(timer.run(), 0);
    assert_eq!(locked(&nodes.0.queries).len(), queries);
    assert!(client.node_list().is_none());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        pin!(client.refresh_node_list()).poll(&mut cx),
        Poll::Ready(Err(scp_client::ClientError::ClientClosed))
    ));
    assert_eq!(locked(&nodes.0.queries).len(), queries);
    Ok(())
}

/// A caller's refresh in flight when the client closes fails with
/// `ClientClosed` and persists nothing.
///
/// Mutant: the reader reads the close as a failed page and finishes the
/// refresh.
#[test]
fn closing_the_client_fails_a_callers_refresh() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    let mut cx = Context::from_waker(Waker::noop());
    let mut manual = pin!(client.refresh_node_list());
    assert!(manual.as_mut().poll(&mut cx).is_pending());
    client.close();
    assert!(matches!(
        manual.as_mut().poll(&mut cx),
        Poll::Ready(Err(scp_client::ClientError::ClientClosed))
    ));
    assert!(client.node_list().is_none());
    assert_eq!(nodes.closes().len(), 1);
    Ok(())
}

/// `ScpClient::close` while the cadence sleeps its interval: the interval
/// passes and the cadence's task ends with no query sent and no socket
/// opened.
///
/// Mutant: the cadence checks no close before its next refresh.
#[test]
fn closing_the_client_between_refreshes_ends_the_cadence() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let timer = Arc::new(ManualTimer::default());
    let client = cadenced(&nodes, &timer, ctx.pointer(&[NODE])?)?;
    assert_eq!(settle(&timer, &client, &nodes)?, 1);
    let queries = locked(&nodes.0.queries).len();
    let opens = nodes.opens().len();
    client.close();
    timer.advance(INTERVAL);
    assert_eq!(timer.run(), 0);
    assert_eq!(locked(&nodes.0.queries).len(), queries);
    assert_eq!(nodes.opens().len(), opens);
    assert_eq!(client.node_list().map(|list| list.sequence()), Some(1));
    Ok(())
}

/// A sink that holds its first QUERY: it reports that it was entered,
/// then waits for the test's release before the scripted node takes the
/// QUERY, so the QUERY is recorded only once the release comes.
struct HeldSocket {
    inner: Arc<dyn RelaySink>,
    entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl RelaySink for HeldSocket {
    fn send(&self, frame: Vec<u8>) -> Result<(), String> {
        let entered = locked(&self.entered).take();
        if let Some(entered) = entered {
            entered.send(()).map_err(|e| e.to_string())?;
            locked(&self.release).recv().map_err(|e| e.to_string())?;
        }
        self.inner.send(frame)
    }
}

/// A port over `nodes` whose first socket holds its first QUERY.
struct Holding {
    nodes: Scripted,
    entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl NodeSocketPort for Holding {
    fn open(&self, url: &NodeUrl, socket: NodeSocketId) -> Result<Arc<dyn RelaySink>, String> {
        let inner = self.nodes.open(url, socket)?;
        let Some(release) = locked(&self.release).take() else {
            return Ok(inner);
        };
        Ok(Arc::new(HeldSocket {
            inner,
            entered: Mutex::new(locked(&self.entered).take()),
            release: Mutex::new(release),
        }))
    }

    fn close(&self, socket: NodeSocketId) {
        self.nodes.close(socket);
    }
}

/// `ScpClient::close` on one thread while a refresh on another thread is
/// sending its QUERY: the close waits until the QUERY is sent, and when it
/// returns the socket the QUERY went out on is closed and no QUERY goes
/// out after it, on the injected clock's next interval included.
///
/// Mutant: `send_query` takes no gate, so the close returns while the
/// QUERY is held and the QUERY is sent after the close returned.
#[test]
fn a_close_on_another_thread_waits_for_the_query_being_sent() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let nodes = Scripted::default();
    serve_node(&nodes, &ctx, &a, &[LISTED_A])?;
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let timer = Arc::new(ManualTimer::default());
    let client = ScpClient::with_node_list_pointer(
        ScpClientConfig {
            signer: Arc::new(LocalSigner::active(DID)),
            storage: Arc::new(MemoryStorage::new()),
            clock: Arc::new(TestClock::new(NOW_SECS)),
            relay_sink: Arc::new(NoParticipantSocket),
            node_sockets: Arc::new(Holding {
                nodes: nodes.clone(),
                entered: Mutex::new(Some(entered_tx)),
                release: Mutex::new(Some(release_rx)),
            }),
            timer: Arc::clone(&timer) as Arc<dyn NodeListTimer>,
        },
        ctx.pointer(&[NODE])?,
    )?;
    let (client, nodes_ref) = (&client, &nodes);
    // The refresh keeps its future until the close returned, so the
    // future's drop, which closes the sockets the refresh holds, cannot
    // stand in for the close.
    let (finish_tx, finish) = std::sync::mpsc::channel::<()>();
    let (held, waited, seen, polled) = std::thread::scope(|scope| {
        let refresh = scope.spawn(move || {
            let mut cx = Context::from_waker(Waker::noop());
            let mut future = pin!(client.refresh_node_list());
            let polled = matches!(
                future.as_mut().poll(&mut cx),
                Poll::Pending | Poll::Ready(Err(scp_client::ClientError::ClientClosed))
            );
            let finished = finish.recv().is_err();
            polled && finished
        });
        let held = entered.recv_timeout(Duration::from_secs(30)).is_ok();
        let (returned_tx, returned) = std::sync::mpsc::channel::<()>();
        let closer = scope.spawn(move || {
            client.close();
            let seen = (locked(&nodes_ref.0.queries).len(), nodes_ref.closes());
            drop(returned_tx);
            seen
        });
        // The closer drops its sender once `close` returns, so a close
        // that returns while the QUERY is held ends this wait early.
        let waited = matches!(
            returned.recv_timeout(Duration::from_millis(200)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        let released = release.send(());
        let seen = closer.join();
        drop(finish_tx);
        (held && released.is_ok(), waited, seen, refresh.join())
    });
    assert!(held, "the refresh's first QUERY was held");
    assert!(waited, "the close waited for the QUERY being sent");
    assert!(
        polled.is_ok_and(|polled| polled),
        "the refresh waits or fails closed"
    );
    let (queries, closes) = seen.map_err(|_| "the closer panicked")?;
    assert_eq!(
        queries, 1,
        "the held QUERY went out before the close returned"
    );
    let opened: Vec<NodeSocketId> = locked(&nodes.0.opens).iter().map(|(_, id)| *id).collect();
    assert_eq!(opened.len(), 1);
    assert_eq!(
        closes, opened,
        "every socket was closed when the close returned"
    );
    timer.advance(INTERVAL);
    assert_eq!(timer.run(), 0, "the cadence's task ended");
    assert_eq!(locked(&nodes.0.queries).len(), queries);
    assert_eq!(nodes.opens().len(), 1);
    Ok(())
}

/// Two readers over one store, as two tabs over one database: the stale
/// reader read record 1; the current reader then adopted record 2 and
/// persisted it with the operator floors. The stale reader's refresh, served
/// only record 1, cannot write record 1 over record 2
/// (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage
/// In-Process"): the store refuses it, the stale reader then holds the stored
/// state, and a reader rebuilt over the store holds record 2 and the floors
/// the current reader persisted.
///
/// Mutant: `refresh_node_list` writes with `put`; the stale reader persists
/// record 1, and the next launch admits the superseded list.
#[test]
fn a_stale_reader_cannot_write_an_older_node_list_over_a_newer_one() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let pointer = ctx.pointer(&[NODE])?;
    let routing = node_list_routing_id(&ctx.genesis_hash());
    let old_nodes = Scripted::default();
    serve_log(&old_nodes, NODE, &a)?;
    old_nodes.serve(NODE, routing, ctx.record(&a, 1, &[LISTED_A])?);
    let new_nodes = Scripted::default();
    serve_log(&new_nodes, NODE, &a)?;
    new_nodes.serve(NODE, routing, ctx.record(&a, 1, &[LISTED_A])?);
    new_nodes.serve(NODE, routing, ctx.record(&a, 2, &[LISTED_A, LISTED_B])?);
    let sequence =
        |reader: &NodeListReader| reader.node_list().map(|list| list.record().sequence());

    // The readers share `storage`. Each reads through the inbox of a client
    // over a store of its own, since a store admits one client.
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let beside = |nodes: &Scripted| -> TestResult<(ScpClient, NodeListReader)> {
        let own: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
        let (client, _) = browser(nodes, &own, pointer.clone(), Vec::new())?;
        let reader = reader_over(&client, nodes, &storage, pointer.clone(), Vec::new())?;
        Ok((client, reader))
    };
    let (first_client, first) = beside(&old_nodes)?;
    drive(
        first.refresh_node_list(&ManualTimer::default()),
        &first_client,
        &old_nodes,
    )??;
    assert_eq!(sequence(&first), Some(1));

    let (stale_client, stale) = beside(&old_nodes)?;
    assert_eq!(sequence(&stale), Some(1), "the stale reader read record 1");
    let (current_client, current) = beside(&new_nodes)?;
    drive(
        current.refresh_node_list(&ManualTimer::default()),
        &current_client,
        &new_nodes,
    )??;
    assert_eq!(sequence(&current), Some(2));
    let newer = current.held();

    let refused = drive(
        stale.refresh_node_list(&ManualTimer::default()),
        &stale_client,
        &old_nodes,
    )?;
    assert!(
        matches!(refused, Err(NodeListReadError::Superseded(_))),
        "the stale write is refused"
    );
    assert_eq!(
        stale.held(),
        newer,
        "the stale reader holds the stored state"
    );

    let (_rebuilt_client, rebuilt) = beside(&old_nodes)?;
    assert!(rebuilt.load_refusal().is_none());
    assert_eq!(
        rebuilt.held(),
        newer,
        "the store keeps record 2 and its floors"
    );
    assert_eq!(sequence(&rebuilt), Some(2));
    Ok(())
}
