//! The browser client's node-list refresh (`09-security-model.md` §9.6.3,
//! "The fetch"), over a scripted node set that answers each QUERY frame the
//! client's socket sink takes with the BLOB frames and the `query_complete`
//! EVENT a node sends, which the test hands to `ScpClient::handle_node_frame`
//! with the URL of the socket that received them.
//!
//! The scripted nodes answer QUERY only: the node-list refresh opens no
//! subscription, so the relay model of `tests/common` (subscriptions,
//! publisher echo, backfill) has nothing to model here.
#![cfg(feature = "testing")]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use scp_client::{
    LocalSigner, MemoryStorage, NodeListReader, NodeListReaderConfig, NodePageError, NodeSocketEnd,
    NodeSocketPort, NodeSocketSource, NodeSocketSourceConfig, RelaySink, ScpClient, Storage,
};
use scp_clock::{Clock, TestClock};
use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::NodeUrl;
use scp_kel::{RoutingKind, node_list_routing_id, routing_id};
use scp_protocol::context::chain::{RecordSigRequest, RecordSigRequestConfig, SigningAssignment};
use scp_protocol::context::genesis::{OperatorSet, ReaderGenesis, genesis_hash_from_commitment};
use scp_protocol::context::host_assignment::{HostAssignment, current_assignment};
use scp_protocol::context::submission::HeldGenesis;
use scp_protocol::node::address::AddressRefusal;
use scp_protocol::node::{
    NodeListConfig, NodeListPointer, NodeListRecord, NodeListSource, NodeListState, PageBlob,
    PageQuery, RefreshOutcome, RefreshRun, encode_key_event_frame,
};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, point};
use scp_relay_client::{ClientMessage, NodeEvent, RelayMessage};
use sha2::{Digest, Sha256};

const NODE: &str = "wss://n.example.com/scp/v1";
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
/// and closed, the QUERY frames it sent, and the answer frames not yet
/// handed to the client, each with the URL of the socket it arrived on.
#[derive(Default)]
struct Nodes {
    served: Mutex<Served>,
    opens: Mutex<Vec<String>>,
    closes: Mutex<Vec<String>>,
    queries: Mutex<Vec<String>>,
    outbox: Mutex<Vec<(String, Vec<u8>)>>,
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
            .map(|blobs| {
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
            .unwrap_or_default()
    }

    fn opens(&self) -> Vec<String> {
        locked(&self.0.opens).clone()
    }

    fn take_outbox(&self) -> Vec<(String, Vec<u8>)> {
        std::mem::take(&mut *locked(&self.0.outbox))
    }
}

/// The sink of one scripted socket: each QUERY it takes queues the node's
/// answer frames.
struct ScriptedSocket {
    url: String,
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
        locked(&self.nodes.0.queries).push(self.url.clone());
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
        locked(&self.nodes.0.outbox)
            .extend(frames.into_iter().map(|frame| (self.url.clone(), frame)));
        Ok(())
    }
}

impl NodeSocketPort for Scripted {
    fn open(&self, url: &NodeUrl) -> Result<Arc<dyn RelaySink>, String> {
        locked(&self.0.opens).push(url.as_str().to_owned());
        Ok(Arc::new(ScriptedSocket {
            url: url.as_str().to_owned(),
            nodes: self.clone(),
        }))
    }

    fn close(&self, url: &NodeUrl) {
        locked(&self.0.closes).push(url.as_str().to_owned());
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

    fn pointer(&self, bootstrap: &[&str]) -> TestResult<NodeListPointer> {
        Ok(NodeListPointer {
            genesis_hash: self.genesis_hash(),
            bootstrap: bootstrap
                .iter()
                .map(|url| NodeUrl::new(url))
                .collect::<Result<_, _>>()?,
            min_list_sequence: 1,
        })
    }

    /// The record at `sequence` naming `urls`, carrying `op`'s assignment of
    /// its host pair and signed under it through `RecordSigRequest`.
    fn record(&self, op: &Op, sequence: u64, urls: &[&str]) -> TestResult<Vec<u8>> {
        let mut assignment = HostAssignment {
            operator: op.log.identifier,
            assign_seq: 0,
            host_key: point(op.host),
            host_wrap_key: point(op.host.wrapping_add(1)),
            key_state_head: op.log.head,
            signature: [0; 64],
        };
        assignment.signature = sign_prehash_rfc6979(
            &key(op.active),
            &assignment.assignment_digest(&self.genesis_hash()),
        )?;
        let mut record = NodeListRecord::new(NodeListConfig {
            operator_set: self.set,
            rest_digest: self.rest,
            sequence,
            assignments: vec![assignment],
            urls: urls
                .iter()
                .map(|url| NodeUrl::new(url))
                .collect::<Result<_, _>>()?,
        })?;
        let held = HeldGenesis::for_testing(self.genesis_hash());
        let state = op.log.resolved()?;
        let current = current_assignment(
            ReaderGenesis::Held(&held),
            &[assignment.accept_current(ReaderGenesis::Held(&held), &state)?],
            &state,
        )?;
        let request = RecordSigRequest::new(RecordSigRequestConfig {
            record: &record,
            assignment: SigningAssignment::Current(&current),
            operator_state: &state,
        })?;
        let signature = sign_prehash_rfc6979(&key(op.host), &request.digest())?;
        record.push_signature(request.signed(signature)?)?;
        Ok(record.encode_frame())
    }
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
/// over its inbox accepting under `pointer`, with no URL configured.
fn browser(
    nodes: &Scripted,
    storage: &Arc<dyn Storage>,
    pointer: NodeListPointer,
    configured: Vec<NodeUrl>,
) -> TestResult<(ScpClient, NodeListReader)> {
    let clock: Arc<dyn Clock> = Arc::new(TestClock::new(NOW_SECS));
    let client = ScpClient::new(
        Arc::new(LocalSigner::active(DID)),
        Arc::clone(storage),
        Arc::clone(&clock),
        Arc::new(NoParticipantSocket),
    )?;
    let reader = NodeListReader::with_pointer(NodeListReaderConfig {
        storage: Arc::clone(storage),
        clock,
        source: NodeSocketSource::new(NodeSocketSourceConfig {
            inbox: client.node_inbox(),
            sockets: Arc::new(nodes.clone()),
            configured,
        }),
        pointer,
    })?;
    Ok((client, reader))
}

/// Polls `future` to its end, handing the client every frame the scripted
/// nodes queued, under the URL of the socket it arrived on, whenever the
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
        for (url, frame) in frames {
            client.handle_node_frame(&NodeUrl::new(&url)?, &frame)?;
        }
    }
    Err("the refresh did not end".into())
}

/// The state the native driver ends on: `NodeNetwork::refresh_node_list`'s
/// loop over the same served blobs, the procedure fed each page as the port
/// answers it.
fn native(nodes: &Scripted, pointer: &NodeListPointer) -> TestResult<NodeListState> {
    let mut state = NodeListState::default();
    let mut run = RefreshRun::new(pointer, &state);
    let mut cx = Context::from_waker(Waker::noop());
    while let Some(request) = run.next_request() {
        let Poll::Ready(page) = pin!(nodes.query_page(&request.url, request.query)).poll(&mut cx)
        else {
            return Err("the scripted port answers at once".into());
        };
        run.feed(page)?;
    }
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(NOW_SECS);
    run.finish(&mut state, now);
    Ok(state)
}

// --- the tests -------------------------------------------------------------

/// Row F44: a refresh over the browser socket adopts the record the native
/// driver adopts from the same served frames, persists it, and a reader
/// rebuilt over the same storage holds it before any fetch (the native
/// path's F39).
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
    let report = drive(reader.refresh_node_list(), &client, &nodes)??;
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
    assert_eq!(*locked(&nodes.0.closes), vec![NODE.to_owned()]);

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
    let report = drive(reader.refresh_node_list(), &client, &nodes)??;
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
    for url in ["ws://127.0.0.1:1/scp/v1", "ws://[::ffff:10.0.0.5]/scp/v1"] {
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
    assert!(nodes.opens().is_empty());
    assert!(locked(&nodes.0.queries).is_empty());

    // A refresh whose sources are those literals opens nothing either, and
    // reports each source short with the refusal.
    let (client, reader) = browser(
        &nodes,
        &storage,
        ctx.pointer(&["ws://127.0.0.1:1/scp/v1", "ws://[::ffff:10.0.0.5]/scp/v1"])?,
        Vec::new(),
    )?;
    let report = drive(reader.refresh_node_list(), &client, &nodes)??;
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: None }
    );
    assert_eq!(report.unexhausted.len(), 2);
    assert!(
        report.unexhausted.iter().all(|short| short.failure
            == Some(NodePageError::Refused(AddressRefusal::NotGloballyReachable)))
    );
    assert!(nodes.opens().is_empty());
    Ok(())
}

/// Row F45: a host name reaches the socket port unjudged, and a literal the
/// deployer configured skips the refusal (`09-security-model.md` §9.13).
///
/// Mutant (run alone, then restored): `NodeSocketSource::judge` refuses
/// every host name that is not configured; the name never reaches the port,
/// and this test fails with every other test whose node has a name.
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
    // The second open closed the first socket.
    assert_eq!(*locked(&nodes.0.closes), vec![name.as_str().to_owned()]);
    Ok(())
}

/// A socket the embedder reports ended fails the page in flight there with
/// the cause the embedder names, and a page the node answers `ERR` fails
/// with the code; neither is read as an empty page.
#[test]
fn ended_socket_and_err_fail_the_page() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let query = PageQuery {
        routing_id: [7; 32],
        after: None,
    };
    let mut cx = Context::from_waker(Waker::noop());

    let mut page = pin!(reader.source().query_page(&url, query));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    client.node_socket_ended(&url, NodeSocketEnd::Timeout);
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Timeout))
    );

    let mut page = pin!(reader.source().query_page(&url, query));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    let ref_id = format!("n{}", 1);
    client.handle_node_frame(
        &url,
        &RelayMessage::Err {
            ref_id: Some(ref_id),
            code: 4290,
            msg: "slow down".to_owned(),
        }
        .to_bytes()?,
    )?;
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Rejected { code: 4290 }))
    );
    // The timeout dropped the socket record, so the second page opened a
    // socket again.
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
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let (client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let routing = [7; 32];
    let query = PageQuery {
        routing_id: routing,
        after: None,
    };
    let mut cx = Context::from_waker(Waker::noop());
    let blob = |blob_id: [u8; 32]| RelayMessage::Blob {
        routing_id: routing,
        blob_id,
        recipient_hint: None,
        blob_ttl: None,
        stored_at: 1,
        blob: b"served".to_vec(),
    };

    let mut page = pin!(reader.source().query_page(&url, query));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    client.handle_node_frame(&url, &blob([0; 32]).to_bytes()?)?;
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Malformed))
    );

    let mut page = pin!(reader.source().query_page(&url, query));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    client.handle_node_frame(&url, &blob(Sha256::digest(b"served").into()).to_bytes()?)?;
    client.handle_node_frame(
        &url,
        &RelayMessage::Event {
            ref_id: Some("n1".to_owned()),
            event: NodeEvent::QueryComplete { count: 2 },
        }
        .to_bytes()?,
    )?;
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::CountMismatch {
            served: 1,
            count: 2
        }))
    );
    Ok(())
}

/// A node-list page takes a frame only from the socket it was sent on
/// (`09-security-model.md` §9.6.3, reading from more than one source): a
/// BLOB at the page's routing id, a `query_complete` and an `ERR` with the
/// page's `ref`, each handed in through `handle_relay_frame` or under
/// another node socket's URL, leave the page unsettled, and the page then
/// settles from its own socket's frames alone.
///
/// Mutants (each run alone, then restored): `NodeInbox::take` drops the URL
/// comparison, and the other socket's BLOB and `query_complete` settle the
/// page; `handle_relay_frame` offers its frames to the inbox again, and the
/// participant socket's BLOB and `query_complete` settle the page.
#[test]
fn page_takes_frames_only_from_its_own_socket() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let (mut client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let other = NodeUrl::new(LISTED_A)?;
    let routing = [7; 32];
    let query = PageQuery {
        routing_id: routing,
        after: None,
    };
    let mut cx = Context::from_waker(Waker::noop());
    let served = PageBlob {
        blob_id: Sha256::digest(b"served").into(),
        stored_at: 1,
        blob: b"served".to_vec(),
    };
    let blob = RelayMessage::Blob {
        routing_id: routing,
        blob_id: served.blob_id,
        recipient_hint: None,
        blob_ttl: None,
        stored_at: served.stored_at,
        blob: served.blob.clone(),
    }
    .to_bytes()?;
    let complete = |count| {
        RelayMessage::Event {
            ref_id: Some("n0".to_owned()),
            event: NodeEvent::QueryComplete { count },
        }
        .to_bytes()
    };
    let err = RelayMessage::Err {
        ref_id: Some("n0".to_owned()),
        code: 4290,
        msg: "slow down".to_owned(),
    }
    .to_bytes()?;

    let mut page = pin!(reader.source().query_page(&url, query));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    // The scripted node's own answer is set aside; this test speaks for it.
    nodes.take_outbox();

    // The participant socket: the BLOB's routing id names no context and
    // `query_complete` is a control frame, so both are dropped; the `ERR`
    // reaches the participant path's diagnostic, not the page.
    client.handle_relay_frame(&blob)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    client.handle_relay_frame(&complete(0)?)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    assert!(client.handle_relay_frame(&err).is_err());
    assert!(page.as_mut().poll(&mut cx).is_pending());

    // Another node socket.
    for frame in [&blob, &complete(0)?, &err] {
        client.handle_node_frame(&other, frame)?;
        assert!(page.as_mut().poll(&mut cx).is_pending());
    }

    // The page's own socket: one BLOB, then a count of one, so no frame
    // above was counted.
    client.handle_node_frame(&url, &blob)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    client.handle_node_frame(&url, &complete(1)?)?;
    assert_eq!(page.as_mut().poll(&mut cx), Poll::Ready(Ok(vec![served])));
    Ok(())
}

/// A frame from a node socket that the page in flight does not take is
/// dropped and reaches no participant handler: an `ERR` under a `ref` the
/// page does not carry, which the participant path reports as a transport
/// error, is accepted silently on the page's socket, and the page stays
/// unsettled.
///
/// Mutant (run alone, then restored): `handle_node_frame` passes an untaken
/// frame on to `handle_relay_frame`, and the `ERR` comes back as an error;
/// `page_takes_frames_only_from_its_own_socket` fails under it too.
#[test]
fn untaken_node_frame_reaches_no_participant_handler() -> TestResult {
    let nodes = Scripted::default();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let a = op(0x10)?;
    let ctx = Ctx::new(&a)?;
    let (mut client, reader) = browser(&nodes, &storage, ctx.pointer(&[NODE])?, Vec::new())?;
    let url = NodeUrl::new(NODE)?;
    let query = PageQuery {
        routing_id: [7; 32],
        after: None,
    };
    let mut cx = Context::from_waker(Waker::noop());
    let stray = RelayMessage::Err {
        ref_id: Some("x9".to_owned()),
        code: 4290,
        msg: "slow down".to_owned(),
    }
    .to_bytes()?;
    // The participant path reports this frame.
    assert!(client.handle_relay_frame(&stray).is_err());

    let mut page = pin!(reader.source().query_page(&url, query));
    assert!(page.as_mut().poll(&mut cx).is_pending());
    nodes.take_outbox();
    client.handle_node_frame(&url, &stray)?;
    assert!(page.as_mut().poll(&mut cx).is_pending());
    // With no page in flight the frame is dropped too.
    client.node_socket_ended(&url, NodeSocketEnd::Closed);
    assert_eq!(
        page.as_mut().poll(&mut cx),
        Poll::Ready(Err(NodePageError::Closed))
    );
    client.handle_node_frame(&url, &stray)?;
    // A frame that is no node frame is a typed codec error.
    assert!(client.handle_node_frame(&url, b"not a frame").is_err());
    Ok(())
}
