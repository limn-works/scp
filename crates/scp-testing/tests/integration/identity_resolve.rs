//! `NodeNetwork::resolve`, `read_service_record` and `observe` over
//! `NodeReader` against `scp_testing`'s adversarial nodes, through the real
//! `NodeClient` over loopback `WebSocket`s (`03-identity.md` §3.10.4,
//! §3.10.10, §3.10.13; `09-security-model.md` §9.7.4.2 R9, R10, R11,
//! §9.7.4.3, §9.18.17).

use scp_protocol::crypto::anchored_key::FreshState;
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use std::time::SystemTime;

use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};
use scp_did::{
    CustodyType, EntryRole, Identifier, KeyAlgorithm, KeyCondition, KeyEntry, KeyRole, NodeUrl,
};
use scp_identity::backend::IdentityBackend;
use scp_identity::network::{
    ChainRelation, EntryReach, IdentityForkObserved, NodeNetwork, OwnDiscardClass, WellKnownSource,
};
use scp_kel::constants::MAX_EVENTS_PER_FRAME;
use scp_kel::{
    CheckStep, EventPreimage, KeyStateFields, KeyStateSnapshot, ResolutionVerdict, RoutingKind,
    SignatureForm, SignerGroup, encode_preimage, node_list_routing_id, routing_id,
};
use scp_node::public_records::PublicRecordTerms;
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::in_memory::InMemoryStorage;
use scp_protocol::context::chain::{RecordSigRequest, RecordSigRequestConfig, SigningAssignment};
use scp_protocol::context::genesis::{OperatorSet, ReaderGenesis, genesis_hash_from_commitment};
use scp_protocol::context::host_assignment::{HostAssignment, current_assignment};
use scp_protocol::context::submission::HeldGenesis;
use scp_protocol::node::{
    HeadProvenance, NodeListConfig, NodeListPointer, NodeListPointerConfig, NodeListRecord,
    NodeListSource, NodePublisher, PageBlob, PageQuery, PublishAnswer, SCP_NODE_TYPE, ServiceEntry,
    ServiceRecord, ServiceRecordRejection, ServiceRecordVerdict, encode_key_event_frame,
    encode_service_record, encode_service_record_frame,
};
use scp_protocol::test_kel::{
    Identity, Inception, TestResult, host_point, incept, incept_from, key, point,
};
use scp_relay_client::BlobLifetime;
use scp_testing::nodes::{AdversarialNode, AdversarialNodeConfig, NodePolicy, UnadmittedRecord};
use scp_transport::native::node_client::{NodeClient, NodeClientConfig, Publish, SystemResolver};
use scp_transport::native::node_reader::NodeReader;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The request deadline every reader's client runs under, so a silent node
/// fails within the test.
const DEADLINE: Duration = Duration::from_secs(2);

const HOST: (u8, u8) = (0x13, 0x14);
const ACTIVE: u8 = 0x11;

/// The subject identity's seeds: root, `#active`, next.
const SUBJECT: (u8, u8, u8) = (0x40, 0x41, 0x42);

// --- the node list ---------------------------------------------------------

fn operator() -> TestResult<Identity> {
    incept(0x10, ACTIVE, 0x12)?.install_hosts(&[HOST])
}

struct Ctx {
    set: OperatorSet,
    rest: [u8; 32],
}

impl Ctx {
    fn new(operator: &Identifier) -> TestResult<Self> {
        Ok(Self {
            set: OperatorSet::new(1, &[*operator], *operator)?,
            rest: [0x5d; 32],
        })
    }

    fn genesis_hash(&self) -> [u8; 32] {
        genesis_hash_from_commitment(&self.set, &self.rest)
    }

    /// The record at sequence 1 naming `urls`, signed under `log`'s host.
    fn record(&self, log: &Identity, urls: &[NodeUrl]) -> TestResult<Vec<u8>> {
        let mut assignment = HostAssignment {
            operator: log.identifier,
            assign_seq: 0,
            host_key: host_point(HOST.0),
            host_wrap_key: host_point(HOST.1),
            key_state_head: log.head,
            signature: [0; 64],
        };
        assignment.signature = sign_prehash_rfc6979(
            &key(ACTIVE),
            &assignment.assignment_digest(&self.genesis_hash()),
        )?;
        let mut urls = urls.to_vec();
        urls.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let mut record = NodeListRecord::new(NodeListConfig {
            operator_set: self.set,
            rest_digest: self.rest,
            sequence: 1,
            assignments: vec![assignment],
            urls,
        })?;
        let held = HeldGenesis::for_testing(self.genesis_hash());
        let state = log.resolved()?;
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
        let signature = sign_prehash_rfc6979(&key(HOST.0), &request.digest())?;
        record.push_signature(request.signed(signature)?)?;
        Ok(record.encode_frame())
    }
}

async fn node(policy: NodePolicy) -> TestResult<AdversarialNode> {
    Ok(AdversarialNode::start(AdversarialNodeConfig {
        terms: PublicRecordTerms::UNCONFIGURED,
        policy,
    })
    .await?)
}

/// A client that dials `configured`: `NodeClient` dials a loopback address
/// only where its configuration names it, so every node a test reads is
/// named here.
fn client(configured: Vec<NodeUrl>) -> NodeClient {
    NodeClient::new(NodeClientConfig {
        configured,
        resolver: Arc::new(SystemResolver::new()),
    })
    .with_request_deadline(DEADLINE)
}

async fn publish(node: &AdversarialNode, routing: [u8; 32], blob: Vec<u8>) -> TestResult {
    let mut config_client = NodeClient::new(NodeClientConfig {
        configured: vec![node.url()],
        resolver: Arc::new(SystemResolver::new()),
    });
    config_client = config_client.with_request_deadline(Duration::from_secs(10));
    config_client
        .link(&node.url())
        .await?
        .publish(Publish {
            routing_id: routing,
            recipient_hint: None,
            lifetime: BlobLifetime::Retained,
            delete_token_hash: None,
            write_key: None,
            blob,
        })
        .await?;
    Ok(())
}

/// One key-event frame of `log`'s units from `from` on.
fn frame_from(log: &Identity, from: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = log.units()[from..].iter().map(Vec::as_slice).collect();
    Ok(encode_key_event_frame(
        &log.identifier,
        u64::try_from(from)?,
        &units,
    )?)
}

/// Publishes `log`'s units from `from` on to `node` in frames of at most
/// `MAX_EVENTS_PER_FRAME` events, the bound a frame's encoder and every
/// node's admission apply (spec 09 §9.18.17).
async fn publish_log(node: &AdversarialNode, log: &Identity, from: usize) -> TestResult {
    let per_frame = usize::try_from(MAX_EVENTS_PER_FRAME)?;
    let units = log.units();
    let mut start = from;
    while start < units.len() {
        let end = units.len().min(start + per_frame);
        let chunk: Vec<&[u8]> = units[start..end].iter().map(Vec::as_slice).collect();
        let frame = encode_key_event_frame(&log.identifier, u64::try_from(start)?, &chunk)?;
        publish(
            node,
            routing_id(RoutingKind::KeyEvents, &log.identifier),
            frame,
        )
        .await?;
        start = end;
    }
    Ok(())
}

/// Every page a [`Counted`] served: its node's URL, the routing id it was
/// asked for, and its blob ids.
type Pages = Arc<Mutex<Vec<(String, [u8; 32], Vec<[u8; 32]>)>>>;

/// A port over `NodeReader` that records every page it served, so a test
/// counts QUERYs and blobs per node.
struct Counted {
    reader: NodeReader,
    pages: Pages,
}

impl NodeListSource for Counted {
    type Error = <NodeReader as NodeListSource>::Error;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, Self::Error>> + Send {
        let routing = query.routing_id;
        let page = self.reader.query_page(url, query);
        let pages = Arc::clone(&self.pages);
        let url = url.as_str().to_owned();
        async move {
            let page = page.await;
            if let Ok(blobs) = &page {
                pages.lock().unwrap_or_else(PoisonError::into_inner).push((
                    url,
                    routing,
                    blobs.iter().map(|blob| blob.blob_id).collect(),
                ));
            }
            page
        }
    }
}

impl WellKnownSource for Counted {
    type FetchError = <NodeReader as WellKnownSource>::FetchError;

    fn well_known(
        &self,
        url: &NodeUrl,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::FetchError>> + Send {
        self.reader.well_known(url)
    }
}

impl NodePublisher for Counted {
    type PublishError = <NodeReader as NodePublisher>::PublishError;

    fn publish_retained(
        &self,
        url: &NodeUrl,
        routing_id: [u8; 32],
        blob: Vec<u8>,
    ) -> impl Future<Output = Result<PublishAnswer, Self::PublishError>> + Send {
        self.reader.publish_retained(url, routing_id, blob)
    }
}

type Store = Arc<EncryptingAdapter<InMemoryStorage>>;
type Network = NodeNetwork<Store, Counted>;

/// The bootstrap node and the network that adopted a list naming `listed`.
struct Setup {
    _bootstrap: AdversarialNode,
    net: Network,
    pages: Pages,
    store: Store,
    pointer: NodeListPointer,
    /// Every URL the network's client dials.
    configured: Vec<NodeUrl>,
}

/// A network whose client dials the bootstrap node, every URL of `listed`
/// and each of `unlisted`, which a test's service record names, and which
/// adopted a list naming `listed`.
async fn setup(listed: &[NodeUrl], unlisted: &[NodeUrl]) -> TestResult<Setup> {
    let log = operator()?;
    let ctx = Ctx::new(&log.identifier)?;
    let bootstrap = node(NodePolicy::Honest).await?;
    publish_log(&bootstrap, &log, 0).await?;
    let record = ctx.record(&log, listed)?;
    publish(
        &bootstrap,
        node_list_routing_id(&ctx.genesis_hash()),
        record,
    )
    .await?;
    // The node listens on loopback, so the pointer skips the two address
    // rules.
    let pointer = NodeListPointer::with_any_address(NodeListPointerConfig {
        genesis_hash: ctx.genesis_hash(),
        bootstrap: vec![bootstrap.url()],
        min_list_sequence: 1,
    })?;
    let store: Store = Arc::new(EncryptingAdapter::new(
        InMemoryStorage::new(),
        Zeroizing::new([3; 32]),
    ));
    let pages = Arc::new(Mutex::new(Vec::new()));
    let configured: Vec<NodeUrl> = std::iter::once(bootstrap.url())
        .chain(listed.iter().cloned())
        .chain(unlisted.iter().cloned())
        .collect();
    let net = NodeNetwork::with_pointer(
        Arc::clone(&store),
        Counted {
            reader: NodeReader::new(client(configured.clone())),
            pages: Arc::clone(&pages),
        },
        pointer.clone(),
    )
    .await?;
    net.node_list_fetch()
        .ok_or("no pointer")?
        .refresh_node_list()
        .await?;
    if net.node_list().is_none() {
        return Err("the list was not adopted".into());
    }
    Ok(Setup {
        _bootstrap: bootstrap,
        net,
        pages,
        store,
        pointer,
        configured,
    })
}

async fn honest_nodes(count: usize, log: &Identity) -> TestResult<Vec<AdversarialNode>> {
    let mut nodes = Vec::with_capacity(count);
    for _ in 0..count {
        let serving = node(NodePolicy::Honest).await?;
        publish_log(&serving, log, 0).await?;
        nodes.push(serving);
    }
    Ok(nodes)
}

fn urls(nodes: &[&AdversarialNode]) -> Vec<NodeUrl> {
    let mut urls: Vec<NodeUrl> = nodes.iter().map(|node| node.url()).collect();
    urls.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    urls
}

fn subject() -> TestResult<Identity> {
    incept(SUBJECT.0, SUBJECT.1, SUBJECT.2)
}

// --- criterion 8: sources and the floor ------------------------------------

/// Three listed nodes read to exhaustion meet the floor: `Adopted` with
/// `FloorRead`, each URL in `nodes_reached` and `exhausted` once.
#[tokio::test]
async fn floor_met_three_listed_exhausted() -> TestResult {
    let log = subject()?.rotate(0x43)?;
    let nodes = honest_nodes(3, &log).await?;
    let refs: Vec<&AdversarialNode> = nodes.iter().collect();
    let setup = setup(&urls(&refs), &[]).await?;
    let outcome = setup.net.resolve(&log.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: log.head,
            baseline_decreased: false
        }
    );
    assert_eq!(outcome.sources.nodes_reached, urls(&refs));
    assert_eq!(outcome.sources.exhausted, urls(&refs));
    assert_eq!(outcome.sources.unexhausted, [] as [NodeUrl; 0]);
    assert_eq!(outcome.sources.head_provenance, HeadProvenance::FloorRead);
    Ok(())
}

/// Two listed nodes served and the third answers no QUERY: below the floor,
/// `Inconclusive{BelowFloor}` with two read to exhaustion, and no head.
#[tokio::test]
async fn floor_not_met_two_of_three_listed() -> TestResult {
    let log = subject()?;
    let nodes = honest_nodes(2, &log).await?;
    let silent = node(NodePolicy::Silence {
        messages: scp_testing::nodes::Silenced::Queries,
    })
    .await?;
    let refs = vec![&nodes[0], &nodes[1], &silent];
    let setup = setup(&urls(&refs), &[]).await?;
    let outcome = setup.net.resolve(&log.identifier).await?;
    let ResolutionVerdict::Inconclusive {
        cause: scp_kel::InconclusiveCause::BelowFloor { exhausted, .. },
    } = outcome.verdict
    else {
        return Err(format!("not below the floor: {:?}", outcome.verdict).into());
    };
    assert_eq!(exhausted, 2);
    assert!(outcome.key_state.is_none());
    assert!(!outcome.sources.exhausted.contains(&silent.url()));
    assert!(!outcome.sources.nodes_reached.contains(&silent.url()));
    Ok(())
}

/// A listed node answers its first QUERY page and never the next, so it
/// answered and was not read to exhaustion: it is in `unexhausted`, not in
/// `exhausted`, and the floor does not count it, so two exhausted listed
/// nodes leave the resolution `BelowFloor` (R11).
///
/// Mutant: count an answered source toward the floor whatever its walk's
/// end.
#[tokio::test]
async fn floor_not_met_unexhausted_listed_node() -> TestResult {
    let log = subject()?;
    let nodes = honest_nodes(2, &log).await?;
    let stalling = node(NodePolicy::StallQueriesAfter {
        pages: std::num::NonZeroU32::MIN,
    })
    .await?;
    publish_log(&stalling, &log, 0).await?;
    let refs = vec![&nodes[0], &nodes[1], &stalling];
    let setup = setup(&urls(&refs), &[]).await?;
    let outcome = setup.net.resolve(&log.identifier).await?;
    let ResolutionVerdict::Inconclusive {
        cause: scp_kel::InconclusiveCause::BelowFloor { exhausted, .. },
    } = outcome.verdict
    else {
        return Err(format!("not below the floor: {:?}", outcome.verdict).into());
    };
    assert_eq!(exhausted, 2);
    assert!(outcome.key_state.is_none());
    assert_eq!(outcome.sources.unexhausted, vec![stalling.url()]);
    assert!(!outcome.sources.exhausted.contains(&stalling.url()));
    assert!(outcome.sources.nodes_reached.contains(&stalling.url()));
    Ok(())
}

/// A signed service record of `log` naming `nodes` as its `SCPNode`
/// entries, signed by `log`'s `#active` key `active`.
fn service_frame(log: &Identity, active: u8, nodes: &[NodeUrl]) -> TestResult<Vec<u8>> {
    let record = ServiceRecord {
        identifier: log.identifier,
        sequence: 1,
        entries: nodes
            .iter()
            .enumerate()
            .map(|(at, url)| ServiceEntry {
                id: format!("#node-{at}"),
                entry_type: SCP_NODE_TYPE.to_owned(),
                service_endpoint: url.as_str().to_owned(),
            })
            .collect(),
    };
    let encoded = encode_service_record(&record)?;
    let signature = sign_prehash_rfc6979(&key(active), &encoded.signing_digest())?;
    Ok(
        encode_service_record_frame(encoded, &signature, &log.retained()?)?
            .frame()
            .to_vec(),
    )
}

/// The identity's own node, which no list entry names, is queried and
/// reached and never counted toward the floor.
#[tokio::test]
async fn floor_ignores_unlisted_own_node() -> TestResult {
    let log = subject()?;
    let own = honest_nodes(1, &log).await?;
    let listed = honest_nodes(3, &log).await?;
    let record = service_frame(&log, SUBJECT.1, &[own[0].url()])?;
    for serving in &listed {
        publish(
            serving,
            routing_id(RoutingKind::ServiceRecord, &log.identifier),
            record.clone(),
        )
        .await?;
    }
    let refs: Vec<&AdversarialNode> = listed.iter().collect();
    let setup = setup(&urls(&refs), &[own[0].url()]).await?;
    let outcome = setup.net.resolve(&log.identifier).await?;
    assert!(outcome.sources.nodes_reached.contains(&own[0].url()));
    assert!(!outcome.sources.exhausted.contains(&own[0].url()));
    assert_eq!(outcome.sources.exhausted, urls(&refs));
    assert_eq!(outcome.sources.head_provenance, HeadProvenance::FloorRead);
    Ok(())
}

/// A held baseline resolves against one node: a rotation only one listed
/// node serves, while the other two are gone, is adopted as `SingleNode`.
#[tokio::test]
async fn held_baseline_single_node() -> TestResult {
    let log = subject()?;
    let mut nodes = honest_nodes(3, &log).await?;
    let refs: Vec<&AdversarialNode> = nodes.iter().collect();
    let setup = setup(&urls(&refs), &[]).await?;
    setup.net.resolve(&log.identifier).await?;
    let rotated = log.clone().rotate(0x44)?;
    publish_log(&nodes[0], &rotated, 1).await?;
    let gone = nodes.split_off(1);
    for stopped in gone {
        stopped.stop().await?;
    }
    let outcome = setup.net.resolve(&log.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: rotated.head,
            baseline_decreased: false
        }
    );
    assert_eq!(outcome.sources.exhausted, vec![nodes[0].url()]);
    assert_eq!(outcome.sources.head_provenance, HeadProvenance::SingleNode);
    Ok(())
}

// --- criterion 9: settle after every source ---------------------------------

/// A withholding node answers at once and two honest nodes answer later,
/// within the deadline: the outcome adopts the honest nodes' rollover.
///
/// Mutant: settle on the first walk that ends.
#[tokio::test]
async fn resolve_waits_for_honest_late_node() -> TestResult {
    let log = subject()?;
    let rolled = log.clone().rollover(0x45)?;
    let withholding = node(NodePolicy::WithholdBranch {
        events: vec![rolled.head],
    })
    .await?;
    publish_log(&withholding, &rolled, 0).await?;
    let mut late = Vec::new();
    for _ in 0..2 {
        let serving = node(NodePolicy::DelayAnswers {
            by: Duration::from_millis(300),
        })
        .await?;
        publish_log(&serving, &rolled, 0).await?;
        late.push(serving);
    }
    let refs = vec![&withholding, &late[0], &late[1]];
    let setup = setup(&urls(&refs), &[]).await?;
    let outcome = setup.net.resolve(&log.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: rolled.head,
            baseline_decreased: false
        }
    );
    assert_eq!(outcome.sources.exhausted, urls(&refs));
    Ok(())
}

// --- criterion 10: the page walk -------------------------------------------

/// 250 single-event frames at one `stored_at`, at the node's default limit
/// of 100: four QUERYs, the last empty, and each blob read once.
///
/// Mutant: a walk that stops on a short page.
#[tokio::test]
async fn resolve_walk_reads_250_blobs_once() -> TestResult {
    let mut log = subject()?;
    let mut frames = vec![frame_from(&log, 0)?];
    for step in 1..250u32 {
        let mut seed = [0x77; 32];
        seed[..4].copy_from_slice(&step.to_be_bytes());
        let active = P256SecretKey::from_seed(SeedLabel::TestVectorKey, &seed)
            .public_key()
            .to_compressed();
        log = log.rotate_to(active, KeyCondition::Superseded)?;
        let at = log.units().len() - 1;
        frames.push(frame_from(&log, at)?);
    }
    let clocked = node(NodePolicy::FixedClock { stored_at: 1_000 }).await?;
    for frame in &frames {
        publish(
            &clocked,
            routing_id(RoutingKind::KeyEvents, &log.identifier),
            frame.clone(),
        )
        .await?;
    }
    let others = honest_nodes(2, &log).await?;
    let refs = vec![&clocked, &others[0], &others[1]];
    let setup = setup(&urls(&refs), &[]).await?;
    setup
        .pages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
    let outcome = setup.net.resolve(&log.identifier).await?;
    assert_eq!(
        outcome
            .key_state
            .as_ref()
            .map(scp_kel::ResolvedState::head_sequence),
        Some(249)
    );
    // The key-event walk alone: the service-record read walks the same
    // node at its `scp:svc:` address, and that page is not this walk's.
    let key_events = routing_id(RoutingKind::KeyEvents, &log.identifier);
    let pages: Vec<Vec<[u8; 32]>> = setup
        .pages
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(url, routing, _)| url == clocked.url().as_str() && *routing == key_events)
        .map(|(_, _, ids)| ids.clone())
        .collect();
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![100, 100, 50, 0]
    );
    let read: Vec<[u8; 32]> = pages.concat();
    let distinct: BTreeSet<[u8; 32]> = read.iter().copied().collect();
    assert_eq!(read.len(), 250);
    assert_eq!(distinct.len(), 250);
    Ok(())
}

// --- criterion 11: fork reports --------------------------------------------

/// Two nodes serve two valid branches: `resolve` adopts the rollover, the
/// `KeyState` branch's head is unadopted, and the caller takes one report.
#[tokio::test]
async fn kel_read_reports_fork_from_two_nodes() -> TestResult {
    let log = subject()?;
    let rolled = log.clone().rollover(0x45)?;
    let branch = log.clone().rotate(0x46)?;
    let first = honest_nodes(1, &rolled).await?;
    let second = honest_nodes(1, &branch).await?;
    let third = honest_nodes(1, &log).await?;
    let refs = vec![&first[0], &second[0], &third[0]];
    let setup = setup(&urls(&refs), &[]).await?;
    let outcome = setup.net.resolve(&log.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: rolled.head,
            baseline_decreased: false
        }
    );
    assert_eq!(outcome.unadopted_heads, vec![branch.head]);
    assert_eq!(
        setup.net.take_fork_reports(&log.identifier).await?,
        vec![IdentityForkObserved {
            identifier: log.identifier,
            adopted_head: rolled.head,
            branch_head: branch.head,
        }]
    );
    setup.net.resolve(&log.identifier).await?;
    assert_eq!(
        setup.net.take_fork_reports(&log.identifier).await?,
        [] as [IdentityForkObserved; 0]
    );
    let restarted = NodeNetwork::with_pointer(
        Arc::clone(&setup.store),
        Counted {
            reader: NodeReader::new(client(setup.configured.clone())),
            pages: Arc::new(Mutex::new(Vec::new())),
        },
        setup.pointer.clone(),
    )
    .await?;
    restarted
        .node_list_fetch()
        .ok_or("no pointer")?
        .refresh_node_list()
        .await?;
    restarted.resolve(&log.identifier).await?;
    assert_eq!(
        restarted.take_fork_reports(&log.identifier).await?,
        [] as [IdentityForkObserved; 0]
    );
    Ok(())
}

// --- criterion 20: another identity's record --------------------------------

/// A node serves another identity's signature-valid record at the read
/// identity's `scp:svc:` address: `Rejected{IdentifierMismatch}`. The
/// nodes hold the read identity's log as an unadmitted record too: a
/// PUBLISH of it would make an honest store reselect the `scp:svc:` address
/// and drop the foreign record, which no retained chain admits.
///
/// Mutant: check the signature before the identifier.
#[tokio::test]
async fn read_service_record_rejects_other_identity() -> TestResult {
    let log = subject()?;
    let other = incept(0x70, 0x71, 0x72)?;
    let foreign = service_frame(&other, 0x71, &[])?;
    let mut nodes = Vec::new();
    for _ in 0..3 {
        nodes.push(
            node(NodePolicy::ServeUnadmitted {
                records: vec![
                    UnadmittedRecord {
                        routing_id: routing_id(RoutingKind::KeyEvents, &log.identifier),
                        blob: frame_from(&log, 0)?,
                    },
                    UnadmittedRecord {
                        routing_id: routing_id(RoutingKind::ServiceRecord, &log.identifier),
                        blob: foreign.clone(),
                    },
                ],
            })
            .await?,
        );
    }
    let refs: Vec<&AdversarialNode> = nodes.iter().collect();
    let setup = setup(&urls(&refs), &[]).await?;
    assert_eq!(
        setup.net.read_service_record(&log.identifier).await?,
        ServiceRecordVerdict::Rejected {
            cause: ServiceRecordRejection::IdentifierMismatch
        }
    );
    Ok(())
}

// --- criteria 15 and 18: observe --------------------------------------------

fn root_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        forms: vec![SignatureForm::Raw],
    }
}

const fn entry(key: [u8; 33], role: EntryRole, condition: KeyCondition) -> KeyEntry {
    KeyEntry {
        key,
        role,
        condition,
        compromised_from: 0,
        custody_type: CustodyType::Software,
        key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
    }
}

/// The unit `BE32(len) ‖ signed preimage ‖ signature` signed by `root`, and
/// its digest.
fn signed_unit(preimage: &EventPreimage, root: &P256SecretKey) -> TestResult<(Vec<u8>, [u8; 32])> {
    let signed = encode_preimage(preimage)?.signed_preimage();
    let digest: [u8; 32] = Sha256::digest(&signed).into();
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    unit.extend_from_slice(&sign_prehash_rfc6979(root, &digest)?);
    Ok((unit, digest))
}

/// A `KeyState` at sequence 1 of the subject's inception listing two
/// `#active` keys `Current` (R3 indicator A26), signed by the root.
fn a26(log: &Identity) -> TestResult<(Vec<u8>, [u8; 32])> {
    let root = key(SUBJECT.0);
    let preimage = EventPreimage::key_state(KeyStateFields {
        identifier: log.identifier,
        sequence: 1,
        predecessor_digest: log.head,
        root_group: root_group(),
        key_state: KeyStateSnapshot {
            root_threshold: 1,
            keys: vec![
                entry(
                    root.public_key().to_compressed(),
                    EntryRole::RootMember,
                    KeyCondition::Current,
                ),
                entry(point(0x47), EntryRole::Active, KeyCondition::Current),
                entry(
                    point(SUBJECT.1),
                    EntryRole::Active,
                    KeyCondition::Superseded,
                ),
                entry(point(0x48), EntryRole::Active, KeyCondition::Current),
            ],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        },
        seals: Vec::new(),
    });
    signed_unit(&preimage, &root)
}

// --- criterion 16: an illegal event a node served ---------------------------

/// Spec 25 §25.2's reference seed: Vector 41's root member.
const REFERENCE_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
/// Spec 25 §25.2's secondary seed: Vector 41's `#active` key.
const SECONDARY_SEED: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
/// Spec 25 Vector 41's event digest.
const V41_DIGEST: &str = "c339ba3c070fc055d1d5818108d2d246097338f745991112a2a170e6d7845e08";
/// Spec 25 Vector 41's identifier.
const V41_IDENTIFIER: &str = "ebc1e8772eea5bd4c8c6e7a6f4e741f1e944a585fd40f9bae2e14749355c7e1f";
/// Spec 25 Vector 47a's commitment, which Vector 41 fixes.
const V47A_COMMITMENT: &str = "421be508c6ed135a9737895007e5ba16f9542e1b3440f6d00a515de80a3e43eb";
/// Spec 25 Vector 50's `#active` key, which its `KeyState` installs on
/// Vector 41.
const V50_ACTIVE: &str = "03735562d55f046d492378b4befda62446f1ee5cc38e75e707a10965d1a4527236";

fn hex_array<const N: usize>(text: &str) -> TestResult<[u8; N]> {
    hex::decode(text)?
        .try_into()
        .map_err(|_| format!("expected {N} bytes").into())
}

/// The P-256 key spec 25 derives from the hex `seed`.
fn seed_key(seed: &str) -> TestResult<P256SecretKey> {
    Ok(P256SecretKey::from_seed(
        SeedLabel::TestVectorKey,
        &hex_array(seed)?,
    ))
}

/// Vector 41, checked against the digest and identifier spec 25 prints,
/// and its root key.
fn v41() -> TestResult<(Identity, P256SecretKey)> {
    let log = incept_from(Inception {
        root: seed_key(REFERENCE_SEED)?,
        active: seed_key(SECONDARY_SEED)?.public_key().to_compressed(),
        host: None,
        commitment: hex_array(V47A_COMMITMENT)?,
        custody_type: CustodyType::Passkey,
    })?;
    if log.head != hex_array::<32>(V41_DIGEST)?
        || log.identifier != Identifier::from_bytes(hex_array(V41_IDENTIFIER)?)
    {
        return Err("the inception is not Vector 41".into());
    }
    Ok((log, seed_key(REFERENCE_SEED)?))
}

/// C16-on-V41 (R3 indicator A26): a `KeyState` on Vector 41 listing
/// Vector 50's `#active` key and a second `#active` key `Current`, signed
/// by Vector 41's root.
fn c16_on_v41(v41: &Identity, root: &P256SecretKey) -> TestResult<Vec<u8>> {
    let second: [u8; 32] = Sha256::digest(b"pr3-active-2").into();
    let passkey = |key, role, condition| KeyEntry {
        custody_type: CustodyType::Passkey,
        ..entry(key, role, condition)
    };
    let preimage = EventPreimage::key_state(KeyStateFields {
        identifier: v41.identifier,
        sequence: 1,
        predecessor_digest: v41.head,
        root_group: root_group(),
        key_state: KeyStateSnapshot {
            root_threshold: 1,
            keys: vec![
                passkey(
                    root.public_key().to_compressed(),
                    EntryRole::RootMember,
                    KeyCondition::Current,
                ),
                passkey(
                    hex_array(V50_ACTIVE)?,
                    EntryRole::Active,
                    KeyCondition::Current,
                ),
                passkey(
                    seed_key(SECONDARY_SEED)?.public_key().to_compressed(),
                    EntryRole::Active,
                    KeyCondition::Superseded,
                ),
                passkey(
                    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &second)
                        .public_key()
                        .to_compressed(),
                    EntryRole::Active,
                    KeyCondition::Current,
                ),
            ],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        },
        seals: Vec::new(),
    });
    Ok(signed_unit(&preimage, root)?.0)
}

/// Three nodes that store frames without the §9.10.12 admission check,
/// each serving Vector 41's frame and then one frame per unit of `at_one`
/// at sequence 1.
async fn unadmitted_v41(v41: &Identity, at_one: &[&[u8]]) -> TestResult<Vec<AdversarialNode>> {
    let routing = routing_id(RoutingKind::KeyEvents, &v41.identifier);
    let mut records = vec![UnadmittedRecord {
        routing_id: routing,
        blob: frame_from(v41, 0)?,
    }];
    for unit in at_one {
        records.push(UnadmittedRecord {
            routing_id: routing,
            blob: encode_key_event_frame(&v41.identifier, 1, &[*unit])?,
        });
    }
    let mut nodes = Vec::with_capacity(3);
    for _ in 0..3 {
        nodes.push(
            node(NodePolicy::ServeUnadmitted {
                records: records.clone(),
            })
            .await?,
        );
    }
    Ok(nodes)
}

/// Criterion 16 through `resolve`: nodes that admit nothing serve
/// [Vector 41, C16-on-V41, the legal `KeyState` installing Vector 50's
/// `#active` key]; the illegal event is skipped and the legal one adopted,
/// and [Vector 41, C16-on-V41] alone adopts Vector 41. Neither is
/// `Invalid`.
///
/// Mutant: read a validation with any discard as an invalid inception.
#[tokio::test]
async fn resolve_skips_illegal_c16_served_by_nodes() -> TestResult {
    let (v41, root) = v41()?;
    let c16 = c16_on_v41(&v41, &root)?;
    let legal = v41
        .clone()
        .rotate_to(hex_array(V50_ACTIVE)?, KeyCondition::Superseded)?;
    let legal_unit = legal.units().last().ok_or("no event at sequence 1")?;
    let nodes = unadmitted_v41(&v41, &[&c16, legal_unit]).await?;
    let refs: Vec<&AdversarialNode> = nodes.iter().collect();
    let legal_setup = setup(&urls(&refs), &[]).await?;
    let outcome = legal_setup.net.resolve(&v41.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: legal.head,
            baseline_decreased: false
        }
    );
    let state = outcome.key_state.as_ref().ok_or("no key state")?;
    assert_eq!(state.head_digest(), legal.head);
    assert_eq!(state.head_sequence(), 1);

    let alone = unadmitted_v41(&v41, &[&c16]).await?;
    let refs: Vec<&AdversarialNode> = alone.iter().collect();
    let alone_setup = setup(&urls(&refs), &[]).await?;
    let outcome = alone_setup.net.resolve(&v41.identifier).await?;
    assert_eq!(
        outcome.verdict,
        ResolutionVerdict::Adopted {
            head: v41.head,
            baseline_decreased: false
        }
    );
    assert_eq!(
        outcome
            .key_state
            .as_ref()
            .map(scp_kel::ResolvedState::head_sequence),
        Some(0)
    );
    Ok(())
}

// --- criterion 14: the retained log is re-validated on load ----------------

/// Criterion 14: a retained log persisted with the controller's own A26
/// `KeyState` at sequence 1, which R3 discards at its content check, is
/// re-validated on load: the event is reported as discarded with its
/// digest and stage, and the log reads the inception alone.
///
/// Mutant: return the stored units without `validate_entry`.
#[tokio::test]
async fn retained_log_reload_discards_own_a26() -> TestResult {
    let log = subject()?;
    let (own, own_digest) = a26(&log)?;
    let serving = node(NodePolicy::Honest).await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let scp_kel::EntryVerdict::Valid { chains } =
        scp_kel::validate_entry(&log.identifier, &[log.units()[0].as_slice()]).verdict
    else {
        return Err("the inception does not validate".into());
    };
    let inception = chains.single().ok_or("one chain")?;
    let marker = scp_kel::HeldHeadMarker::adopt(inception, scp_kel::MarkerMode::Any);
    // The value `17-persistence-and-storage.md` §17.3 defines: version 1,
    // the marker, then each unit length-prefixed.
    let mut value = vec![1];
    value.extend_from_slice(&marker.to_bytes());
    value.extend_from_slice(&2u32.to_be_bytes());
    for unit in [&log.units()[0], &own] {
        value.extend_from_slice(&u32::try_from(unit.len())?.to_be_bytes());
        value.extend_from_slice(unit);
    }
    let key = format!(
        "identity/{}/retained_log",
        hex::encode(log.identifier.as_bytes())
    );
    scp_platform::Storage::store(&setup.store, &key, &value).await?;
    let loaded = setup
        .net
        .retained_log(&log.identifier)
        .await?
        .ok_or("no retained log")?;
    assert_eq!(loaded.units, vec![log.units()[0].clone()]);
    assert_eq!(loaded.marker, marker);
    assert_eq!(loaded.discarded.len(), 1);
    let discarded = loaded.discarded[0];
    assert_eq!(discarded.event_digest, Some(own_digest));
    assert_eq!(discarded.stage, CheckStep::Content);
    assert_eq!(discarded.class, OwnDiscardClass::Change);
    assert_eq!(discarded.sequence, 1);
    Ok(())
}

/// R10's third exit and §17.3 of the persistence spec: a stored marker at
/// the own A26, which the raised check order now discards, survives a pass
/// that adopts nothing. The marker, its mode and the A26's unit stay
/// stored, so a reload reports the discard again, and the signing rule
/// still refuses with `SigningBaseStale` at the inception the pass's own
/// chain ends at.
///
/// Mutant: move the marker to the own chain's head whatever that chain
/// holds.
#[tokio::test]
async fn observe_keeps_marker_at_discarded_own_event() -> TestResult {
    let log = subject()?;
    let nodes = honest_nodes(1, &log).await?;
    let refs: Vec<&AdversarialNode> = nodes.iter().collect();
    let setup = setup(&urls(&refs), &[]).await?;
    let (marker, own_digest) = store_marked_a26(&setup, &log).await?;
    let pass = setup.net.observe(&log.identifier, &[]).await?;
    assert_eq!(pass.discarded_own.len(), 1);
    let loaded = setup
        .net
        .retained_log(&log.identifier)
        .await?
        .ok_or("no retained log")?;
    assert_eq!(loaded.marker, marker);
    assert_eq!(loaded.units, vec![log.units()[0].clone()]);
    assert_eq!(loaded.discarded.len(), 1);
    assert_eq!(loaded.discarded[0].event_digest, Some(own_digest));
    let scp_kel::EntryVerdict::Valid { chains } =
        scp_kel::validate_entry(&log.identifier, &[loaded.units[0].as_slice()]).verdict
    else {
        return Err("the inception does not validate".into());
    };
    let chain = chains.single().ok_or("one chain")?;
    assert_eq!(
        scp_kel::HeldHead::from_marker(&loaded.marker).check_next(chain, &[]),
        Err(scp_kel::SigningRefusal::Stale {
            handed: log.head,
            held: own_digest,
        })
    );
    Ok(())
}

/// The store key of `log`'s retained log (`17-persistence-and-storage.md`
/// §17.3).
fn retained_log_key(log: &Identity) -> String {
    format!(
        "identity/{}/retained_log",
        hex::encode(log.identifier.as_bytes())
    )
}

/// Stores, as `log`'s retained log, the inception and an own A26 at
/// sequence 1 with a mode-`Any` marker at the A26, which the raised check
/// order discards on every load, and returns the marker and the A26's
/// digest.
async fn store_marked_a26(
    setup: &Setup,
    log: &Identity,
) -> TestResult<(scp_kel::HeldHeadMarker, [u8; 32])> {
    let (own, own_digest) = a26(log)?;
    let mut marker_bytes = log.identifier.as_bytes().to_vec();
    marker_bytes.extend_from_slice(&1u64.to_be_bytes());
    marker_bytes.extend_from_slice(&own_digest);
    marker_bytes.push(0x00);
    let marker =
        scp_kel::HeldHeadMarker::from_bytes(&marker_bytes).map_err(|error| format!("{error:?}"))?;
    // The value `17-persistence-and-storage.md` §17.3 defines: version 1,
    // the marker, then each unit length-prefixed.
    let mut value = vec![1];
    value.extend_from_slice(&marker.to_bytes());
    value.extend_from_slice(&2u32.to_be_bytes());
    for unit in [&log.units()[0], &own] {
        value.extend_from_slice(&u32::try_from(unit.len())?.to_be_bytes());
        value.extend_from_slice(unit);
    }
    scp_platform::Storage::store(&setup.store, &retained_log_key(log), &value).await?;
    Ok((marker, own_digest))
}

/// The units the stored retained-log value of `log` holds, read from its
/// bytes and not re-validated, after the version byte and the marker.
async fn stored_log_units(setup: &Setup, log: &Identity) -> TestResult<Vec<Vec<u8>>> {
    let value = scp_platform::Storage::retrieve(&setup.store, &retained_log_key(log))
        .await?
        .ok_or("no retained log stored")?;
    let marker = usize::try_from(scp_kel::constants::HELD_HEAD_MARKER_BYTES)?;
    let mut rest = value.get(1 + marker..).ok_or("a truncated value")?;
    let (count, tail) = rest.split_at_checked(4).ok_or("no unit count")?;
    rest = tail;
    let mut units = Vec::new();
    for _ in 0..u32::from_be_bytes(count.try_into()?) {
        let (len, tail) = rest.split_at_checked(4).ok_or("no unit length")?;
        let len = usize::try_from(u32::from_be_bytes(len.try_into()?))?;
        let (unit, tail) = tail.split_at_checked(len).ok_or("a truncated unit")?;
        units.push(unit.to_vec());
        rest = tail;
    }
    Ok(units)
}

/// R10 and §17.3 of the persistence spec: a stored marker at the own A26,
/// which the raised check order now discards, survives a pass whose entry
/// serves a valid `KeyState` at the A26's sequence that the pass adopts,
/// because the own chain the pass started from, the inception alone, did
/// not hold the marked head and R6 never ranked the adopted chain against
/// the A26's. The marker and its mode stay, the A26's unit stays stored
/// after the adopted chain's units, and the signing rule refuses with
/// `SigningBaseStale` at the adopted head.
///
/// Mutant: move the marker to the adopted head on any adoption.
#[tokio::test]
async fn observe_adoption_keeps_marker_absent_from_start_chain() -> TestResult {
    let log = subject()?;
    let (own, _) = a26(&log)?;
    let rotated = log.clone().rotate(0x4b)?;
    let serving = node(NodePolicy::Preload {
        frames: vec![frame_from(&rotated, 0)?],
    })
    .await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let (marker, own_digest) = store_marked_a26(&setup, &log).await?;
    let pass = setup.net.observe(&log.identifier, &[]).await?;
    let EntryReach::Answered(chains) = &pass.entries[0].reach else {
        return Err("the entry was not read to exhaustion".into());
    };
    assert_eq!(chains.len(), 1);
    assert_eq!(
        chains[0].relation,
        ChainRelation::Extending(scp_kel::ExtendingAct::Adopted)
    );
    assert_eq!(chains[0].head, Some(rotated.head));
    assert_eq!(pass.discarded_own.len(), 1);
    let mut written = rotated.units().to_vec();
    written.push(own);
    assert_eq!(stored_log_units(&setup, &log).await?, written);
    let loaded = setup
        .net
        .retained_log(&log.identifier)
        .await?
        .ok_or("no retained log")?;
    assert_eq!(loaded.marker, marker);
    assert_eq!(loaded.marker.mode(), scp_kel::MarkerMode::Any);
    assert_eq!(loaded.units, rotated.units().to_vec());
    assert_eq!(loaded.discarded.len(), 1);
    assert_eq!(loaded.discarded[0].event_digest, Some(own_digest));
    let units: Vec<&[u8]> = loaded.units.iter().map(Vec::as_slice).collect();
    let scp_kel::EntryVerdict::Valid { chains } =
        scp_kel::validate_entry(&log.identifier, &units).verdict
    else {
        return Err("the adopted chain does not validate".into());
    };
    let chain = chains.single().ok_or("one chain")?;
    assert_eq!(
        scp_kel::HeldHead::from_marker(&loaded.marker).check_next(chain, &[]),
        Err(scp_kel::SigningRefusal::Stale {
            handed: rotated.head,
            held: own_digest,
        })
    );
    Ok(())
}

/// Criterion 15: an own A26 at sequence 1 against a separator-flipped junk
/// unit the node serves there: one `DiscardedOwnEvent{Change, Content}`
/// naming the own event, an alerted chain, and no PUBLISH.
#[tokio::test]
async fn observe_reports_discarded_own_a26() -> TestResult {
    let log = subject()?;
    let (own, own_digest) = a26(&log)?;
    let mut junk = own.clone();
    junk[4] ^= 0x01;
    let routing = routing_id(RoutingKind::KeyEvents, &log.identifier);
    let serving = node(NodePolicy::ServeUnadmitted {
        records: vec![
            UnadmittedRecord {
                routing_id: routing,
                blob: frame_from(&log, 0)?,
            },
            UnadmittedRecord {
                routing_id: routing,
                blob: encode_key_event_frame(&log.identifier, 1, &[junk.as_slice()])?,
            },
        ],
    })
    .await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let before = serving.publishes_received();
    let retained = vec![log.units()[0].clone(), own];
    let pass = setup.net.observe(&log.identifier, &retained).await?;
    assert_eq!(pass.discarded_own.len(), 1);
    let discarded = pass.discarded_own[0];
    assert_eq!(discarded.class, OwnDiscardClass::Change);
    assert_eq!(discarded.stage, CheckStep::Content);
    assert_eq!(discarded.event_digest, Some(own_digest));
    assert_eq!(discarded.sequence, 1);
    assert_eq!(pass.entries.len(), 1);
    let EntryReach::Answered(chains) = &pass.entries[0].reach else {
        return Err("the entry was not read to exhaustion".into());
    };
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].relation, ChainRelation::Identical);
    assert!(chains[0].alerted);
    assert!(chains[0].republished.is_none());
    assert_eq!(serving.publishes_received(), before);
    Ok(())
}

/// Criterion 15: a foreign A26 at sequence 1, absent from the retained
/// log, is alerted, and no `DiscardedOwnEvent` reports it.
#[tokio::test]
async fn observe_alerts_on_foreign_a26_without_discard() -> TestResult {
    let log = subject()?;
    let (foreign, _) = a26(&log)?;
    let routing = routing_id(RoutingKind::KeyEvents, &log.identifier);
    let serving = node(NodePolicy::ServeUnadmitted {
        records: vec![
            UnadmittedRecord {
                routing_id: routing,
                blob: frame_from(&log, 0)?,
            },
            UnadmittedRecord {
                routing_id: routing,
                blob: encode_key_event_frame(&log.identifier, 1, &[foreign.as_slice()])?,
            },
        ],
    })
    .await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let before = serving.publishes_received();
    let pass = setup
        .net
        .observe(&log.identifier, &[log.units()[0].clone()])
        .await?;
    assert_eq!(
        pass.discarded_own,
        [] as [scp_identity::network::DiscardedOwnEvent; 0]
    );
    let EntryReach::Answered(chains) = &pass.entries[0].reach else {
        return Err("the entry was not read to exhaustion".into());
    };
    assert!(chains.iter().any(|chain| chain.alerted));
    assert_eq!(serving.publishes_received(), before);
    Ok(())
}

/// Criterion 18: an own `KeyState` E at sequence 1 against a served
/// rollover at sequence 1, which R6 ranks above it. The pass yields for the
/// entry one `ChainObservation` with `relation: Diverged`, `alerted` true
/// and `republished` absent, and `discarded_own` empty, because E failed no
/// check of R3; the retained log after the pass is the served chain, E
/// absent, with the marker on its head; and the node receives no PUBLISH
/// across this pass and a second one.
///
/// Mutants: keep E in the persisted log; report E as a `DiscardedOwnEvent`.
#[tokio::test]
async fn observe_adopts_higher_ranked_chain() -> TestResult {
    let log = subject()?;
    let own = log.clone().rotate(0x49)?;
    let rolled = log.clone().rollover(0x4a)?;
    let serving = node(NodePolicy::Preload {
        frames: vec![frame_from(&rolled, 0)?],
    })
    .await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let before = serving.publishes_received();
    let pass = setup.net.observe(&log.identifier, own.units()).await?;
    let EntryReach::Answered(chains) = &pass.entries[0].reach else {
        return Err("the entry was not read to exhaustion".into());
    };
    assert_eq!(pass.entries.len(), 1);
    assert_eq!(chains.len(), 1);
    assert_eq!(chains[0].relation, ChainRelation::Diverged);
    assert_eq!(chains[0].head, Some(rolled.head));
    assert!(chains[0].alerted);
    assert!(chains[0].republished.is_none());
    assert_eq!(
        pass.discarded_own,
        [] as [scp_identity::network::DiscardedOwnEvent; 0]
    );
    let own_event = own.units().last().ok_or("no own event")?;
    let held = setup
        .net
        .retained_log(&log.identifier)
        .await?
        .ok_or("no retained log")?;
    assert_eq!(held.units, rolled.units().to_vec());
    assert!(!held.units.contains(own_event));
    assert_eq!(held.marker.event_digest(), rolled.head);
    assert_eq!(held.marker.sequence(), 1);
    let second = setup.net.observe(&log.identifier, &held.units).await?;
    let EntryReach::Answered(chains) = &second.entries[0].reach else {
        return Err("the entry was not read to exhaustion".into());
    };
    assert_eq!(chains[0].relation, ChainRelation::Identical);
    assert!(chains[0].republished.is_none());
    assert_eq!(
        second.discarded_own,
        [] as [scp_identity::network::DiscardedOwnEvent; 0]
    );
    assert_eq!(serving.publishes_received(), before);
    Ok(())
}
