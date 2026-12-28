//! SCP-007: `NodeNetwork::publish`, `publish_service_record` and
//! `observe_self` over `NodeReader` against `scp_testing`'s adversarial
//! nodes, through the real `NodeClient` over loopback `WebSocket`s
//! (`03-identity.md` §3.5.3, §3.10.5, §3.10.6, §3.10.10, §3.10.13;
//! `09-security-model.md` §9.7.4.2 R10, §9.10.12).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{
    CustodyType, DID, EntryRole, Identifier, KeyAlgorithm, KeyCondition, KeyRole, NodeUrl,
};
use scp_identity::backend::IdentityBackend;
use scp_identity::kel::IdentityError;
use scp_identity::network::{
    ChainRelation, EntryReach, EntryResult, NodeNetwork, NotSentReason, PublishDeadlines,
    PublishOutcome, WellKnownSource, publish_until_accepted,
};
use scp_kel::constants::MAX_EVENTS_PER_FRAME;
use scp_kel::{
    CheckStep, EventPreimage, IndexedSignature, KeyStateFields, KeyStateSnapshot, RoutingKind,
    SignerGroup, SnapshotEntry, encode_preimage, node_list_routing_id, routing_id,
};
use scp_node::public_records::PublicRecordTerms;
use scp_platform::Storage;
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::in_memory::InMemoryStorage;
use scp_protocol::context::chain::{RecordSigRequest, RecordSigRequestConfig, SigningAssignment};
use scp_protocol::context::genesis::{OperatorSet, ReaderGenesis, genesis_hash_from_commitment};
use scp_protocol::context::host_assignment::{HostAssignment, current_assignment};
use scp_protocol::context::submission::HeldGenesis;
use scp_protocol::crypto::anchored_key::FreshState;
use scp_protocol::identity::attestation::{
    ATTESTATION_TYPE_IDENTITY_LINK, AttestationClaim, AttestationEvidence, IdentityLinkAttestation,
    registry_verification_method,
};
use scp_protocol::identity::attestation_composite::{
    CompositeIdentityLinkAttestation, identity_link_preimage,
};
use scp_protocol::node::{
    IDENTITY_LINK_ATTESTATION_TYPE, IdentityLinkError, IdentityLinkVerdict, NodeListConfig,
    NodeListPointer, NodeListPointerConfig, NodeListRecord, NodeListSource, NodePublisher,
    PageBlob, PageQuery, PublishAnswer, RetryTimer, ServiceEntry, ServiceRecord,
    ServiceRecordVerdict, SignedServiceRecord, decode_key_event_frame, encode_key_event_frame,
    encode_service_record, encode_service_record_frame, identity_link_entries,
    verify_identity_link_entry,
};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, key_id, public_key, wrap_key_id};
use scp_protocol::trust::attestation::RevocationStatus;
use scp_relay_client::BlobLifetime;
use scp_testing::nodes::{AdversarialNode, AdversarialNodeConfig, NodePolicy};
use scp_transport::native::node_client::NodeError;
use scp_transport::native::node_client::{NodeClient, NodeClientConfig, Publish, SystemResolver};
use scp_transport::native::node_reader::NodeReader;
use scp_transport::native::storage::StoredLifetime;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The request deadline every client runs under, so a silent node fails
/// within the test.
const DEADLINE: Duration = Duration::from_secs(2);

const HOST: (u8, u8) = (0x13, 0x14);
const ACTIVE: u8 = 0x11;

/// The subject identity's seeds: root, `#active`, next.
const SUBJECT: (u8, u8, u8) = (0x60, 0x61, 0x62);

/// ADR-004's `5000`, a refusal that names no declared term.
const INTERNAL: u16 = 5000;

// --- the node list ---------------------------------------------------------

/// The composite signature of `seed`'s key over the whole `message` under
/// `context` (`09-security-model.md` §9.5), in its 4,732-byte field.
fn sign(seed: u8, message: &[u8], context: SignatureContext) -> TestResult<ScpSignature> {
    Ok(ScpSignature::from_composite(
        &key(seed)?.sign(message, context)?,
    )?)
}

fn operator() -> TestResult<Identity> {
    incept(0x10, ACTIVE, 0x12)?.install_hosts(&[HOST])
}

struct Ctx {
    log: Identity,
    set: OperatorSet,
    rest: [u8; 32],
}

impl Ctx {
    fn new() -> TestResult<Self> {
        let log = operator()?;
        Ok(Self {
            set: OperatorSet::new(1, &[log.identifier], log.identifier)?,
            log,
            rest: [0x5d; 32],
        })
    }

    fn genesis_hash(&self) -> [u8; 32] {
        genesis_hash_from_commitment(&self.set, &self.rest)
    }

    /// The record at `sequence` naming `urls`, signed under the operator's
    /// host.
    fn record(&self, sequence: u64, urls: &[NodeUrl]) -> TestResult<Vec<u8>> {
        let log = &self.log;
        let mut assignment = HostAssignment {
            operator: log.identifier,
            assign_seq: 0,
            host_key_id: key_id(HOST.0)?,
            host_wrap_key_id: wrap_key_id(HOST.1)?,
            key_state_head: log.head,
            signature: sign(ACTIVE, b"unsigned", SignatureContext::Active)?,
        };
        assignment.signature = sign(
            ACTIVE,
            &assignment.signed_preimage(&self.genesis_hash()),
            SignatureContext::Active,
        )?;
        let mut urls = urls.to_vec();
        urls.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let mut record = NodeListRecord::new(NodeListConfig {
            operator_set: self.set,
            rest_digest: self.rest,
            sequence,
            assignments: vec![assignment.clone()],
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
        let signature = sign(HOST.0, &request.signed_preimage(), SignatureContext::Host)?;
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

fn client(configured: Vec<NodeUrl>) -> NodeClient {
    NodeClient::new(NodeClientConfig {
        configured,
        resolver: Arc::new(SystemResolver::new()),
    })
    .with_request_deadline(DEADLINE)
}

/// One retained PUBLISH of `blob` at `routing` to `node`, past the network
/// under test, and the node's answer.
async fn publish_direct(
    node: &AdversarialNode,
    routing: [u8; 32],
    blob: Vec<u8>,
) -> TestResult<Result<[u8; 32], NodeError>> {
    let direct = NodeClient::new(NodeClientConfig {
        configured: vec![node.url()],
        resolver: Arc::new(SystemResolver::new()),
    })
    .with_request_deadline(Duration::from_secs(10));
    Ok(direct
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
        .await)
}

/// Publishes `log`'s units `from..to` to `node` past the network, in frames
/// of at most `MAX_EVENTS_PER_FRAME` events.
async fn seed_log(node: &AdversarialNode, log: &Identity, to: usize) -> TestResult {
    let per_frame = usize::try_from(MAX_EVENTS_PER_FRAME)?;
    let units = &log.units()[..to];
    let mut start = 0;
    while start < units.len() {
        let end = units.len().min(start + per_frame);
        let chunk: Vec<&[u8]> = units[start..end].iter().map(Vec::as_slice).collect();
        let frame = encode_key_event_frame(&log.identifier, u64::try_from(start)?, &chunk)?;
        publish_direct(node, did_routing(log), frame).await??;
        start = end;
    }
    Ok(())
}

fn did_routing(log: &Identity) -> [u8; 32] {
    routing_id(RoutingKind::KeyEvents, &log.identifier)
}

/// The `.well-known/scp` documents a test declares per node URL.
type Documents = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// The wait a test puts before each PUBLISH to a node URL.
type Delays = Arc<Mutex<HashMap<String, Duration>>>;

/// The node URLs whose every QUERY page a test answers with `ERR 4020`.
type RefusedReads = Arc<Mutex<HashSet<String>>>;

/// `NodeReader` as the network's three ports, with the `.well-known/scp`
/// document of a node a test names replaced, because a loopback `ws` node
/// serves none, and each PUBLISH to a node a test slows sent after its
/// wait.
struct Port {
    reader: NodeReader,
    documents: Documents,
    delays: Delays,
    refused_reads: RefusedReads,
}

impl NodeListSource for Port {
    type Error = <NodeReader as NodeListSource>::Error;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, Self::Error>> + Send {
        let refused = self
            .refused_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(url.as_str());
        let page = self.reader.query_page(url, query);
        async move {
            if refused {
                return Err(NodeError::Refused { code: 4020 });
            }
            page.await
        }
    }
}

impl WellKnownSource for Port {
    type FetchError = <NodeReader as WellKnownSource>::FetchError;

    fn well_known(
        &self,
        url: &NodeUrl,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, Self::FetchError>> + Send {
        let declared = self
            .documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(url.as_str())
            .cloned();
        let fetch = self.reader.well_known(url);
        async move {
            match declared {
                Some(document) => Ok(Some(document)),
                None => fetch.await,
            }
        }
    }
}

impl NodePublisher for Port {
    type PublishError = <NodeReader as NodePublisher>::PublishError;

    fn publish_retained(
        &self,
        url: &NodeUrl,
        routing_id: [u8; 32],
        blob: Vec<u8>,
    ) -> impl Future<Output = Result<PublishAnswer, Self::PublishError>> + Send {
        let delay = self
            .delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(url.as_str())
            .copied();
        let publish = self.reader.publish_retained(url, routing_id, blob);
        async move {
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            publish.await
        }
    }
}

type Store = Arc<EncryptingAdapter<InMemoryStorage>>;
type Network = NodeNetwork<Store, Port>;

/// The bootstrap node, the list context, and a network that adopted the
/// list at sequence 1 naming `listed`.
struct Setup {
    bootstrap: AdversarialNode,
    ctx: Ctx,
    net: Network,
    store: Store,
    documents: Documents,
    delays: Delays,
    refused_reads: RefusedReads,
    pointer: NodeListPointer,
    configured: Vec<NodeUrl>,
}

impl Setup {
    /// Publishes the list at `sequence` naming `listed` to the bootstrap
    /// node and has the network refresh to it.
    async fn relist(&self, sequence: u64, listed: &[NodeUrl]) -> TestResult {
        let record = self.ctx.record(sequence, listed)?;
        publish_direct(
            &self.bootstrap,
            node_list_routing_id(&self.ctx.genesis_hash()),
            record,
        )
        .await??;
        self.net
            .node_list_fetch()
            .ok_or("no pointer")?
            .refresh_node_list()
            .await?;
        if self.net.node_list().map(|list| list.sequence()) != Some(sequence) {
            return Err("the list was not adopted".into());
        }
        Ok(())
    }

    /// A second party's network over the same list, holding a store of its
    /// own.
    async fn reader(&self) -> TestResult<Network> {
        let net = network(&self.configured, self.pointer.clone()).await?;
        net.node_list_fetch()
            .ok_or("no pointer")?
            .refresh_node_list()
            .await?;
        Ok(net)
    }

    /// Declares `document` as `url`'s `.well-known/scp`.
    fn declare(&self, url: &NodeUrl, document: &str) {
        self.documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(url.as_str().to_owned(), document.as_bytes().to_vec());
    }

    /// Puts `delay` before each PUBLISH the network sends `url`.
    fn slow(&self, url: &NodeUrl, delay: Duration) {
        self.delays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(url.as_str().to_owned(), delay);
    }

    /// Answers every QUERY page the network asks `url` for with `ERR 4020`.
    fn refuse_reads(&self, url: &NodeUrl) {
        self.refused_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(url.as_str().to_owned());
    }
}

async fn network(configured: &[NodeUrl], pointer: NodeListPointer) -> TestResult<Network> {
    let store: Store = Arc::new(EncryptingAdapter::new(
        InMemoryStorage::new(),
        Zeroizing::new([3; 32]),
    ));
    Ok(NodeNetwork::with_pointer(
        store,
        Port {
            reader: NodeReader::new(client(configured.to_vec())),
            documents: Arc::new(Mutex::new(HashMap::new())),
            delays: Arc::new(Mutex::new(HashMap::new())),
            refused_reads: Arc::new(Mutex::new(HashSet::new())),
        },
        pointer,
    )
    .await?)
}

/// A network whose client dials the bootstrap node, `listed` and
/// `unlisted`, and which adopted a list naming `listed`.
async fn setup(listed: &[NodeUrl], unlisted: &[NodeUrl]) -> TestResult<Setup> {
    let ctx = Ctx::new()?;
    let bootstrap = node(NodePolicy::Honest).await?;
    seed_log(&bootstrap, &ctx.log, ctx.log.units().len()).await?;
    let pointer = NodeListPointer::with_any_address(NodeListPointerConfig {
        genesis_hash: ctx.genesis_hash(),
        bootstrap: vec![bootstrap.url()],
        min_list_sequence: 1,
    })?;
    let configured: Vec<NodeUrl> = std::iter::once(bootstrap.url())
        .chain(listed.iter().cloned())
        .chain(unlisted.iter().cloned())
        .collect();
    let store: Store = Arc::new(EncryptingAdapter::new(
        InMemoryStorage::new(),
        Zeroizing::new([3; 32]),
    ));
    let documents: Documents = Arc::new(Mutex::new(HashMap::new()));
    let delays: Delays = Arc::new(Mutex::new(HashMap::new()));
    let refused_reads: RefusedReads = Arc::new(Mutex::new(HashSet::new()));
    let net = NodeNetwork::with_pointer(
        Arc::clone(&store),
        Port {
            reader: NodeReader::new(client(configured.clone())),
            documents: Arc::clone(&documents),
            delays: Arc::clone(&delays),
            refused_reads: Arc::clone(&refused_reads),
        },
        pointer.clone(),
    )
    .await?;
    let setup = Setup {
        bootstrap,
        ctx,
        net,
        store,
        documents,
        delays,
        refused_reads,
        pointer,
        configured,
    };
    setup.relist(1, listed).await?;
    Ok(setup)
}

fn subject() -> TestResult<Identity> {
    incept(SUBJECT.0, SUBJECT.1, SUBJECT.2)
}

/// A log of the subject's inception and `rotations` rotations.
fn rotated(rotations: u8) -> TestResult<Identity> {
    let mut log = subject()?;
    for seed in 0..rotations {
        log = log.rotate(0x70 + seed)?;
    }
    Ok(log)
}

fn result_of(outcome: &PublishOutcome, url: &NodeUrl) -> Option<EntryResult> {
    outcome
        .per_entry
        .iter()
        .find(|entry| entry.entry == url.as_str())
        .map(|entry| entry.result)
}

/// The first sequence and event count of every key-event frame `node`
/// holds for `log`, in store order, with each frame's lifetime.
async fn held_frames(
    node: &AdversarialNode,
    log: &Identity,
) -> TestResult<Vec<(u64, usize, StoredLifetime)>> {
    node.held(&did_routing(log))
        .await?
        .into_iter()
        .map(|stored| {
            let frame = decode_key_event_frame(&stored.blob)?;
            Ok((
                frame.first().sequence(),
                frame.event_count(),
                stored.lifetime,
            ))
        })
        .collect()
}

const fn retained(lifetime: StoredLifetime) -> bool {
    matches!(lifetime, StoredLifetime::Retained { .. })
}

// --- criteria 1 and 5: frames to every entry, retained ----------------------

/// A twenty-event chain reaches both entries of the publication set as a
/// frame of `MAX_EVENTS_PER_FRAME` events and a frame of four, in sequence
/// order, each stored with `retain` and no TTL.
///
/// Mutants: one frame per event; a PUBLISH under a TTL.
#[tokio::test]
async fn publish_segments_the_chain_to_every_entry() -> TestResult {
    let log = rotated(19)?;
    let (a, b) = (
        node(NodePolicy::Honest).await?,
        node(NodePolicy::Honest).await?,
    );
    let setup = setup(&[a.url(), b.url()], &[]).await?;
    let outcome = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(outcome.per_entry.len(), 2);
    assert!(
        outcome
            .per_entry
            .iter()
            .all(|entry| entry.result == EntryResult::Accepted)
    );
    assert!(outcome.fallback_reached);
    assert_eq!(
        outcome.discarded_own,
        [] as [scp_identity::network::DiscardedOwnEvent; 0]
    );
    for serving in [&a, &b] {
        let frames = held_frames(serving, &log).await?;
        let shape: Vec<(u64, usize)> = frames
            .iter()
            .map(|(first, count, _)| (*first, *count))
            .collect();
        assert_eq!(shape, vec![(0, 16), (16, 4)]);
        assert!(frames.iter().all(|(_, _, lifetime)| retained(*lifetime)));
        assert_eq!(serving.publishes_received(), 2);
    }
    Ok(())
}

// --- criteria 2 and 3: what a published event must be -----------------------

/// A `KeyState` the operational key signed, which R3 discards because the
/// root signs every establishment event: the node answers `4044`, the
/// publisher's own check discards it, and the entry is not recorded
/// non-conforming. The discard is terminal (§3.10.5): the next cycle sends
/// nothing, reads `NotSent { OwnEventDiscarded }` and reports the event
/// again, and the retry driver returns on its first cycle without waiting.
///
/// Mutants: record a node non-conforming on every `4044`; re-send a
/// discarded own event; retry a cycle that reports one.
#[tokio::test]
async fn publish_reports_an_event_the_operational_key_signed() -> TestResult {
    let log = subject()?;
    let (bad, bad_digest) = op_signed_key_state(&log)?;
    let serving = node(NodePolicy::Honest).await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let first = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&first, &serving.url()),
        Some(EntryResult::Accepted)
    );
    let chain = vec![log.units()[0].clone(), bad];
    let outcome = setup.net.publish(&log.identifier, &chain).await?;
    assert_eq!(
        result_of(&outcome, &serving.url()),
        Some(EntryResult::Failed { code: 4044 })
    );
    assert_eq!(outcome.discarded_own.len(), 1);
    assert_eq!(outcome.discarded_own[0].event_digest, Some(bad_digest));
    assert_eq!(outcome.discarded_own[0].sequence, 1);
    assert_eq!(held_frames(&serving, &log).await?.len(), 1);
    let before = serving.publishes_received();
    let again = setup.net.publish(&log.identifier, &chain).await?;
    assert_eq!(
        result_of(&again, &serving.url()),
        Some(EntryResult::NotSent {
            reason: NotSentReason::OwnEventDiscarded
        })
    );
    assert_eq!(again.discarded_own, outcome.discarded_own);
    assert_eq!(serving.publishes_received(), before);
    let timer = Waits::default();
    let driven =
        publish_until_accepted(&setup.net, &log.identifier, &chain, &timer, |_| {}).await?;
    assert_eq!(driven.discarded_own, outcome.discarded_own);
    assert!(
        timer
            .waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
    assert_eq!(serving.publishes_received(), before);
    Ok(())
}

/// A timer that records each wait and returns at once.
#[derive(Default)]
struct Waits {
    waits: Mutex<Vec<Duration>>,
}

impl RetryTimer for Waits {
    fn wait(&self, delay: Duration) -> impl Future<Output = ()> + Send {
        self.waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(delay);
        std::future::ready(())
    }
}

/// A chain whose second unit carries sequence 2 is refused before any
/// PUBLISH: an event's sequence is its predecessor's plus one.
///
/// Mutant: frame the units at their positions whatever they carry.
#[tokio::test]
async fn publish_refuses_a_sequence_gap() -> TestResult {
    let log = rotated(2)?;
    let serving = node(NodePolicy::Honest).await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let gapped = vec![log.units()[0].clone(), log.units()[2].clone()];
    let refused = setup.net.publish(&log.identifier, &gapped).await;
    assert!(matches!(
        refused,
        Err(scp_identity::kel::IdentityError::IllegalKeyEvent {
            stage: CheckStep::Header
        })
    ));
    assert_eq!(serving.publishes_received(), 0);
    Ok(())
}

// --- criterion 4: idempotence ------------------------------------------------

/// The same frame published twice leaves one stored copy, under the node's
/// write rule; and a second `publish` of a chain the entry holds sends no
/// PUBLISH and reads `Accepted`.
///
/// Mutant: send every event on every cycle.
#[tokio::test]
async fn publish_twice_stores_one_copy() -> TestResult {
    let log = rotated(2)?;
    let direct = node(NodePolicy::Honest).await?;
    let units: Vec<&[u8]> = log.units().iter().map(Vec::as_slice).collect();
    let frame = encode_key_event_frame(&log.identifier, 0, &units)?;
    publish_direct(&direct, did_routing(&log), frame.clone()).await??;
    let second = publish_direct(&direct, did_routing(&log), frame).await?;
    assert!(second.is_err());
    assert_eq!(direct.held(&did_routing(&log)).await?.len(), 1);

    let serving = node(NodePolicy::Honest).await?;
    let setup = setup(&[serving.url()], &[]).await?;
    setup.net.publish(&log.identifier, log.units()).await?;
    let sent = serving.publishes_received();
    let again = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&again, &serving.url()),
        Some(EntryResult::Accepted)
    );
    assert_eq!(serving.publishes_received(), sent);
    assert_eq!(held_frames(&serving, &log).await?.len(), 1);
    Ok(())
}

// --- criteria 6, 7 and 8: retries -------------------------------------------

/// A timer that records each wait, and on the seventh relists the network
/// to `then`, an entry that accepts.
struct Relisting<'a> {
    setup: &'a Setup,
    then: NodeUrl,
    waits: Mutex<Vec<Duration>>,
}

impl RetryTimer for Relisting<'_> {
    fn wait(&self, delay: Duration) -> impl Future<Output = ()> + Send {
        let count = {
            let mut waits = self.waits.lock().unwrap_or_else(PoisonError::into_inner);
            waits.push(delay);
            waits.len()
        };
        async move {
            if count == 7
                && self
                    .setup
                    .relist(2, std::slice::from_ref(&self.then))
                    .await
                    .is_err()
            {
                self.waits
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Duration::ZERO);
            }
        }
    }
}

/// Seven cycles that no entry accepts wait 30 s, 1 min, 2 min, 4 min,
/// 8 min, 16 min, then 30 min; the sixth raises the degraded warning once;
/// and the eighth cycle reads the fallback set from the list adopted
/// during the seventh wait, so it reaches the new entry and stops.
///
/// Mutants: read the fallback set once before the first cycle; warn on
/// every failure past the sixth.
#[tokio::test]
async fn retries_back_off_warn_and_reread_the_list() -> TestResult {
    let log = subject()?;
    let refusing = node(NodePolicy::RejectPublish { code: INTERNAL }).await?;
    let accepting = node(NodePolicy::Honest).await?;
    let setup = setup(&[refusing.url()], &[accepting.url()]).await?;
    let timer = Relisting {
        setup: &setup,
        then: accepting.url(),
        waits: Mutex::new(Vec::new()),
    };
    let mut warnings = Vec::new();
    let outcome = publish_until_accepted(
        &setup.net,
        &log.identifier,
        log.units(),
        &timer,
        |warning| {
            warnings.push(warning.consecutive_failures);
        },
    )
    .await?;
    let waits: Vec<u64> = timer
        .waits
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(Duration::as_secs)
        .collect();
    assert_eq!(waits, vec![30, 60, 120, 240, 480, 960, 1_800]);
    assert_eq!(warnings, vec![6]);
    assert_eq!(outcome.per_entry.len(), 1);
    assert_eq!(
        result_of(&outcome, &accepting.url()),
        Some(EntryResult::Accepted)
    );
    assert_eq!(refusing.publishes_received(), 7);
    Ok(())
}

// --- criterion 9: a ceiling that admits no segment ---------------------------

/// An entry declaring a `max_blob_size` below one frame's fixed prefix plus
/// one event receives no PUBLISH and reads `NotSent { SegmentTooLarge }`;
/// the other entry still receives the chain.
///
/// Mutant: segment against the protocol bound whatever the entry declares.
#[tokio::test]
async fn publish_sends_nothing_past_a_declared_ceiling() -> TestResult {
    let log = subject()?;
    let small = node(NodePolicy::Honest).await?;
    let open = node(NodePolicy::Honest).await?;
    let setup = setup(&[small.url(), open.url()], &[]).await?;
    let ceiling = scp_protocol::node::KEY_EVENT_FRAME_OVERHEAD + log.units()[0].len() - 1;
    setup.declare(
        &small.url(),
        &format!(r#"{{"node_config":{{"max_blob_size":{ceiling}}}}}"#),
    );
    let outcome = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&outcome, &small.url()),
        Some(EntryResult::NotSent {
            reason: NotSentReason::SegmentTooLarge
        })
    );
    assert_eq!(small.publishes_received(), 0);
    assert_eq!(
        result_of(&outcome, &open.url()),
        Some(EntryResult::Accepted)
    );
    Ok(())
}

/// An entry declaring a one-event frame ceiling that answers each PUBLISH
/// just inside the request deadline passes the entry deadline before its
/// sixth frame and reads `Unreachable`, while the other entry of the same
/// cycle accepts the chain (§3.10.5).
///
/// Mutant: bound each frame and leave the entry's run unbounded.
#[tokio::test]
async fn a_slow_entry_ends_unreachable_at_the_entry_deadline() -> TestResult {
    let log = rotated(5)?;
    let slow = node(NodePolicy::Honest).await?;
    let honest = node(NodePolicy::Honest).await?;
    let mut setup = setup(&[slow.url(), honest.url()], &[]).await?;
    setup.net = setup.net.with_publish_deadlines(PublishDeadlines {
        request: Duration::from_millis(1_500),
        entry: Duration::from_secs(4),
    });
    let widest = log.units().iter().map(Vec::len).max().ok_or("no event")?;
    let ceiling = scp_protocol::node::KEY_EVENT_FRAME_OVERHEAD + widest;
    setup.declare(
        &slow.url(),
        &format!(r#"{{"node_config":{{"max_blob_size":{ceiling}}}}}"#),
    );
    setup.slow(&slow.url(), Duration::from_millis(1_000));
    let started = std::time::Instant::now();
    let outcome = setup.net.publish(&log.identifier, log.units()).await?;
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_eq!(
        result_of(&outcome, &slow.url()),
        Some(EntryResult::Unreachable)
    );
    assert!(slow.publishes_received() < 6);
    assert_eq!(
        result_of(&outcome, &honest.url()),
        Some(EntryResult::Accepted)
    );
    assert_eq!(held_frames(&honest, &log).await?.len(), 1);
    Ok(())
}

/// An entry that answers its QUERY pages with `ERR 4020` is reachable: it
/// is read as serving no event, sent the chain from the inception, and its
/// outcome sets `read_failed`. Where it already holds the inception the
/// frame draws `4040`, no refusal is recorded, and the next cycle sends it
/// again (§3.10.5).
///
/// Mutants: report an entry whose first page failed as `Unreachable`;
/// record a `4040` as a refusal.
#[tokio::test]
async fn an_entry_that_refuses_reads_is_still_sent_the_chain() -> TestResult {
    let log = rotated(2)?;
    let empty = node(NodePolicy::Honest).await?;
    let holding = node(NodePolicy::Honest).await?;
    seed_log(&holding, &log, 1).await?;
    let setup = setup(&[empty.url(), holding.url()], &[]).await?;
    setup.refuse_reads(&empty.url());
    setup.refuse_reads(&holding.url());
    let (empty_before, holding_before) = (empty.publishes_received(), holding.publishes_received());
    let outcome = setup.net.publish(&log.identifier, log.units()).await?;
    let read_failed = |url: &NodeUrl| {
        outcome
            .per_entry
            .iter()
            .find(|entry| entry.entry == url.as_str())
            .map(|entry| entry.read_failed)
    };
    assert_eq!(
        result_of(&outcome, &empty.url()),
        Some(EntryResult::Accepted)
    );
    assert_eq!(read_failed(&empty.url()), Some(true));
    assert_eq!(empty.publishes_received(), empty_before + 1);
    assert_eq!(held_frames(&empty, &log).await?.len(), 1);
    assert_eq!(
        result_of(&outcome, &holding.url()),
        Some(EntryResult::Failed { code: 4040 })
    );
    assert_eq!(read_failed(&holding.url()), Some(true));
    assert_eq!(holding.publishes_received(), holding_before + 1);
    let again = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&again, &holding.url()),
        Some(EntryResult::Failed { code: 4040 })
    );
    assert_eq!(holding.publishes_received(), holding_before + 2);
    Ok(())
}

// --- criterion 10: only what an entry lacks ----------------------------------

/// An entry holding all but the last two events of a five-event chain
/// receives one frame that opens at the first of them.
///
/// Mutant: open every cycle's frames at the inception.
#[tokio::test]
async fn publish_opens_at_the_first_lacking_event() -> TestResult {
    let log = rotated(4)?;
    let serving = node(NodePolicy::Honest).await?;
    seed_log(&serving, &log, 3).await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let before = serving.publishes_received();
    let outcome = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&outcome, &serving.url()),
        Some(EntryResult::Accepted)
    );
    assert_eq!(serving.publishes_received(), before + 1);
    let frames = held_frames(&serving, &log).await?;
    assert!(
        frames
            .iter()
            .any(|(first, count, _)| (*first, *count) == (3, 2))
    );
    Ok(())
}

// --- criteria 11 and 12: answers of 4044 -------------------------------------

/// A node that answers `4044` to a legal frame: no `DiscardedOwnEvent`,
/// and the next cycle sends that node nothing and reads
/// `NotSent { NonConforming }`.
///
/// Mutant: re-send the frame on the next cycle.
#[tokio::test]
async fn non_conforming_node_is_not_sent_the_frame_again() -> TestResult {
    let log = subject()?;
    let lying = node(NodePolicy::RejectPublish { code: 4044 }).await?;
    let setup = setup(&[lying.url()], &[]).await?;
    let first = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&first, &lying.url()),
        Some(EntryResult::Failed { code: 4044 })
    );
    assert_eq!(
        first.discarded_own,
        [] as [scp_identity::network::DiscardedOwnEvent; 0]
    );
    assert_eq!(lying.publishes_received(), 1);
    let second = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&second, &lying.url()),
        Some(EntryResult::NotSent {
            reason: NotSentReason::NonConforming
        })
    );
    assert_eq!(
        second.discarded_own,
        [] as [scp_identity::network::DiscardedOwnEvent; 0]
    );
    assert_eq!(lying.publishes_received(), 1);
    Ok(())
}

/// An own `KeyState` at sequence 1 listing two `#active` keys `Current`
/// (R3 indicator A26), framed with the inception and answered `4044`:
/// one `DiscardedOwnEvent` at `Content`, and no re-send in the cycle.
///
/// Mutant: re-send the frame without the discarded event.
#[tokio::test]
async fn own_discarded_event_is_reported_once() -> TestResult {
    let log = subject()?;
    let (own, own_digest) = a26(&log)?;
    let serving = node(NodePolicy::Honest).await?;
    let setup = setup(&[serving.url()], &[]).await?;
    let chain = vec![log.units()[0].clone(), own];
    let outcome = setup.net.publish(&log.identifier, &chain).await?;
    assert_eq!(
        result_of(&outcome, &serving.url()),
        Some(EntryResult::Failed { code: 4044 })
    );
    assert_eq!(outcome.discarded_own.len(), 1);
    assert_eq!(outcome.discarded_own[0].event_digest, Some(own_digest));
    assert_eq!(outcome.discarded_own[0].stage, CheckStep::Content);
    assert_eq!(serving.publishes_received(), 1);
    assert!(serving.held(&did_routing(&log)).await?.is_empty());
    Ok(())
}

// --- criterion 13: confirmed publication and the fallback set ----------------

/// Three listed nodes holding the subject's log and a record naming `own`,
/// a network that adopted the record, then relisted to `fallback` alone.
async fn own_node_setup(
    own: &AdversarialNode,
    fallback: &AdversarialNode,
) -> TestResult<(Setup, Identity, Vec<AdversarialNode>)> {
    let log = subject()?;
    let mut listed = Vec::new();
    for _ in 0..3 {
        let serving = node(NodePolicy::Honest).await?;
        seed_log(&serving, &log, 1).await?;
        let record = signed_record(
            &log,
            1,
            vec![ServiceEntry::scp_node("#node-0".to_owned(), &own.url())],
        )?;
        publish_direct(
            &serving,
            routing_id(RoutingKind::ServiceRecord, &log.identifier),
            record.frame().to_vec(),
        )
        .await??;
        listed.push(serving);
    }
    let urls: Vec<NodeUrl> = listed.iter().map(AdversarialNode::url).collect();
    let setup = setup(&urls, &[own.url(), fallback.url()]).await?;
    let verdict = setup.net.read_service_record(&log.identifier).await?;
    if !matches!(verdict, ServiceRecordVerdict::Adopted { .. }) {
        return Err(format!("the record was not adopted: {verdict:?}").into());
    }
    setup.relist(2, &[fallback.url()]).await?;
    Ok((setup, log, listed))
}

/// Only the identity's own node accepts: the write is accepted, and
/// `fallback_reached` is false, the degraded report.
///
/// Mutant: set `fallback_reached` from any acceptance.
#[tokio::test]
async fn only_own_node_accepts() -> TestResult {
    let own = node(NodePolicy::Honest).await?;
    let fallback = node(NodePolicy::RejectPublish { code: INTERNAL }).await?;
    let (setup, log, _listed) = own_node_setup(&own, &fallback).await?;
    let outcome = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(outcome.per_entry.len(), 2);
    assert_eq!(result_of(&outcome, &own.url()), Some(EntryResult::Accepted));
    assert_eq!(
        result_of(&outcome, &fallback.url()),
        Some(EntryResult::Failed { code: INTERNAL })
    );
    assert!(outcome.accepted_by_any());
    assert!(!outcome.fallback_reached);
    Ok(())
}

/// Only a fallback node accepts: the write is accepted and
/// `fallback_reached` is true, while the own node's refusal is reported.
///
/// Mutant: send the fallback set nothing once the own node answers.
#[tokio::test]
async fn only_fallback_node_accepts() -> TestResult {
    let own = node(NodePolicy::RejectPublish { code: INTERNAL }).await?;
    let fallback = node(NodePolicy::Honest).await?;
    let (setup, log, _listed) = own_node_setup(&own, &fallback).await?;
    let outcome = setup.net.publish(&log.identifier, log.units()).await?;
    assert_eq!(
        result_of(&outcome, &own.url()),
        Some(EntryResult::Failed { code: INTERNAL })
    );
    assert_eq!(
        result_of(&outcome, &fallback.url()),
        Some(EntryResult::Accepted)
    );
    assert!(outcome.accepted_by_any());
    assert!(outcome.fallback_reached);
    Ok(())
}

// --- criteria 14 and 15: the service record and its identity links ---------

/// `log`'s record at `sequence` carrying `entries`, signed by its `#active`
/// key and checked under its own retained chain.
fn signed_record(
    log: &Identity,
    sequence: u64,
    entries: Vec<ServiceEntry>,
) -> TestResult<SignedServiceRecord> {
    let encoded = encode_service_record(&ServiceRecord {
        identifier: log.identifier,
        sequence,
        entries,
    })?;
    let signature = sign(
        SUBJECT.1,
        encoded.signed_preimage().as_bytes(),
        SignatureContext::Active,
    )?;
    Ok(encode_service_record_frame(
        encoded,
        &signature,
        &log.retained()?,
    )?)
}

/// An identity link attestation of `log` signed by its `#active` key.
fn link(
    log: &Identity,
    platform: &str,
    handle: &str,
) -> TestResult<CompositeIdentityLinkAttestation> {
    let did = DID::from(log.identifier.to_string());
    let unsigned = IdentityLinkAttestation {
        id: IdentityLinkAttestation::compute_id(&did, platform, handle, 1_000),
        attestation_type: Cow::Borrowed(ATTESTATION_TYPE_IDENTITY_LINK),
        issuer: did.clone(),
        subject: did,
        issued_at: 1_000,
        expires_at: None,
        claim: AttestationClaim::new(platform.to_owned(), handle.to_owned(), None),
        evidence: AttestationEvidence {
            method: registry_verification_method(platform).ok_or("an unregistered platform")?,
            proof: "proof".to_owned(),
            verified_at: 1_000,
            verifier_did: None,
        },
        revocation_status: RevocationStatus::Active,
        signature: Vec::new(),
    };
    let signature = sign(
        SUBJECT.1,
        identity_link_preimage(&unsigned)?.as_bytes(),
        SignatureContext::Active,
    )?;
    Ok(CompositeIdentityLinkAttestation::new(unsigned, signature))
}

/// Signs `attestation` again, after a field changed, with the subject's
/// `#active` key: the composite over its whole §3.5.2 preimage.
fn sign_link(attestation: &mut CompositeIdentityLinkAttestation) -> TestResult {
    attestation.signature = sign(
        SUBJECT.1,
        attestation.signing_preimage()?.as_bytes(),
        SignatureContext::Active,
    )?;
    Ok(())
}

/// The record carrying the subject's identity links reaches every entry at
/// `scp:svc:` with `retain`; a second party reads it from the nodes, finds
/// one `ScpIdentityLinkAttestation` entry per attestation, and binds each
/// entry to the attestation it names under the `ResolvedState` it
/// resolved (§3.5.3): an entry handed another platform's attestation is
/// refused, and `read_identity_links` accepts no entry while the
/// attestation store is absent.
///
/// Mutants: publish the record under a TTL; carry no identity-link entry;
/// bind an entry to any attestation that verifies; accept an entry the
/// reader fetched no attestation for.
#[tokio::test]
async fn service_record_carries_verifiable_identity_links() -> TestResult {
    let log = subject()?;
    let mut listed = Vec::new();
    for _ in 0..3 {
        listed.push(node(NodePolicy::Honest).await?);
    }
    let urls: Vec<NodeUrl> = listed.iter().map(AdversarialNode::url).collect();
    let setup = setup(&urls, &[]).await?;
    setup.net.publish(&log.identifier, log.units()).await?;
    let links = vec![
        link(&log, "github.com", "octocat")?,
        link(&log, "mastodon", "a")?,
        link(&log, "google.com", "1234")?,
    ];
    let now = SystemTime::now();
    let record = signed_record(
        &log,
        1,
        identity_link_entries(&log.identifier, &log.resolved_at(now)?, &links, now)?,
    )?;
    let outcome = setup
        .net
        .publish_service_record(&log.identifier, &record)
        .await?;
    assert_eq!(outcome.per_entry.len(), 3);
    assert!(
        outcome
            .per_entry
            .iter()
            .all(|entry| entry.result == EntryResult::Accepted)
    );
    let svc = routing_id(RoutingKind::ServiceRecord, &log.identifier);
    for serving in &listed {
        let held = serving.held(&svc).await?;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].blob, record.frame());
        assert!(retained(held[0].lifetime));
    }

    let reader = setup.reader().await?;
    let ServiceRecordVerdict::Adopted { record: read } =
        reader.read_service_record(&log.identifier).await?
    else {
        return Err("the reader adopted no record".into());
    };
    let resolved = reader.resolve(&log.identifier).await?;
    let state = resolved
        .key_state
        .ok_or("the reader resolved no key state")?;
    // The reader verifies after it resolved, never before.
    let read_at = SystemTime::now();
    let entries: Vec<&ServiceEntry> = read
        .entries()
        .iter()
        .filter(|entry| entry.entry_type == IDENTITY_LINK_ATTESTATION_TYPE)
        .collect();
    assert_eq!(entries.len(), links.len());
    for entry in &entries {
        let attestation = links
            .iter()
            .find(|attestation| attestation.id == entry.service_endpoint)
            .ok_or("an entry names no published attestation")?;
        // Verified under the composite `#active` key. Only the Class 1
        // platform's link is verified; a signed post's link
        // waits on the consumer's fetch of its proof (§3.5.3).
        let class_one = attestation.claim.platform == "google.com";
        assert_eq!(
            verify_identity_link_entry(&read, entry, attestation, &state, read_at),
            Ok(if class_one {
                IdentityLinkVerdict::Verified
            } else {
                IdentityLinkVerdict::Unverified
            })
        );
        let mut revoked = attestation.clone();
        revoked.revocation_status = RevocationStatus::Revoked {
            revoked_at: 1_200,
            reason: String::new(),
            revoked_by: revoked.issuer.clone(),
        };
        sign_link(&mut revoked)?;
        assert_eq!(
            verify_identity_link_entry(&read, entry, &revoked, &state, read_at),
            Err(IdentityLinkError::Revoked)
        );
        let other = links
            .iter()
            .find(|other| other.id != attestation.id)
            .ok_or("one attestation")?;
        assert_eq!(
            verify_identity_link_entry(&read, entry, other, &state, read_at),
            Err(IdentityLinkError::EntryUnbound)
        );
    }
    let reads = reader
        .read_identity_links(&log.identifier)
        .await?
        .ok_or("the reader adopted no record")?;
    assert_eq!(reads.len(), links.len());
    assert!(
        reads
            .iter()
            .all(|read| read.verdict == Err(IdentityLinkError::AttestationStoreAbsent))
    );
    Ok(())
}

/// A record at a sequence below the retained one, or at the same sequence
/// with other bytes, is refused before any write: the store keeps the
/// retained record and no node receives a PUBLISH. The same record again
/// publishes without a store write.
///
/// Mutant: overwrite the retained record whatever its sequence.
#[tokio::test]
async fn an_older_service_record_is_refused() -> TestResult {
    let log = subject()?;
    let serving = node(NodePolicy::Honest).await?;
    let setup = setup(&[serving.url()], &[]).await?;
    // A node admits a service record only for an identity whose log it
    // holds.
    setup.net.publish(&log.identifier, log.units()).await?;
    let newer = signed_record(&log, 2, Vec::new())?;
    setup
        .net
        .publish_service_record(&log.identifier, &newer)
        .await?;
    let svc = routing_id(RoutingKind::ServiceRecord, &log.identifier);
    assert_eq!(serving.held(&svc).await?.len(), 1);
    let sent = serving.publishes_received();
    let older = signed_record(&log, 1, Vec::new())?;
    assert_eq!(
        setup
            .net
            .publish_service_record(&log.identifier, &older)
            .await,
        Err(IdentityError::ServiceRecordNotNewer {
            held: 2,
            offered: 1
        })
    );
    let other = signed_record(
        &log,
        2,
        vec![ServiceEntry::scp_node(
            format!("{}#node", log.identifier),
            &serving.url(),
        )],
    )?;
    assert_eq!(
        setup
            .net
            .publish_service_record(&log.identifier, &other)
            .await,
        Err(IdentityError::ServiceRecordNotNewer {
            held: 2,
            offered: 2
        })
    );
    assert_eq!(serving.publishes_received(), sent);
    let again = setup
        .net
        .publish_service_record(&log.identifier, &newer)
        .await?;
    assert_eq!(
        result_of(&again, &serving.url()),
        Some(EntryResult::Accepted)
    );
    assert_eq!(serving.publishes_received(), sent);
    let held = serving.held(&svc).await?;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].blob, newer.frame());
    Ok(())
}

// --- criterion 15: observe_self ----------------------------------------------

/// One pass over an entry behind the controller's log, one ahead of it and
/// one holding a fork R6 ranks below it: one observation per entry; the
/// pass adopts the entry ahead and publishes it nothing; the entry behind
/// and the forked entry are each sent the events of the adopted log they
/// lack and accept them.
///
/// Mutants: publish to every entry whatever its relation; publish the
/// caller's log rather than the one the pass adopted.
#[tokio::test]
async fn observe_self_republishes_where_r10_names() -> TestResult {
    let log = subject()?;
    let own = log.clone().rollover(0x4a)?;
    let ahead_log = own.clone().rotate(0x4c)?;
    let fork = log.clone().rotate(0x49)?;
    let behind = node(NodePolicy::Honest).await?;
    seed_log(&behind, &log, 1).await?;
    let ahead = node(NodePolicy::Honest).await?;
    seed_log(&ahead, &ahead_log, ahead_log.units().len()).await?;
    let forked = node(NodePolicy::Honest).await?;
    seed_log(&forked, &fork, fork.units().len()).await?;
    let setup = setup(&[behind.url(), ahead.url(), forked.url()], &[]).await?;
    let ahead_before = ahead.publishes_received();

    let pass = setup.net.observe_self(&log.identifier, own.units()).await?;
    assert_eq!(pass.entries.len(), 3);
    let mut named: Vec<&str> = pass
        .entries
        .iter()
        .map(|entry| entry.entry.as_str())
        .collect();
    named.sort_unstable();
    named.dedup();
    assert_eq!(named.len(), 3);
    let chains_at = |url: &NodeUrl| -> TestResult<Vec<scp_identity::network::ChainObservation>> {
        let entry = pass
            .entries
            .iter()
            .find(|entry| entry.entry == url.as_str())
            .ok_or("an entry is missing")?;
        let EntryReach::Answered(chains) = &entry.reach else {
            return Err("an entry was not read to exhaustion".into());
        };
        Ok(chains.clone())
    };
    let behind_chains = chains_at(&behind.url())?;
    assert_eq!(behind_chains.len(), 1);
    assert_eq!(behind_chains[0].relation, ChainRelation::Superseded);
    assert_eq!(behind_chains[0].republished, Some(EntryResult::Accepted));
    let ahead_chains = chains_at(&ahead.url())?;
    assert_eq!(
        ahead_chains[0].relation,
        ChainRelation::Extending(scp_identity::network::ExtendingAct::Adopted)
    );
    assert_eq!(ahead_chains[0].republished, None);
    assert_eq!(ahead.publishes_received(), ahead_before);
    let forked_chains = chains_at(&forked.url())?;
    assert_eq!(forked_chains[0].relation, ChainRelation::Diverged);
    assert_eq!(forked_chains[0].republished, Some(EntryResult::Accepted));

    let adopted = setup
        .net
        .retained_log(&log.identifier)
        .await?
        .ok_or("no retained log")?;
    assert_eq!(adopted.units, ahead_log.units());
    let behind_frames = held_frames(&behind, &log).await?;
    assert!(
        behind_frames
            .iter()
            .any(|(first, count, _)| (*first, *count) == (1, 2))
    );
    let forked_frames = held_frames(&forked, &log).await?;
    assert!(
        forked_frames
            .iter()
            .any(|(first, count, _)| (*first, *count) == (1, 2))
    );
    Ok(())
}

/// A store record the re-publication cannot read leaves the pass whole:
/// the observation names its entry and the relation it read, and carries
/// the error in `republish_failure` instead of failing the pass.
///
/// Mutant: return the re-publication's error from `observe_self`.
#[tokio::test]
async fn a_republication_store_error_keeps_the_observation() -> TestResult {
    let log = subject()?;
    let own = log.clone().rollover(0x4a)?;
    let behind = node(NodePolicy::Honest).await?;
    seed_log(&behind, &log, 1).await?;
    let setup = setup(&[behind.url()], &[]).await?;
    setup
        .store
        .store(
            &format!(
                "identity/{}/non_conforming",
                hex::encode(log.identifier.as_bytes())
            ),
            b"not a record",
        )
        .await?;
    let pass = setup.net.observe_self(&log.identifier, own.units()).await?;
    assert_eq!(pass.republish_failure, Some(IdentityError::PersistFailed));
    assert_eq!(pass.entries.len(), 1);
    let EntryReach::Answered(chains) = &pass.entries[0].reach else {
        return Err("the entry was not read to exhaustion".into());
    };
    assert_eq!(chains[0].relation, ChainRelation::Superseded);
    assert_eq!(chains[0].republished, None);
    Ok(())
}

// --- events R3 discards -------------------------------------------------------

/// The root signer group every event here names: index 0, composite.
fn root_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        algorithms: vec![SigningAlgorithm::MlDsa87EcdsaP384Sha512],
    }
}

fn entry(key: &CompositePublicKey, role: EntryRole, condition: KeyCondition) -> SnapshotEntry {
    SnapshotEntry {
        key_id: *key.key_id().as_bytes(),
        role,
        condition,
        compromised_from: 0,
        custody_type: CustodyType::Software,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    }
}

/// The unit `BE32(len) ‖ signed preimage ‖ signature` signed by
/// `signing_key`'s composite over the whole signed preimage under `Root`
/// (§9.7.4.2), and its digest.
fn signed_unit(
    preimage: &EventPreimage,
    signing_key: &CompositeSigningKey,
) -> TestResult<(Vec<u8>, [u8; 32])> {
    let signed = encode_preimage(preimage)?.signed_preimage();
    let digest: [u8; 32] = Sha256::digest(&signed).into();
    let signature = IndexedSignature::from(ScpSignature::from_composite(
        &signing_key.sign(&signed, SignatureContext::Root)?,
    )?);
    let mut unit = u32::try_from(signed.len())?.to_be_bytes().to_vec();
    unit.extend_from_slice(&signed);
    unit.extend_from_slice(signature.as_bytes());
    Ok((unit, digest))
}

/// A `KeyState` at sequence 1 rotating `#active`, with `keys` listed and
/// `installed` carried in field 13.
fn key_state(
    log: &Identity,
    keys: Vec<SnapshotEntry>,
    installed: Vec<CompositePublicKey>,
) -> EventPreimage {
    EventPreimage::key_state(KeyStateFields {
        identifier: log.identifier,
        sequence: 1,
        predecessor_digest: log.head,
        root_group: root_group(),
        key_state: KeyStateSnapshot {
            root_threshold: 1,
            keys,
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        },
        seals: Vec::new(),
        installed_keys: installed,
    })
}

fn root_entry() -> TestResult<SnapshotEntry> {
    Ok(entry(
        &public_key(SUBJECT.0)?,
        EntryRole::RootMember,
        KeyCondition::Current,
    ))
}

/// A legal rotation's content, signed by the operational `#active` key in
/// place of the root.
fn op_signed_key_state(log: &Identity) -> TestResult<(Vec<u8>, [u8; 32])> {
    let installed = public_key(0x67)?;
    let preimage = key_state(
        log,
        vec![
            root_entry()?,
            entry(&installed, EntryRole::Active, KeyCondition::Current),
            entry(
                &public_key(SUBJECT.1)?,
                EntryRole::Active,
                KeyCondition::Superseded,
            ),
        ],
        vec![installed],
    );
    signed_unit(&preimage, &key(SUBJECT.1)?)
}

/// A `KeyState` listing two `#active` keys `Current` (R3 indicator A26),
/// signed by the root.
fn a26(log: &Identity) -> TestResult<(Vec<u8>, [u8; 32])> {
    let first = public_key(0x67)?;
    let second = public_key(0x68)?;
    let preimage = key_state(
        log,
        vec![
            root_entry()?,
            entry(&first, EntryRole::Active, KeyCondition::Current),
            entry(
                &public_key(SUBJECT.1)?,
                EntryRole::Active,
                KeyCondition::Superseded,
            ),
            entry(&second, EntryRole::Active, KeyCondition::Current),
        ],
        vec![first, second],
    );
    signed_unit(&preimage, &key(SUBJECT.0)?)
}
