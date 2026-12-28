//! `NodeNetwork` over `NodeReader` against `scp_testing`'s adversarial
//! nodes, through the real `NodeClient` over loopback `WebSocket`s: a silent
//! source (row F36), a corrupting source (F37), and a first-launch source
//! that withholds an operator's newest events (F38).

use scp_protocol::crypto::anchored_key::FreshState;
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::signature_field::ScpSignature;
use scp_did::{Identifier, NodeUrl};
use scp_identity::backend::IdentityBackend;
use scp_identity::network::NodeNetwork;
use scp_kel::{RoutingKind, node_list_routing_id, routing_id};
use scp_node::public_records::PublicRecordTerms;
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::in_memory::InMemoryStorage;
use scp_protocol::context::chain::{RecordSigRequest, RecordSigRequestConfig, SigningAssignment};
use scp_protocol::context::genesis::{OperatorSet, ReaderGenesis, genesis_hash_from_commitment};
use scp_protocol::context::host_assignment::{HostAssignment, current_assignment};
use scp_protocol::context::submission::HeldGenesis;
use scp_protocol::node::{
    NodeListConfig, NodeListPointer, NodeListPointerConfig, NodeListRecord, NodeListRejection,
    ReadFailure, RefreshOutcome, encode_key_event_frame,
};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, key_id, wrap_key_id};
use scp_relay_client::BlobLifetime;
use scp_testing::nodes::{AdversarialNode, AdversarialNodeConfig, NodePolicy, Silenced};
use zeroize::Zeroizing;

use scp_transport::native::node_client::{
    NodeClient, NodeClientConfig, NodeError, Publish, SystemResolver,
};
use scp_transport::native::node_reader::NodeReader;

type Store = Arc<EncryptingAdapter<InMemoryStorage>>;
type Network = NodeNetwork<Store, NodeReader>;

/// The request deadline the reader's client runs under, so a silent node
/// times out within the test.
const DEADLINE: Duration = Duration::from_millis(400);

/// The operator's host pair the record is signed under, and the pair a
/// rotation replaces it with.
const HOST: (u8, u8) = (0x13, 0x14);
const NEW_HOST: (u8, u8) = (0x15, 0x16);

/// The operator's `#active` key seed.
const ACTIVE: u8 = 0x11;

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

/// One operator at threshold 1 and the context's remainder.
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

    /// The pointer at this context over `bootstrap`, sorted as §9.6.3
    /// requires. The nodes listen on loopback, so it skips the two address
    /// rules.
    fn pointer(&self, mut bootstrap: Vec<NodeUrl>) -> TestResult<NodeListPointer> {
        bootstrap.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        Ok(NodeListPointer::with_any_address(NodeListPointerConfig {
            genesis_hash: self.genesis_hash(),
            bootstrap,
            min_list_sequence: 1,
        })?)
    }

    /// The record at `sequence` naming `urls`, carrying `log`'s assignment
    /// of [`HOST`] at its head and signed under it.
    fn record(&self, log: &Identity, sequence: u64, urls: &[NodeUrl]) -> TestResult<Vec<u8>> {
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

/// A client that dials each of `nodes` at its loopback address, as a
/// deployer-configured node.
fn client(nodes: &[&AdversarialNode]) -> NodeClient {
    NodeClient::new(NodeClientConfig {
        configured: nodes.iter().map(|node| node.url()).collect(),
        resolver: Arc::new(SystemResolver::new()),
    })
    .with_request_deadline(DEADLINE)
}

/// Publishes `blob` at `routing` to `node` as a retained record.
async fn publish(node: &AdversarialNode, routing: [u8; 32], blob: Vec<u8>) -> TestResult {
    client(&[node])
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

/// Publishes `log`'s events from `from` on as one key-event frame.
async fn publish_events(node: &AdversarialNode, log: &Identity, from: usize) -> TestResult {
    let units: Vec<&[u8]> = log.units()[from..].iter().map(Vec::as_slice).collect();
    let frame = encode_key_event_frame(&log.identifier, u64::try_from(from)?, &units)?;
    publish(
        node,
        routing_id(RoutingKind::KeyEvents, &log.identifier),
        frame,
    )
    .await
}

async fn network(pointer: NodeListPointer, nodes: &[&AdversarialNode]) -> TestResult<Network> {
    let store = Arc::new(EncryptingAdapter::new(
        InMemoryStorage::new(),
        Zeroizing::new([3; 32]),
    ));
    Ok(NodeNetwork::with_pointer(store, NodeReader::new(client(nodes)), pointer).await?)
}

/// F36: one of two bootstrap nodes answers no QUERY. The refresh reports
/// it unexhausted with the reader's timeout and adopts the record the
/// other serves.
#[tokio::test]
async fn silent_source_does_not_block_refresh() -> TestResult {
    let log = operator()?;
    let ctx = Ctx::new(&log.identifier)?;
    let silent = node(NodePolicy::Silence {
        messages: Silenced::Queries,
    })
    .await?;
    let honest = node(NodePolicy::Honest).await?;
    let frame = ctx.record(&log, 1, &[honest.url()])?;
    for serving in [&silent, &honest] {
        publish_events(serving, &log, 0).await?;
        publish(
            serving,
            node_list_routing_id(&ctx.genesis_hash()),
            frame.clone(),
        )
        .await?;
    }
    let net = network(
        ctx.pointer(vec![silent.url(), honest.url()])?,
        &[&silent, &honest],
    )
    .await?;
    let report = net
        .node_list_fetch()
        .ok_or("no pointer")?
        .refresh_node_list()
        .await?;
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
            .any(|read| read.url == silent.url()
                && read.routing_id == node_list_routing_id(&ctx.genesis_hash())
                && matches!(read.failure, Some(ReadFailure::Port(NodeError::Timeout))))
    );
    assert_eq!(net.node_list().map(|list| list.sequence()), Some(1));
    Ok(())
}

/// F37: one of two nodes changes the last byte of every blob it serves.
/// Its copy of the record is refused and the honest copy is adopted.
#[tokio::test]
async fn corrupt_copy_refused_honest_copy_adopted() -> TestResult {
    let log = operator()?;
    let ctx = Ctx::new(&log.identifier)?;
    let corrupt = node(NodePolicy::CorruptRecords).await?;
    let honest = node(NodePolicy::Honest).await?;
    let frame = ctx.record(&log, 1, &[honest.url()])?;
    for serving in [&corrupt, &honest] {
        publish_events(serving, &log, 0).await?;
        publish(
            serving,
            node_list_routing_id(&ctx.genesis_hash()),
            frame.clone(),
        )
        .await?;
    }
    let net = network(
        ctx.pointer(vec![corrupt.url(), honest.url()])?,
        &[&corrupt, &honest],
    )
    .await?;
    let report = net
        .node_list_fetch()
        .ok_or("no pointer")?
        .refresh_node_list()
        .await?;
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert!(
        report
            .rejected
            .iter()
            .any(|(url, _)| url.as_ref() == Some(&corrupt.url()))
    );
    assert_eq!(
        net.node_list().map(|list| list.record().encode_frame()),
        Some(frame)
    );
    Ok(())
}

/// F38: the operator rotated the host key the record is signed under, and
/// the one first-launch source withholds that event. The record is accepted
/// (the residual §9.6.3 states); the next refresh reads the node the record
/// lists, which serves the rotation, and drops it.
#[tokio::test]
async fn first_launch_residual_then_refresh_drops() -> TestResult {
    let log = operator()?;
    let ctx = Ctx::new(&log.identifier)?;
    let signed_at = log.units().len();
    let rotated = log.clone().rotate_host(HOST.0, NEW_HOST.0, NEW_HOST.1)?;
    let withholding = node(NodePolicy::WithholdSuffix {
        from_seq: u64::try_from(signed_at)?,
    })
    .await?;
    let honest = node(NodePolicy::Honest).await?;
    let frame = ctx.record(&log, 1, &[honest.url()])?;
    for serving in [&withholding, &honest] {
        publish_events(serving, &log, 0).await?;
        publish(
            serving,
            node_list_routing_id(&ctx.genesis_hash()),
            frame.clone(),
        )
        .await?;
        publish_events(serving, &rotated, signed_at).await?;
    }
    let net = network(
        ctx.pointer(vec![withholding.url()])?,
        &[&withholding, &honest],
    )
    .await?;
    let first = net
        .node_list_fetch()
        .ok_or("no pointer")?
        .refresh_node_list()
        .await?;
    assert_eq!(
        first.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    let later = net
        .node_list_fetch()
        .ok_or("no pointer")?
        .refresh_node_list()
        .await?;
    assert_eq!(
        later.outcome,
        RefreshOutcome::NoneAccepted { dropped: Some(1) }
    );
    assert!(later.rejected.iter().any(|(_, rejection)| matches!(
        rejection,
        NodeListRejection::BelowThreshold { counted: 0, .. }
    )));
    assert!(net.node_list().is_none());
    Ok(())
}
