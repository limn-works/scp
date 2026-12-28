//! A member that installs a tree it did not build, with every held chain
//! fetched from `scp_testing`'s adversarial nodes through `NodeReader` and
//! the real `NodeClient` over loopback `WebSocket`s (`09-security-model.md`
//! §9.7.1, "Verification (MUST): a member that installs a tree it did not
//! build" and "Where chain bytes come from"; SCP-403 criteria 1 and 2).
//!
//! An existing member's positions come from `KeyPositions::apply_commit`
//! and `merge` over Commits a committer C sends, as every receiver builds
//! them. The installer decodes their RFC 8785 form, asks the nodes for the
//! held chains by recorded digest, takes each Contested position's branch
//! frames from the group state, and must reach the existing member's
//! positions, chain bytes included.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use scp_clock::SystemClock;
use scp_crypto::SignError;
use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_did::{DID, Identifier, NodeUrl};
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
use scp_event_log::payload::{KeyPositionRecordedPayload, MembershipChangePayload, encode_payload};
use scp_event_log::{EventPayload, EventType};
use scp_identity::network::fetch_held_chains;
use scp_kel::constants::MAX_EVENTS_PER_FRAME;
use scp_kel::{RoutingKind, routing_id};
use scp_mls::attested_mint::{
    AttestationSigner, ContextLeafFounding, KeyPackageMint, found_attested_group,
    mint_attested_key_package,
};
use scp_mls::governance_leaf_block::GovernanceLeafBlockInput;
use scp_mls::group::{ScpMlsGroup, join_group_from_bytes};
use scp_mls::leaf_map_store::read_leaf_maps;
use scp_mls::tree_install::{TreeInstall, TreeInstallOutcome, held_tips, install_tree};
use scp_mls::{AttestedCommit, ReplacementMint, commit_with_attested_path, merge_attested_commit};
use scp_node::public_records::PublicRecordTerms;
use scp_protocol::context::governance::GovernanceModelConfig;
use scp_protocol::context::governance::state::{GenesisGovernance, GovernanceState};
use scp_protocol::context::governance::wire::GovernanceBody;
use scp_protocol::context::key_positions::{
    CommitContents, ContestedBranches, EpochTree, InstallOutcome, InstallRefusal,
    KeyHistoryAdvance, KeyPosition, KeyPositionCommit, KeyPositionMerge, KeyPositions, LeafChanges,
    LeafStanding, PositionBasis, PositionInstall, PositionShape, RecordedPositions, StaleCause,
};
use scp_protocol::context::leaf_owner::{LeafOwner, classify_leaf};
use scp_protocol::context::outlets::OutletRegistrationPolicy;
use scp_protocol::context::params::{CeilingPolicy, ContextMode, MemoryScope};
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::tree_key::LeafStatus;
use scp_protocol::context::{ActorContextExtension, ScpContextGenesis};
use scp_protocol::node::chain_fetch::{ChainFetch, FetchedChains, HeldTip};
use scp_protocol::node::key_events::{decode_key_event_frame, encode_key_event_frame};
use scp_protocol::node::{NodeListSource, PageBlob, PageQuery};
use scp_protocol::test_kel::{Identity, TestResult, incept, key, public_key, wrap_key};
use scp_relay_client::BlobLifetime;
use scp_testing::nodes::{AdversarialNode, AdversarialNodeConfig, NodePolicy};
use scp_transport::native::node_client::{NodeClient, NodeClientConfig, Publish, SystemResolver};
use scp_transport::native::node_reader::NodeReader;
use tokio::time::Instant;

/// The request deadline every reader's client runs under, so a silent node
/// fails within the test.
const REQUEST_DEADLINE: Duration = Duration::from_secs(2);

/// How long an installer fetches before the Welcome's TTL ends.
const TTL: Duration = Duration::from_secs(30);

/// The committer every Commit of the existing member's positions comes
/// from; it holds no MLS leaf.
const COMMITTER: Identifier = Identifier::from_bytes([0xC0; 32]);

// --- nodes -----------------------------------------------------------------

async fn node(policy: NodePolicy) -> TestResult<AdversarialNode> {
    Ok(AdversarialNode::start(AdversarialNodeConfig {
        terms: PublicRecordTerms::UNCONFIGURED,
        policy,
    })
    .await?)
}

/// A client that dials `configured`: `NodeClient` dials a loopback address
/// only where its configuration names it.
fn client(configured: Vec<NodeUrl>) -> NodeClient {
    NodeClient::new(NodeClientConfig {
        configured,
        resolver: Arc::new(SystemResolver::new()),
    })
    .with_request_deadline(REQUEST_DEADLINE)
}

/// Publishes `log`'s units to `node` as retained key-event frames of at
/// most `MAX_EVENTS_PER_FRAME` events, the bound every node's admission
/// applies (§9.18.17).
async fn publish_log(node: &AdversarialNode, log: &Identity) -> TestResult {
    let link_client = client(vec![node.url()]);
    let link = link_client.link(&node.url()).await?;
    let per_frame = usize::try_from(MAX_EVENTS_PER_FRAME)?;
    let units = log.units();
    let mut start = 0;
    while start < units.len() {
        let end = units.len().min(start + per_frame);
        let chunk: Vec<&[u8]> = units[start..end].iter().map(Vec::as_slice).collect();
        link.publish(Publish {
            routing_id: routing_id(RoutingKind::KeyEvents, &log.identifier),
            recipient_hint: None,
            lifetime: BlobLifetime::Retained,
            delete_token_hash: None,
            write_key: None,
            blob: encode_key_event_frame(&log.identifier, u64::try_from(start)?, &chunk)?,
        })
        .await?;
        start = end;
    }
    Ok(())
}

/// An honest node serving every log of `logs`.
async fn serving(logs: &[&Identity]) -> TestResult<AdversarialNode> {
    let honest = node(NodePolicy::Honest).await?;
    for log in logs {
        publish_log(&honest, log).await?;
    }
    Ok(honest)
}

/// Every QUERY a [`Counted`] reader sent: the node's URL and the routing id.
type Queries = Arc<Mutex<Vec<(String, [u8; 32])>>>;

/// A port over `NodeReader` that records every QUERY it sends, so a test
/// counts what an installer asked each node for. A port with a forging URL
/// flips the last byte of every blob that node serves: the last event's
/// signature field, so its digest still matches the recorded one.
struct Counted {
    reader: NodeReader,
    queries: Queries,
    forging: Option<String>,
}

impl Counted {
    fn over(nodes: &[&AdversarialNode]) -> Self {
        Self {
            reader: NodeReader::new(client(nodes.iter().map(|node| node.url()).collect())),
            queries: Arc::default(),
            forging: None,
        }
    }

    /// A port over `nodes` that forges every answer of the node whose URL
    /// sorts first, the node the installer asks first, whatever ports the
    /// nodes took. Returns the port, the forging URL and the others.
    fn forging_first(nodes: &[&AdversarialNode]) -> TestResult<(Self, NodeUrl, Vec<NodeUrl>)> {
        let mut urls: Vec<NodeUrl> = nodes.iter().map(|node| node.url()).collect();
        urls.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let forging = urls.first().cloned().ok_or("no node")?;
        let mut port = Self::over(nodes);
        port.forging = Some(forging.as_str().to_owned());
        Ok((port, forging, urls.split_off(1)))
    }

    fn asked(&self, url: &NodeUrl, routing: [u8; 32]) -> usize {
        self.queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(asked, at)| asked == url.as_str() && *at == routing)
            .count()
    }

    fn asked_at(&self, routing: [u8; 32]) -> usize {
        self.queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, at)| *at == routing)
            .count()
    }
}

impl NodeListSource for Counted {
    type Error = <NodeReader as NodeListSource>::Error;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, Self::Error>> + Send {
        self.queries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((url.as_str().to_owned(), query.routing_id));
        let forging = self.forging.as_deref() == Some(url.as_str());
        let page = self.reader.query_page(url, query);
        async move {
            let mut blobs = page.await?;
            if forging {
                for served in &mut blobs {
                    if let Some(last) = served.blob.last_mut() {
                        *last ^= 0x01;
                    }
                }
            }
            Ok(blobs)
        }
    }
}

/// Fetches the chains through `tips` from `nodes` until the TTL ends.
async fn fetch(reader: &Counted, nodes: &[&AdversarialNode], tips: &[HeldTip]) -> FetchedChains {
    let urls: Vec<NodeUrl> = nodes.iter().map(|node| node.url()).collect();
    fetch_held_chains(reader, &urls, ChainFetch::new(tips), Instant::now() + TTL).await
}

// --- the existing member's positions ---------------------------------------

/// The `KeyHistoryAdvance` body of `identity`'s events from `from` to its
/// head.
fn tail(identity: &Identity, from: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity.units()[from..].iter().map(Vec::as_slice).collect();
    let frame = encode_key_event_frame(&identity.identifier, u64::try_from(from)?, &units)?;
    Ok(KeyHistoryAdvance::encode(&decode_key_event_frame(&frame)?)?)
}

/// `identity`'s events from `from` to its head as one key-event frame, as a
/// Contested position's branch is carried in the group state.
fn frame_from(identity: &Identity, from: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity.units()[from..].iter().map(Vec::as_slice).collect();
    Ok(encode_key_event_frame(
        &identity.identifier,
        u64::try_from(from)?,
        &units,
    )?)
}

fn leaf(
    event_type: EventType,
    sequence: u64,
    payload: EventPayload,
    actor: Actor,
) -> TestResult<Event> {
    Ok(Event::context_leaf(ContextLeafInputs {
        event_type,
        actor_did: actor,
        timestamp: 1_700_000_000,
        sequence,
        payload,
        prev_hash: [0; 32],
    })?)
}

/// The governance state in which C joined as `admin`.
fn governance() -> TestResult<GovernanceState> {
    let genesis = GenesisGovernance {
        mode: ContextMode::Encrypted,
        custom_roles: Vec::new(),
        ceiling: CapabilityCeiling::new([
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::RoleAssign,
        ]),
        model: GovernanceModelConfig::Majority {
            voting_window_secs: 3_600,
            min_participation_bps: 5_000,
        },
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Ephemeral,
        ttl_deadline: None,
        outlet_policy: OutletRegistrationPolicy::try_new(Vec::new())?,
        node_list: None,
    };
    let joined = leaf(
        EventType::MemberJoined,
        0,
        encode_payload(&MembershipChangePayload {
            subject_did: COMMITTER.to_string(),
            role_name: "admin".to_owned(),
        })?,
        Actor::Context([0x11; 32]),
    )?;
    Ok(GovernanceState::from_leaves(genesis, [&joined])?)
}

/// The tree C and `holders` form, C at leaf 1.
fn tree_of(holders: &[Identifier]) -> EpochTree {
    let mut members = vec![COMMITTER];
    members.extend_from_slice(holders);
    EpochTree::for_test(&members)
}

/// The positions an existing member holds, the tree its last merged Commit
/// created and that Commit's epoch.
struct Ledger {
    positions: KeyPositions,
    holders: Vec<Identifier>,
    epoch: u64,
    governance: GovernanceState,
}

impl Ledger {
    /// No position, in a tree holding `holders`, before epoch 1.
    fn new(holders: &[Identifier]) -> TestResult<Self> {
        Ok(Self {
            positions: KeyPositions::default(),
            holders: holders.to_vec(),
            epoch: 1,
            governance: governance()?,
        })
    }

    /// C's Commit carrying `advances`, sent from the current tree, after
    /// which the tree holds `created`.
    fn commit(&mut self, created: &[Identifier], advances: &[Vec<u8>]) -> TestResult {
        self.commit_with(created, advances, None)
    }

    /// Seats `identifier`: C's Commit with no advance, after which the tree
    /// also holds `identifier`, whose `MemberJoined` leaf clears the
    /// position's staging (§9.7.1, "What an Add or reset re-add of X
    /// records"). Every new position is staged, and a staged position whose
    /// leaf leaves stays pending, and so held, for `MAX_STAGED_EPOCHS`.
    fn seat(&mut self, identifier: &Identifier) -> TestResult {
        let mut created = self.holders.clone();
        created.push(*identifier);
        self.commit_with(&created, &[], Some(identifier))
    }

    fn commit_with(
        &mut self,
        created: &[Identifier],
        advances: &[Vec<u8>],
        seated: Option<&Identifier>,
    ) -> TestResult {
        let body = GovernanceBody::NoProposal {
            leaves: Vec::new(),
            reset_requests: Vec::new(),
        };
        let tree = tree_of(&self.holders);
        let created_tree = tree_of(created);
        let advances: Vec<&[u8]> = advances.iter().map(Vec::as_slice).collect();
        let applied = self.positions.apply_commit(KeyPositionCommit {
            sending_epoch: self.epoch,
            governance: &self.governance,
            tree: &tree,
            sender_leaf_index: 1,
            contents: CommitContents {
                body: Some(&body),
                adds: 0,
                removes: 0,
                group_context_extensions: 1,
            },
            advances: &advances,
        })?;
        let events = applied
            .derived_leaves()
            .iter()
            .zip(1..)
            .map(|(payload, sequence)| {
                leaf(
                    EventType::KeyPositionRecorded,
                    sequence,
                    payload.encode(),
                    Actor::Identity(COMMITTER),
                )
            })
            .chain(seated.map(|subject| {
                leaf(
                    EventType::MemberJoined,
                    1,
                    encode_payload(&MembershipChangePayload {
                        subject_did: subject.to_string(),
                        role_name: "admin".to_owned(),
                    })?,
                    Actor::Context([0x11; 32]),
                )
            }))
            .collect::<TestResult<Vec<_>>>()?;
        let owners: Vec<LeafOwner<'_>> = events.iter().map(classify_leaf).collect();
        let merged = applied.merge(KeyPositionMerge {
            leaves: &owners,
            created_tree: &created_tree,
            leaf_changes: LeafChanges {
                committer_leaf_index: 1,
                removed: &[],
                reseat: None,
            },
        })?;
        self.positions = merged.install_epoch();
        self.holders = created.to_vec();
        self.epoch += 1;
        Ok(())
    }

    /// C's Commit carrying `advances`, the tree unchanged.
    fn advance(&mut self, advances: &[Vec<u8>]) -> TestResult {
        let holders = self.holders.clone();
        self.commit(&holders, advances)
    }

    fn tree(&self) -> EpochTree {
        tree_of(&self.holders)
    }

    /// The baseline's `key_positions`, decoded.
    fn recorded(&self) -> TestResult<RecordedPositions> {
        Ok(RecordedPositions::decode(&self.positions.positions_form())
            .map_err(|e| format!("{e:?}"))?)
    }

    /// The payloads a Welcome joiner rebuilds: those of the existing
    /// member's positions.
    fn rebuilt(&self) -> TestResult<Vec<KeyPositionRecordedPayload>> {
        Ok(self
            .positions
            .positions()
            .map(KeyPosition::payload)
            .collect::<Result<_, _>>()?)
    }

    /// The tips a joiner fetches under `contested`.
    fn tips(&self, contested: &ContestedBranches) -> TestResult<Vec<HeldTip>> {
        Ok(self
            .recorded()?
            .held_tips(&self.tree(), self.epoch, contested)
            .map_err(|e| format!("{e:?}"))?)
    }

    /// Installs as a Welcome joiner whose rebuilt positions agree, with
    /// `fetched` and `contested`, the TTL ended exactly when the fetch is
    /// incomplete.
    fn install(
        &self,
        fetched: &FetchedChains,
        contested: &ContestedBranches,
    ) -> TestResult<Result<InstallOutcome, InstallRefusal>> {
        let recorded = self.recorded()?;
        let rebuilt = self.rebuilt()?;
        Ok(KeyPositions::install(PositionInstall {
            recorded: &recorded,
            basis: PositionBasis::Rebuilt(&rebuilt),
            committed_hash: self.positions.hash(),
            group_info_epoch: self.epoch,
            tree: &self.tree(),
            fetched,
            contested,
            ttl_ended: !fetched.is_complete(),
        }))
    }
}

/// The branch frames of `identifier`'s Contested position over `branches`,
/// in ascending order of their heads, each from `from`.
fn branch_frames(branches: &[&Identity], from: usize) -> TestResult<ContestedBranches> {
    let mut sorted = branches.to_vec();
    sorted.sort_by_key(|branch| branch.head);
    let identifier = sorted.first().ok_or("no branch")?.identifier;
    let frames = sorted
        .iter()
        .map(|branch| Ok(vec![frame_from(branch, from)?]))
        .collect::<TestResult<Vec<_>>>()?;
    Ok(ContestedBranches::new(vec![(identifier, frames)])?)
}

/// `bytes` with the first signature byte of the frame's last signature
/// field changed: the frame still decodes, and the last event's signature
/// no longer verifies. The field is the frame's last
/// [`SCP_SIGNATURE_BYTES`]: a `BE16` length, the signature, then a zero fill
/// the decoder requires, so a change in the fill would refuse the frame at
/// decode instead.
fn corrupted(mut bytes: Vec<u8>) -> TestResult<Vec<u8>> {
    let field = bytes
        .len()
        .checked_sub(SCP_SIGNATURE_BYTES)
        .ok_or("a frame shorter than one signature field")?;
    let length: [u8; 2] = bytes
        .get(field..field + 2)
        .ok_or("no signature length")?
        .try_into()?;
    if u16::from_be_bytes(length) == 0 {
        return Err("the frame's last field is not a signature".into());
    }
    let first = bytes.get_mut(field + 2).ok_or("no signature byte")?;
    *first ^= 0x01;
    Ok(bytes)
}

fn x_log(rotations: u8) -> TestResult<Identity> {
    (0..rotations).try_fold(incept(1, 2, 3)?, |identity, seed| {
        identity.rotate(seed.wrapping_add(10))
    })
}

fn installed(outcome: Result<InstallOutcome, InstallRefusal>) -> TestResult<KeyPositions> {
    match outcome {
        Ok(InstallOutcome::Installed(positions)) => Ok(positions),
        other => Err(format!("not installed: {other:?}").into()),
    }
}

// --- criterion 1: joins that succeed -----------------------------------------

/// A valid tree installs with every held chain fetched by recorded digest:
/// X held Linear, P pending with no leaf (staged by C), and U whose leaf
/// left, which needs no bytes. The installed positions equal the existing
/// member's, and no node is asked for U.
#[tokio::test]
async fn a_valid_tree_installs_by_fetching_held_chains() -> TestResult {
    let x = x_log(3)?;
    let p = incept(4, 5, 6)?.rotate(7)?;
    let u = incept(13, 14, 15)?;
    let mut ledger = Ledger::new(&[])?;
    ledger.advance(&[tail(&x, 0)?, tail(&p, 0)?, tail(&u, 0)?])?;
    ledger.seat(&x.identifier)?;
    ledger.seat(&u.identifier)?;
    ledger.commit(&[x.identifier], &[])?;
    let pending = ledger
        .positions
        .position(&p.identifier)
        .ok_or("no position for P")?;
    assert!(pending.pending_since().is_some(), "P is not pending");

    let honest = serving(&[&x, &p, &u]).await?;
    let reader = Counted::over(&[&honest]);
    let none = ContestedBranches::default();
    let fetched = fetch(&reader, &[&honest], &ledger.tips(&none)?).await;
    assert!(fetched.is_complete());
    assert_eq!(
        installed(ledger.install(&fetched, &none)?)?,
        ledger.positions
    );
    assert_eq!(
        reader.asked_at(routing_id(RoutingKind::KeyEvents, &u.identifier)),
        0,
        "the installer fetched bytes for an unheld position"
    );
    Ok(())
}

/// A node that serves events beyond a recorded `seq`: the joiner installs
/// the recorded position only, whose chain ends at the recorded head.
#[tokio::test]
async fn events_beyond_a_recorded_seq_are_ignored() -> TestResult {
    let x = x_log(2)?;
    let longer = x.clone().rotate(40)?.rotate(41)?;
    let mut ledger = Ledger::new(&[x.identifier])?;
    ledger.advance(&[tail(&x, 0)?])?;
    let ahead = serving(&[&longer]).await?;
    let reader = Counted::over(&[&ahead]);
    let none = ContestedBranches::default();
    let fetched = fetch(&reader, &[&ahead], &ledger.tips(&none)?).await;
    let positions = installed(ledger.install(&fetched, &none)?)?;
    assert_eq!(positions, ledger.positions);
    assert_eq!(
        positions.kept_chain_heads(&x.identifier),
        Some(vec![x.head])
    );
    Ok(())
}

/// A node that serves a forged event under a recorded digest costs only
/// its own answer: the joiner asks a second node and joins.
#[tokio::test]
async fn a_forged_event_costs_one_fetch() -> TestResult {
    let x = x_log(3)?;
    let mut ledger = Ledger::new(&[x.identifier])?;
    ledger.advance(&[tail(&x, 0)?])?;
    // Both nodes serve X's log; the port forges the answers of the node
    // whose URL sorts first, which the installer asks first, so the test
    // reads the same whichever ports the nodes took.
    let (first, second) = (serving(&[&x]).await?, serving(&[&x]).await?);
    let (reader, corrupt, rest) = Counted::forging_first(&[&first, &second])?;
    let honest = rest.first().cloned().ok_or("no honest node")?;
    let none = ContestedBranches::default();
    let fetched = fetch(&reader, &[&second, &first], &ledger.tips(&none)?).await;
    assert!(fetched.is_complete());
    assert_eq!(
        installed(ledger.install(&fetched, &none)?)?,
        ledger.positions
    );
    let routing = routing_id(RoutingKind::KeyEvents, &x.identifier);
    assert!(
        reader.asked(&corrupt, routing) > 0,
        "the forging node was not asked"
    );
    assert!(
        reader.asked(&honest, routing) > 0,
        "the honest node was not asked"
    );
    Ok(())
}

/// The fork point of X's Contested position: event 5.
fn prefix() -> TestResult<Identity> {
    x_log(5)
}

/// A rank-3 branch from [`prefix`]: one `KeyState` at 6.
fn branch(prefix: &Identity, seed: u8) -> TestResult<Identity> {
    prefix.clone().rotate(seed)
}

/// The existing member's positions with X Contested between `a` and `b`
/// since epoch 2.
fn contested(a: &Identity, b: &Identity) -> TestResult<Ledger> {
    let mut ledger = Ledger::new(&[a.identifier])?;
    ledger.advance(&[tail(a, 0)?])?;
    ledger.advance(&[tail(b, 6)?])?;
    let position = ledger
        .positions
        .position(&a.identifier)
        .ok_or("no position")?;
    assert_eq!(position.shape(), PositionShape::Contested);
    Ok(ledger)
}

/// A real Contested position: the shared chain comes from a node, the
/// branches from the group state's frames, and they verify. A later
/// advance resolves it, and the losing branch's frames are gone from the
/// existing member's and the installer's state alike.
#[tokio::test]
async fn a_real_contest_installs_and_resolves() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch(&x, 40)?, branch(&x, 41)?);
    let mut ledger = contested(&a, &b)?;
    let frames = branch_frames(&[&a, &b], 6)?;
    let honest = serving(&[&x]).await?;
    let reader = Counted::over(&[&honest]);
    let fetched = fetch(&reader, &[&honest], &ledger.tips(&frames)?).await;
    let positions = installed(ledger.install(&fetched, &frames)?)?;
    assert_eq!(positions, ledger.positions);

    // A rollover on branch a ranks 1 and resolves the position to it.
    let resolved = a.clone().rollover(42)?;
    let mut joined = Ledger {
        positions,
        holders: ledger.holders.clone(),
        epoch: ledger.epoch,
        governance: governance()?,
    };
    for member in [&mut ledger, &mut joined] {
        member.advance(&[tail(&resolved, 7)?])?;
        let position = member
            .positions
            .position(&x.identifier)
            .ok_or("no position")?;
        assert_eq!(position.shape(), PositionShape::Linear);
        assert_eq!(
            member.positions.kept_chain_heads(&x.identifier),
            Some(vec![resolved.head]),
            "the losing branch's frames are kept"
        );
    }
    assert_eq!(joined.positions, ledger.positions);
    Ok(())
}

/// A Contested position whose branches no node serves: the joiner verifies
/// them from the group-state frames, installs, holds X's leaves contested
/// and so unverified, and reaches the existing member's position.
#[tokio::test]
async fn a_contest_installs_from_group_state_frames() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch(&x, 40)?, branch(&x, 41)?);
    let ledger = contested(&a, &b)?;
    let frames = branch_frames(&[&a, &b], 6)?;
    let withholding = node(NodePolicy::WithholdBranch {
        events: vec![a.head, b.head],
    })
    .await?;
    // The node stores branch a whole and withholds its event at 6; no node
    // stores branch b.
    publish_log(&withholding, &a).await?;
    let reader = Counted::over(&[&withholding]);
    let tips = ledger.tips(&frames)?;
    assert!(
        tips.iter().all(|tip| tip.seq <= 5),
        "the installer fetches past the fork point: {tips:?}"
    );
    let fetched = fetch(&reader, &[&withholding], &tips).await;
    let positions = installed(ledger.install(&fetched, &frames)?)?;
    assert_eq!(positions, ledger.positions);
    let key = public_key(40)?;
    let standing = positions.leaf_standing(
        scp_protocol::context::key_positions::AttestedKey {
            identifier: &x.identifier,
            active_key: &key,
            active_key_algorithm: 0x01,
        },
        &ledger.tree(),
        ledger.epoch,
    );
    assert_eq!(standing, LeafStanding::Contested);
    Ok(())
}

// --- criterion 1: joins that are refused -------------------------------------

/// A held Linear chain no node serves: the installer waits while the TTL
/// runs and is refused, naming X, when it ends and not before.
#[tokio::test]
async fn an_unserved_chain_refuses_at_the_ttl_end_and_not_before() -> TestResult {
    let x = x_log(2)?;
    let mut ledger = Ledger::new(&[x.identifier])?;
    ledger.advance(&[tail(&x, 0)?])?;
    let empty = node(NodePolicy::Honest).await?;
    let reader = Counted::over(&[&empty]);
    let none = ContestedBranches::default();
    let tips = ledger.tips(&none)?;
    let ttl = Duration::from_secs(3);
    let started = Instant::now();
    let fetched = fetch_held_chains(
        &reader,
        &[empty.url()],
        ChainFetch::new(&tips),
        started + ttl,
    )
    .await;
    assert!(started.elapsed() >= ttl, "the fetch ended before the TTL");
    assert!(!fetched.is_complete());
    let recorded = ledger.recorded()?;
    let rebuilt = ledger.rebuilt()?;
    let tree = ledger.tree();
    let run = |ttl_ended| {
        KeyPositions::install(PositionInstall {
            recorded: &recorded,
            basis: PositionBasis::Rebuilt(&rebuilt),
            committed_hash: ledger.positions.hash(),
            group_info_epoch: ledger.epoch,
            tree: &tree,
            fetched: &fetched,
            contested: &none,
            ttl_ended,
        })
    };
    assert_eq!(run(false), Ok(InstallOutcome::Waiting(vec![x.identifier])));
    assert_eq!(
        run(true),
        Err(InstallRefusal::ChainUnfetchable {
            identifier: x.identifier
        })
    );
    Ok(())
}

/// A forged genesis Linear position: an attacker-created context records
/// X at a head whose digest names an event of an invented key, which no
/// node serves while X's real log is served.
#[tokio::test]
async fn an_invented_key_names_no_fetchable_chain() -> TestResult {
    let x = x_log(2)?;
    let invented = [0x1D; 32];
    let form = format!(
        "[[\"{}\",[[2,\"{}\"]],null,[],null,null,null,null]]",
        x.identifier,
        hex::encode(invented)
    );
    let recorded = RecordedPositions::decode(form.as_bytes()).map_err(|e| format!("{e:?}"))?;
    let rebuilt: Vec<KeyPositionRecordedPayload> = recorded
        .positions()
        .map(KeyPosition::payload)
        .collect::<Result<_, _>>()?;
    let tree = tree_of(&[x.identifier]);
    let none = ContestedBranches::default();
    let tips = recorded
        .held_tips(&tree, 1, &none)
        .map_err(|e| format!("{e:?}"))?;
    let honest = serving(&[&x]).await?;
    let reader = Counted::over(&[&honest]);
    let started = Instant::now();
    let fetched = fetch_held_chains(
        &reader,
        &[honest.url()],
        ChainFetch::new(&tips),
        started + Duration::from_secs(3),
    )
    .await;
    assert!(!fetched.is_complete());
    let outcome = KeyPositions::install(PositionInstall {
        recorded: &recorded,
        basis: PositionBasis::Rebuilt(&rebuilt),
        committed_hash: recorded.hash(),
        group_info_epoch: 1,
        tree: &tree,
        fetched: &fetched,
        contested: &none,
        ttl_ended: !fetched.is_complete(),
    });
    assert_eq!(
        outcome,
        Err(InstallRefusal::ChainUnfetchable {
            identifier: x.identifier
        })
    );
    Ok(())
}

/// A Contested position with a fabricated branch, recorded by a sole
/// creator at epoch 1 (the context's genesis records it with no other
/// member to check it), refuses a later joiner Y: the branch's event
/// carries no valid signature under X's keys at the fork point.
#[tokio::test]
async fn a_fabricated_branch_refuses_a_later_joiner() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch(&x, 40)?, branch(&x, 41)?);
    let mut heads = [(6u64, a.head), (6u64, b.head)];
    heads.sort_by_key(|head| head.1);
    let form = format!(
        "[[\"{}\",[[{},\"{}\"],[{},\"{}\"]],1,[],null,null,null,null]]",
        x.identifier,
        heads[0].0,
        hex::encode(heads[0].1),
        heads[1].0,
        hex::encode(heads[1].1)
    );
    let recorded = RecordedPositions::decode(form.as_bytes()).map_err(|e| format!("{e:?}"))?;
    let mut sorted = [&a, &b];
    sorted.sort_by_key(|branch| branch.head);
    let fabricated = ContestedBranches::new(vec![(
        x.identifier,
        vec![
            vec![frame_from(sorted[0], 6)?],
            vec![corrupted(frame_from(sorted[1], 6)?)?],
        ],
    )])?;
    let y = incept(50, 51, 52)?;
    let tree = tree_of(&[x.identifier, y.identifier]);
    // The fork point the installer fetches is the one both branches name.
    let tips = recorded
        .held_tips(&tree, 2, &branch_frames(&[&a, &b], 6)?)
        .map_err(|e| format!("{e:?}"))?;
    let honest = serving(&[&x]).await?;
    let reader = Counted::over(&[&honest]);
    let fetched = fetch(&reader, &[&honest], &tips).await;
    let outcome = KeyPositions::install(PositionInstall {
        recorded: &recorded,
        basis: PositionBasis::Loaded,
        committed_hash: recorded.hash(),
        group_info_epoch: 2,
        tree: &tree,
        fetched: &fetched,
        contested: &fabricated,
        ttl_ended: !fetched.is_complete(),
    });
    assert_eq!(
        outcome,
        Err(InstallRefusal::ContestedFramesInvalid {
            identifier: x.identifier
        })
    );
    Ok(())
}

// --- criterion 2: held set ---------------------------------------------------

/// After X leaves, a new joiner fetches no bytes for X: no node is asked
/// at X's key-event routing id, while Z, still held, is fetched.
#[tokio::test]
async fn a_departed_identity_costs_no_fetch() -> TestResult {
    let x = x_log(2)?;
    let z = incept(20, 21, 22)?;
    let mut ledger = Ledger::new(&[])?;
    ledger.advance(&[tail(&x, 0)?, tail(&z, 0)?])?;
    ledger.seat(&x.identifier)?;
    ledger.seat(&z.identifier)?;
    ledger.commit(&[z.identifier], &[])?;
    let honest = serving(&[&x, &z]).await?;
    let reader = Counted::over(&[&honest]);
    let none = ContestedBranches::default();
    let fetched = fetch(&reader, &[&honest], &ledger.tips(&none)?).await;
    assert_eq!(
        installed(ledger.install(&fetched, &none)?)?,
        ledger.positions
    );
    assert_eq!(
        reader.asked_at(routing_id(RoutingKind::KeyEvents, &x.identifier)),
        0
    );
    assert!(reader.asked_at(routing_id(RoutingKind::KeyEvents, &z.identifier)) > 0);
    Ok(())
}

// --- criteria 1 and 2: the tree and its leaf map ----------------------------

/// An identity's `#active` key, the port its leaf attestation is signed
/// through.
#[derive(Clone)]
struct Port {
    key: Arc<CompositeSigningKey>,
    public: CompositePublicKey,
}

impl Port {
    fn of(seed: u8) -> TestResult<Self> {
        let key = key(seed)?;
        Ok(Self {
            public: key.public_key(),
            key: Arc::new(key),
        })
    }
}

impl AttestationSigner for Port {
    fn attesting_key(&self) -> &CompositePublicKey {
        &self.public
    }

    async fn sign(
        &self,
        preimage: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, SignError> {
        let signature = self
            .key
            .sign(preimage, context)
            .map_err(|e| SignError::Backend(e.to_string()))?;
        ScpSignature::from_composite(&signature).map_err(|e| SignError::Backend(e.to_string()))
    }
}

/// The 1,665-byte MLKEM1024-P384 wrapping key of `seed`.
fn wrapping_key(seed: u8) -> TestResult<MlKem1024P384PublicKey> {
    wrap_key(seed)
}

const BLOCK: GovernanceLeafBlockInput<'static> =
    GovernanceLeafBlockInput::empty("ctx:tree-install");

/// The context extension whose `key_positions_hash` commits `positions`.
fn context_extension(positions: &KeyPositions) -> TestResult<ActorContextExtension> {
    let governance = GovernanceModelConfig::Threshold {
        signers: vec![DID::from("did:dht:z6MkHost".to_owned())],
        threshold: 1,
        voting_window_secs: 86_400,
    };
    let ceiling = CapabilityCeiling::new([Capability::MessagesRead]);
    Ok(ActorContextExtension::for_root(ScpContextGenesis {
        context_id: "ctx:tree-install".to_owned(),
        creator_did: DID::from("did:dht:z6MkHost".to_owned()),
        creation_timestamp_secs: 1_700_000_000,
        mode: ContextMode::Encrypted,
        ttl: None,
        promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
        governance: &governance,
        ceiling_policy: CeilingPolicy::Immutable,
        ceiling: &ceiling,
        key_positions: positions,
    })?)
}

/// Installs the epoch's leaf map in the host's `group` through the one
/// public entry, as a member that loaded the positions it recorded, and
/// checks it installs exactly `positions`.
fn install_as_loaded(
    group: ScpMlsGroup,
    recorded: &RecordedPositions,
    fetched: &FetchedChains,
    contested: &ContestedBranches,
    positions: &KeyPositions,
) -> TestResult<ScpMlsGroup> {
    match install_tree(
        group,
        TreeInstall::Loaded {
            recorded,
            fetched,
            contested,
            ttl_ended: !fetched.is_complete(),
        },
    ) {
        Ok(TreeInstallOutcome::Installed {
            group,
            positions: mapped,
        }) => {
            assert_eq!(&mapped, positions);
            Ok(group)
        }
        Ok(other) => Err(format!("the host did not install: {other:?}").into()),
        Err(refusal) => Err(format!("the host refused: {:?}", refusal.error).into()),
    }
}

/// The host adds a `KeyPackage` minted for `identifier` under `port`,
/// merges, and returns the Add's Welcome and the minted package's provider
/// and signer.
async fn add(
    host: &mut ScpMlsGroup,
    host_port: &Port,
    identifier: &Identifier,
    port: &Port,
    wrapping: u8,
) -> TestResult<ScpMlsGroup> {
    let wrapping_key = wrapping_key(wrapping)?;
    let minted = mint_attested_key_package(KeyPackageMint {
        identifier,
        wrapping_key: &wrapping_key,
        clock: &SystemClock,
        signer: port,
    })
    .await?;
    let key_package = minted.bundle.key_package().clone();
    let AttestedCommit { welcome, .. } = commit_with_attested_path(
        host,
        &BLOCK,
        ReplacementMint {
            wrapping_key: None,
            clock: &SystemClock,
            signer: host_port,
        },
        |builder| builder.propose_adds([key_package.clone()]),
    )
    .await?;
    merge_attested_commit(host)?;
    Ok(join_group_from_bytes(
        &welcome.ok_or("the Add made no Welcome")?,
        minted.provider,
        minted.leaf_signer,
        &SystemClock,
    )?)
}

/// The leaf map entries of `group` in `epoch`, by leaf index.
fn map_of(group: &ScpMlsGroup, epoch: u64) -> TestResult<BTreeMap<u32, (Identifier, LeafStatus)>> {
    let maps = read_leaf_maps(group)?;
    let (_, map) = maps
        .iter()
        .find(|(at, _)| *at == epoch)
        .ok_or("no leaf map for the epoch")?;
    Ok(map
        .iter()
        .map(|(index, entry)| (index, (entry.identifier, entry.status)))
        .collect())
}

/// A tree whose leaves stand stale, contested, cut off by a recovery,
/// current under the recovery rule, and current: a first-time joiner
/// installs it with every held chain fetched from a node and the
/// Contested branches from the group state, and its leaf map matches the
/// existing member's leaf for leaf. The creator's leaf the Welcome
/// delivers is current in the installed map.
#[tokio::test]
async fn each_leaf_standing_matches_the_existing_members() -> TestResult {
    // The creator, current; S, whose leaf key its log superseded; K,
    // Contested; R, recovered, with one leaf under its pre-recovery key and
    // one under the key the recovery installed.
    let creator = incept(0x20, 0x21, 0x22)?;
    let s = incept(0x23, 0x24, 0x25)?.rotate(0x26)?;
    let k = incept(0x27, 0x28, 0x29)?.rotate(0x2A)?;
    let (k_a, k_b) = (k.clone().rotate(0x2B)?, k.clone().rotate(0x2C)?);
    let r = incept(0x30, 0x31, 0x32)?.recover(0x33, Some(0x34), 0x35)?;
    let joiner = incept(0x36, 0x37, 0x38)?;
    let holders = [
        creator.identifier,
        s.identifier,
        k.identifier,
        r.identifier,
        joiner.identifier,
    ];
    let mut ledger = Ledger::new(&holders)?;
    ledger.advance(&[
        tail(&creator, 0)?,
        tail(&s, 0)?,
        tail(&k_a, 0)?,
        tail(&r, 0)?,
        tail(&joiner, 0)?,
    ])?;
    ledger.advance(&[tail(&k_b, 2)?])?;
    let positions = ledger.positions.clone();

    let host_port = Port::of(0x3F)?;
    let host_identifier = Identifier::from_bytes([0x3F; 32]);
    let mut host = found_attested_group(ContextLeafFounding {
        leaf_operator: &host_identifier,
        wrapping_key: &wrapping_key(0x3F)?,
        context_extension: &context_extension(&positions)?,
        clock: &SystemClock,
        host_signer: &host_port,
    })
    .await?;
    for (identifier, seed, wrapping) in [
        (creator.identifier, 0x21, 0x40),
        (s.identifier, 0x24, 0x41),
        (k.identifier, 0x28, 0x42),
        (r.identifier, 0x31, 0x43),
        (r.identifier, 0x34, 0x44),
    ] {
        add(
            &mut host,
            &host_port,
            &identifier,
            &Port::of(seed)?,
            wrapping,
        )
        .await?;
    }
    let group = add(
        &mut host,
        &host_port,
        &joiner.identifier,
        &Port::of(0x37)?,
        0x45,
    )
    .await?;
    let epoch = host.epoch()?;

    let frames = branch_frames(&[&k_a, &k_b], 2)?;
    let honest = serving(&[&creator, &s, &k, &r, &joiner]).await?;
    let reader = Counted::over(&[&honest]);
    let recorded = ledger.recorded()?;
    let tips = held_tips(&group, &recorded, &frames).map_err(|e| format!("{e:?}"))?;
    let fetched = fetch(&reader, &[&honest], &tips).await;
    let rebuilt = ledger.rebuilt()?;
    let host = install_as_loaded(host, &recorded, &fetched, &frames, &positions)?;
    let outcome = install_tree(
        group,
        TreeInstall::FirstTime {
            recorded: &recorded,
            rebuilt: &rebuilt,
            fetched: &fetched,
            contested: &frames,
            ttl_ended: !fetched.is_complete(),
        },
    );
    let (group, installed) = match outcome {
        Ok(TreeInstallOutcome::Installed { group, positions }) => (group, positions),
        Ok(other) => return Err(format!("not installed: {other:?}").into()),
        Err(refusal) => return Err(format!("refused: {:?}", refusal.error).into()),
    };
    assert_eq!(installed, positions);
    let theirs = map_of(&host, epoch)?;
    let ours = map_of(&group, epoch)?;
    assert_eq!(ours, theirs);

    check_standings(
        &ours,
        &installed,
        &Standing {
            creator: creator.identifier,
            s: s.identifier,
            k: k.identifier,
            r: r.identifier,
            holders: &holders,
            epoch: ledger.epoch,
        },
    )
}

/// The identities whose leaves [`check_standings`] reads.
struct Standing<'a> {
    creator: Identifier,
    s: Identifier,
    k: Identifier,
    r: Identifier,
    holders: &'a [Identifier],
    epoch: u64,
}

/// Each leaf's status in the installed map, and the cause of each stale
/// one as the installed positions read it: R's pre-recovery leaf is cut
/// off by the recovery, S's is stale by the leaf-key rule.
fn check_standings(
    ours: &BTreeMap<u32, (Identifier, LeafStatus)>,
    installed: &KeyPositions,
    who: &Standing<'_>,
) -> TestResult {
    let status = |identifier: Identifier| -> Vec<LeafStatus> {
        ours.values()
            .filter(|(at, _)| *at == identifier)
            .map(|(_, status)| *status)
            .collect()
    };
    assert_eq!(status(who.creator), [LeafStatus::Current]);
    assert_eq!(status(who.s), [LeafStatus::Stale]);
    assert_eq!(status(who.k), [LeafStatus::Contested]);
    let recovered = status(who.r);
    assert_eq!(recovered.len(), 2);
    assert!(recovered.contains(&LeafStatus::Current));
    assert!(recovered.contains(&LeafStatus::Stale));

    // R's stale leaf is cut off by the recovery, S's is stale by the
    // leaf-key rule, as the existing member reads them.
    let tree = tree_of(who.holders);
    let standing = |identifier: &Identifier, seed: u8| -> TestResult<LeafStanding> {
        let key = public_key(seed)?;
        Ok(installed.leaf_standing(
            scp_protocol::context::key_positions::AttestedKey {
                identifier,
                active_key: &key,
                active_key_algorithm: 0x01,
            },
            &tree,
            who.epoch,
        ))
    };
    assert_eq!(
        standing(&who.r, 0x31)?,
        LeafStanding::Stale(StaleCause::CutOffByRecovery)
    );
    assert_eq!(standing(&who.r, 0x34)?, LeafStanding::Current);
    assert_eq!(
        standing(&who.s, 0x24)?,
        LeafStanding::Stale(StaleCause::NotCurrentInRole)
    );
    Ok(())
}
