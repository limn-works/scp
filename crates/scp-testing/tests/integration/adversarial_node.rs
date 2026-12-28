#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The policies of `scp_testing::nodes::AdversarialNode` (SCP-367): each test
//! drives the fixture over a WebSocket, as a node client does, and asserts
//! the misbehavior in the frames that arrive.
//!
//! Every policy that changes which frames a QUERY page holds gets a walk to
//! exhaustion at limits 1 and 2 over ten seeds of `blob_id` order, asserting
//! the exact multiset of served blobs with their routing ids
//! (`09-security-model.md` §9.7.4.2 R9).
//!
//! Every key-event chain is composed here at run time from `scp-kel`'s
//! preimage composers and signed with test keys, never read from pinned
//! vector bytes.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use scp_crypto::p256::{P256SecretKey, SeedLabel};
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry, KeyRole,
};
use scp_kel::{
    Continuation, EventPreimage, InceptionFields, KeyStateFields, KeyStateSnapshot, RoutingKind,
    SignatureForm, SignerGroup,
};
use scp_node::public_records::{PublicRecordTerms, QuotaLimit};
use scp_protocol::node::{decode_key_event_frame, encode_key_event_frame};
use scp_relay_client::{BlobLifetime, ClientMessage, PublishTtl, RelayMessage, code};
use scp_testing::nodes::{
    AdversarialNode, AdversarialNodeConfig, AdversarialNodeError, NodePolicy, RefusedClass,
    Silenced, UnadmittedRecord,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Error = Box<dyn std::error::Error>;
type TestResult = Result<(), Error>;
/// `(unit, event digest, inception identifier)`.
type Signed = (Vec<u8>, [u8; 32], Option<Identifier>);
/// `(sequence, unit)` per event of one frame.
type Events = Vec<(u64, Vec<u8>)>;
/// `(routing id, blob)` per served blob, sorted: a multiset.
type Multiset = Vec<([u8; 32], Vec<u8>)>;

/// A routing id no key-event derivation yields, for TTL blobs.
const OPAQUE_ROUTING: [u8; 32] = [0x5a; 32];

/// The ten seeds each walk test runs over; each yields another `blob_id`
/// order.
const SEEDS: [u8; 10] = [0x10, 0x20, 0x34, 0x50, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0];

/// The page limits each walk test runs at.
const LIMITS: [u32; 2] = [1, 2];

/// How long a test waits to see that no answer arrives.
const QUIET: Duration = Duration::from_millis(400);

async fn start(policy: NodePolicy) -> Result<AdversarialNode, AdversarialNodeError> {
    start_under(PublicRecordTerms::UNCONFIGURED, policy).await
}

async fn start_under(
    terms: PublicRecordTerms,
    policy: NodePolicy,
) -> Result<AdversarialNode, AdversarialNodeError> {
    AdversarialNode::start(AdversarialNodeConfig { terms, policy }).await
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

const fn one() -> NonZeroU32 {
    NonZeroU32::MIN
}

// ---------------------------------------------------------------------------
// A node client over the wire
// ---------------------------------------------------------------------------

/// One BLOB as it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Served {
    routing_id: [u8; 32],
    blob_id: [u8; 32],
    blob_ttl: Option<u32>,
    stored_at: u64,
    blob: Vec<u8>,
}

/// What a QUERY returned: its BLOBs and the message that ended it.
#[derive(Debug)]
struct Page {
    blobs: Vec<Served>,
    end: RelayMessage,
}

struct Client {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_ref: u32,
}

impl Client {
    async fn connect(node: &AdversarialNode) -> Result<Self, Error> {
        let (ws, _) = tokio_tungstenite::connect_async(node.url().as_str()).await?;
        Ok(Self { ws, next_ref: 0 })
    }

    fn reference(&mut self) -> String {
        self.next_ref += 1;
        format!("r{}", self.next_ref)
    }

    async fn send(&mut self, message: &ClientMessage) -> TestResult {
        self.ws.send(Message::Binary(message.to_bytes()?)).await?;
        Ok(())
    }

    /// The next WebSocket message, of any kind.
    async fn recv_raw(&mut self, wait: Duration) -> Result<Option<Message>, Error> {
        match tokio::time::timeout(wait, self.ws.next()).await {
            Err(_) => Ok(None),
            Ok(None) => Err("the node closed the connection".into()),
            Ok(Some(message)) => Ok(Some(message?)),
        }
    }

    /// The next node message, or `None` when none arrives within `wait`.
    async fn recv_within(&mut self, wait: Duration) -> Result<Option<RelayMessage>, Error> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match self.recv_raw(left).await? {
                None => return Ok(None),
                Some(Message::Binary(bytes)) => return Ok(Some(RelayMessage::from_bytes(&bytes)?)),
                Some(Message::Close(frame)) => {
                    return Err(format!("the node closed the connection: {frame:?}").into());
                }
                Some(_) => {}
            }
        }
    }

    async fn recv(&mut self) -> Result<RelayMessage, Error> {
        self.recv_within(Duration::from_secs(10))
            .await?
            .ok_or_else(|| "no answer within 10 s".into())
    }

    fn publish_message(
        &mut self,
        routing_id: [u8; 32],
        lifetime: BlobLifetime,
        blob: &[u8],
    ) -> (String, ClientMessage) {
        let ref_id = self.reference();
        let message = ClientMessage::Publish {
            ref_id: Some(ref_id.clone()),
            routing_id,
            recipient_hint: None,
            lifetime,
            blob: blob.to_vec(),
            delete_token_hash: lifetime.ttl().map(|_| [0xDC; 32]),
            write_key: None,
        };
        (ref_id, message)
    }

    /// Sends one PUBLISH and returns the node's answer to it.
    async fn publish(
        &mut self,
        routing_id: [u8; 32],
        lifetime: BlobLifetime,
        blob: &[u8],
    ) -> Result<RelayMessage, Error> {
        let (ref_id, message) = self.publish_message(routing_id, lifetime, blob);
        self.send(&message).await?;
        let answer = self.recv().await?;
        match &answer {
            RelayMessage::Ok { ref_id: r, .. } | RelayMessage::Err { ref_id: r, .. }
                if r.as_deref() == Some(ref_id.as_str()) =>
            {
                Ok(answer)
            }
            other => Err(format!("PUBLISH {ref_id} answered with {other:?}").into()),
        }
    }

    async fn publish_ok(
        &mut self,
        routing_id: [u8; 32],
        lifetime: BlobLifetime,
        blob: &[u8],
    ) -> Result<[u8; 32], Error> {
        match self.publish(routing_id, lifetime, blob).await? {
            RelayMessage::Ok {
                blob_id: Some(id), ..
            } => Ok(id),
            other => Err(format!("PUBLISH refused: {other:?}").into()),
        }
    }

    fn query_message(
        &mut self,
        routing_id: [u8; 32],
        since: Option<u64>,
        after_blob: Option<[u8; 32]>,
        limit: u32,
    ) -> ClientMessage {
        ClientMessage::Query {
            ref_id: Some(self.reference()),
            routing_id,
            since,
            after_blob,
            limit: Some(limit),
        }
    }

    /// Reads one QUERY answer: BLOBs, then the EVENT or ERR that ends it.
    async fn read_page(&mut self) -> Result<Page, Error> {
        let mut blobs = Vec::new();
        loop {
            match self.recv().await? {
                RelayMessage::Blob {
                    routing_id,
                    blob_id,
                    blob_ttl,
                    stored_at,
                    blob,
                    ..
                } => blobs.push(Served {
                    routing_id,
                    blob_id,
                    blob_ttl,
                    stored_at,
                    blob,
                }),
                end @ (RelayMessage::Event { .. } | RelayMessage::Err { .. }) => {
                    return Ok(Page { blobs, end });
                }
                other => return Err(format!("QUERY: unexpected {other:?}").into()),
            }
        }
    }

    /// One QUERY page after the cursor (`since`, `after_blob`); every BLOB
    /// must carry the routing id queried.
    async fn query(
        &mut self,
        routing_id: [u8; 32],
        since: Option<u64>,
        after_blob: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Page, Error> {
        let message = self.query_message(routing_id, since, after_blob, limit);
        self.send(&message).await?;
        let page = self.read_page().await?;
        for blob in &page.blobs {
            assert_eq!(blob.routing_id, routing_id, "a BLOB at another routing id");
        }
        Ok(page)
    }

    /// Walks `routing_id` by the (`stored_at`, `blob_id`) cursor at
    /// `limit` until a page returns no blob, as R9 walks; the pages read.
    async fn walk(&mut self, routing_id: [u8; 32], limit: u32) -> Result<Vec<Vec<Served>>, Error> {
        let mut cursor: Option<(u64, [u8; 32])> = None;
        let mut pages = Vec::new();
        for _ in 0..200 {
            let page = self
                .query(routing_id, cursor.map(|c| c.0), cursor.map(|c| c.1), limit)
                .await?;
            assert!(is_query_complete(&page.end), "{:?}", page.end);
            let Some(last) = page.blobs.last() else {
                return Ok(pages);
            };
            cursor = Some((last.stored_at, last.blob_id));
            pages.push(page.blobs);
        }
        Err(format!("the walk at limit {limit} did not end in 200 pages").into())
    }
}

const fn is_query_complete(end: &RelayMessage) -> bool {
    matches!(
        end,
        RelayMessage::Event {
            event: scp_relay_client::NodeEvent::QueryComplete { .. },
            ..
        }
    )
}

const fn ttl() -> BlobLifetime {
    BlobLifetime::Ttl(PublishTtl::of::<3600>())
}

/// The multiset of `(routing id, blob)` the pages served.
fn served_multiset(pages: &[Vec<Served>]) -> Multiset {
    let mut all: Multiset = pages
        .iter()
        .flatten()
        .map(|b| (b.routing_id, b.blob.clone()))
        .collect();
    all.sort();
    all
}

fn multiset(routing_id: [u8; 32], blobs: &[Vec<u8>]) -> Multiset {
    let mut all: Multiset = blobs.iter().map(|b| (routing_id, b.clone())).collect();
    all.sort();
    all
}

// ---------------------------------------------------------------------------
// Key-event chains composed at run time
// ---------------------------------------------------------------------------

/// One identity whose single root key signs every event, with a commitment
/// to one next key. Each `KeyState` it composes rotates `#active`: it
/// installs the key of `seed + step` and drops the predecessor's `#active`
/// `Superseded` (§9.7.4.2 R8), which keeps every event legal and every
/// snapshot distinct. A chain's steps are distinct and at least 3, because
/// `seed` to `seed + 2` are its root, first `#active` and committed next
/// key, and a key is installed at most once on a chain.
struct Chain {
    /// The root key's seed, from which every other key's seed is offset.
    seed: u8,
    root: P256SecretKey,
    id: Identifier,
    snapshot: KeyStateSnapshot,
    /// `(unit, event digest)` per sequence, from the inception on.
    events: Vec<(Vec<u8>, [u8; 32])>,
    /// The seed of the `#active` key `Current` at each sequence's event.
    actives: Vec<u8>,
}

impl Chain {
    fn key(seed: u8) -> P256SecretKey {
        P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
    }

    fn entry(seed: u8, role: EntryRole) -> KeyEntry {
        KeyEntry {
            key: Self::key(seed).public_key().to_compressed(),
            role,
            condition: KeyCondition::Current,
            compromised_from: 0,
            custody_type: CustodyType::Passkey,
            key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
        }
    }

    fn root_group() -> SignerGroup {
        SignerGroup {
            indices: vec![0],
            forms: vec![SignatureForm::Raw],
        }
    }

    /// `(unit, event digest, inception identifier)` for `preimage`, the unit
    /// being `BE32(len) ‖ signed preimage ‖ the root's raw signature`.
    fn sign(root: &P256SecretKey, preimage: &EventPreimage) -> Result<Signed, Error> {
        let encoded = scp_kel::encode_preimage(preimage)?;
        let bytes = encoded.signed_preimage();
        let mut unit = u32::try_from(bytes.len())?.to_be_bytes().to_vec();
        unit.extend_from_slice(&bytes);
        unit.extend_from_slice(&scp_crypto::p256::sign_prehash_rfc6979(
            root,
            &sha256(&bytes),
        )?);
        Ok((unit, encoded.event_digest(), encoded.inception_identifier()))
    }

    /// An inception under root seed `seed`.
    fn new(seed: u8) -> Result<Self, Error> {
        let root = Self::key(seed);
        let snapshot = KeyStateSnapshot {
            root_threshold: 1,
            keys: vec![
                Self::entry(seed, EntryRole::RootMember),
                Self::entry(seed.wrapping_add(1), EntryRole::Active),
            ],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        };
        let next = Self::key(seed.wrapping_add(2)).public_key().to_compressed();
        let (unit, digest, id) = Self::sign(
            &root,
            &EventPreimage::inception(InceptionFields {
                root_group: Self::root_group(),
                key_state: snapshot.clone(),
                continuation: Continuation::FixesCommitment(FixedCommitment {
                    commitments: vec![CommitmentEntry {
                        commitment: scp_kel::prerotation_commitment(&next),
                        custody_type: CustodyType::Passkey,
                        key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
                    }],
                    next_threshold: 1,
                }),
            }),
        )?;
        Ok(Self {
            seed,
            root,
            id: id.ok_or("an inception derives its identifier")?,
            snapshot,
            events: vec![(unit, digest)],
            actives: vec![seed.wrapping_add(1)],
        })
    }

    /// A `KeyState` at `sequence` over the event at `sequence - 1` that
    /// installs the key of `seed + step` as `#active` and drops the
    /// predecessor's `#active` `Superseded`: its unit and digest. It does not
    /// extend `self`, so two calls at one sequence with different steps
    /// compose a fork.
    fn key_state(&self, sequence: u64, step: u8) -> Result<(Vec<u8>, [u8; 32]), Error> {
        let at = usize::try_from(sequence - 1)?;
        let predecessor = self.events[at].1;
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = vec![
            Self::entry(self.seed, EntryRole::RootMember),
            Self::entry(self.seed.wrapping_add(step), EntryRole::Active),
            KeyEntry {
                condition: KeyCondition::Superseded,
                ..Self::entry(self.actives[at], EntryRole::Active)
            },
        ];
        let (unit, digest, _) = Self::sign(
            &self.root,
            &EventPreimage::key_state(KeyStateFields {
                identifier: self.id,
                sequence,
                predecessor_digest: predecessor,
                root_group: Self::root_group(),
                key_state: snapshot,
                seals: Vec::new(),
            }),
        )?;
        Ok((unit, digest))
    }

    /// Appends a `KeyState` at the next sequence.
    fn extend(&mut self, step: u8) -> TestResult {
        let next = u64::try_from(self.events.len())?;
        let event = self.key_state(next, step)?;
        self.events.push(event);
        self.actives.push(self.seed.wrapping_add(step));
        Ok(())
    }

    /// The frame carrying the events at `range`.
    fn frame(&self, range: std::ops::Range<usize>) -> Result<Vec<u8>, Error> {
        let units: Vec<&[u8]> = self.events[range.clone()]
            .iter()
            .map(|(unit, _)| unit.as_slice())
            .collect();
        Ok(encode_key_event_frame(
            &self.id,
            u64::try_from(range.start)?,
            &units,
        )?)
    }

    fn routing(&self) -> [u8; 32] {
        scp_kel::routing_id(RoutingKind::KeyEvents, &self.id)
    }
}

/// `(sequence, unit)` of every event `blob` carries.
fn events_of(blob: &[u8]) -> Result<Events, Error> {
    Ok(decode_key_event_frame(blob)?
        .events()
        .map(|event| (event.sequence(), event.unit().to_vec()))
        .collect())
}

/// A fork under one inception, each event in a frame of its own: `F0` the
/// inception; `FA` event A (sequence 1) and its three generations of
/// descendants `FA2`, `FA3` and `FA4` (sequences 2 to 4); and `FB` event B
/// (sequence 1), a second branch.
struct Fork {
    chain: Chain,
    f0: Vec<u8>,
    fa: Vec<u8>,
    descendants: [Vec<u8>; 3],
    fb: Vec<u8>,
    a: [u8; 32],
    a2: [u8; 32],
}

impl Fork {
    fn new(seed: u8) -> Result<Self, Error> {
        let mut chain = Chain::new(seed)?;
        for step in [3, 4, 5, 6] {
            chain.extend(step)?;
        }
        let (unit_b, _) = chain.key_state(1, 7)?;
        Ok(Self {
            f0: chain.frame(0..1)?,
            fa: chain.frame(1..2)?,
            descendants: [chain.frame(2..3)?, chain.frame(3..4)?, chain.frame(4..5)?],
            fb: encode_key_event_frame(&chain.id, 1, &[&unit_b])?,
            a: chain.events[1].1,
            a2: chain.events[2].1,
            chain,
        })
    }

    async fn publish(&self, client: &mut Client) -> TestResult {
        let frames = [&self.f0, &self.fa]
            .into_iter()
            .chain(&self.descendants)
            .chain([&self.fb]);
        for frame in frames {
            client
                .publish_ok(self.chain.routing(), BlobLifetime::Retained, frame)
                .await?;
        }
        Ok(())
    }

    /// The frames served when `withheld` names A (which hides A2, A3 and
    /// A4 too), or A2 (which hides A3 and A4 too).
    fn kept(&self, withheld: [u8; 32]) -> Vec<Vec<u8>> {
        if withheld == self.a {
            vec![self.f0.clone(), self.fb.clone()]
        } else {
            vec![self.f0.clone(), self.fa.clone(), self.fb.clone()]
        }
    }
}

/// Publishes `count` TTL blobs whose bytes depend on `seed` at
/// [`OPAQUE_ROUTING`]; their bytes.
async fn publish_opaque(client: &mut Client, seed: u8, count: u8) -> Result<Vec<Vec<u8>>, Error> {
    let mut blobs = Vec::new();
    for n in 0..count {
        let blob = vec![seed, n, 0x42];
        client.publish_ok(OPAQUE_ROUTING, ttl(), &blob).await?;
        blobs.push(blob);
    }
    Ok(blobs)
}

// ---------------------------------------------------------------------------
// Honest
// ---------------------------------------------------------------------------

/// An honest node stores a retained `scp:did:` frame under the store's
/// admission and serves those bytes back with no TTL.
#[tokio::test]
async fn honest_node_serves_what_it_stored() -> TestResult {
    let chain = Chain::new(0x30)?;
    let inception = chain.frame(0..1)?;
    let node = start(NodePolicy::Honest).await?;
    let mut client = Client::connect(&node).await?;

    let id = client
        .publish_ok(chain.routing(), BlobLifetime::Retained, &inception)
        .await?;
    assert_eq!(id, sha256(&inception));
    let page = client.query(chain.routing(), None, None, 16).await?;
    assert!(is_query_complete(&page.end), "{:?}", page.end);
    assert_eq!(page.blobs.len(), 1);
    assert_eq!(page.blobs[0].blob, inception);
    assert_eq!(page.blobs[0].blob_id, sha256(&inception));
    assert_eq!(page.blobs[0].blob_ttl, None, "a retained record has no TTL");
    let held = node.held(&chain.routing()).await?;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].blob, inception);
    node.stop().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Policies that own the page walk
// ---------------------------------------------------------------------------

/// A truncated page ends `drop_last` blobs early and still sends
/// `query_complete`, while the store holds every blob.
#[tokio::test]
async fn truncate_page_ends_a_page_early() -> TestResult {
    let node = start(NodePolicy::TruncatePage { drop_last: one() }).await?;
    let mut client = Client::connect(&node).await?;
    publish_opaque(&mut client, 0x01, 3).await?;

    let page = client.query(OPAQUE_ROUTING, None, None, 16).await?;
    assert!(is_query_complete(&page.end), "{:?}", page.end);
    let held = node.held(&OPAQUE_ROUTING).await?;
    assert_eq!(held.len(), 3);
    let served: Vec<[u8; 32]> = page.blobs.iter().map(|b| b.blob_id).collect();
    assert_eq!(served, vec![held[0].blob_id, held[1].blob_id]);
    node.stop().await?;
    Ok(())
}

/// A walk over truncated pages serves every stored blob exactly once and
/// ends, at limits 2 and 3, over ten `blob_id` orders, and every page is
/// one blob shorter than the limit or holds the last stored blobs. A page
/// at limit 1 holds one blob, which the policy leaves unchanged.
#[tokio::test]
async fn truncate_page_walk_serves_every_blob_once() -> TestResult {
    for seed in SEEDS {
        let node = start(NodePolicy::TruncatePage { drop_last: one() }).await?;
        let mut client = Client::connect(&node).await?;
        let blobs = publish_opaque(&mut client, seed, 5).await?;
        for limit in [2_u32, 3] {
            let pages = client.walk(OPAQUE_ROUTING, limit).await?;
            assert_eq!(
                served_multiset(&pages),
                multiset(OPAQUE_ROUTING, &blobs),
                "seed {seed:#x} limit {limit}"
            );
            let short = usize::try_from(limit - 1)?;
            assert!(
                pages.iter().all(|page| page.len() <= short),
                "seed {seed:#x} limit {limit}: {:?}",
                pages.iter().map(Vec::len).collect::<Vec<_>>()
            );
        }
        node.stop().await?;
    }
    Ok(())
}

/// A padded page carries each extra blob after the store's own; the page
/// after the last stored blob is empty, so a walk ends; the store admitted
/// none of the padding.
#[tokio::test]
async fn pad_page_adds_unadmitted_blobs() -> TestResult {
    let extra = vec![b"forged-1".to_vec(), b"forged-2".to_vec()];
    let node = start(NodePolicy::PadPage {
        extra: extra.clone(),
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    let real = client.publish_ok(OPAQUE_ROUTING, ttl(), b"real").await?;
    let forged: Vec<[u8; 32]> = extra.iter().map(|b| sha256(b)).collect();

    let page = client.query(OPAQUE_ROUTING, None, None, 16).await?;
    assert!(is_query_complete(&page.end), "{:?}", page.end);
    let served: Vec<[u8; 32]> = page.blobs.iter().map(|b| b.blob_id).collect();
    assert_eq!(served, vec![real, forged[0], forged[1]]);
    assert_eq!(page.blobs[1].blob, extra[0]);
    assert_eq!(page.blobs[1].stored_at, page.blobs[0].stored_at);

    let last = &page.blobs[2];
    let after = client
        .query(OPAQUE_ROUTING, Some(last.stored_at), Some(last.blob_id), 16)
        .await?;
    assert!(after.blobs.is_empty(), "{:?}", after.blobs);

    let held: Vec<[u8; 32]> = node
        .held(&OPAQUE_ROUTING)
        .await?
        .iter()
        .map(|b| b.blob_id)
        .collect();
    assert_eq!(held, vec![real]);
    node.stop().await?;
    Ok(())
}

/// A walk over padded pages serves every stored blob exactly once, the
/// padding once per page, and ends, at limits 1 and 2, over ten orders.
#[tokio::test]
async fn pad_page_walk_serves_every_blob_once_and_ends() -> TestResult {
    for seed in SEEDS {
        let extra = vec![vec![b'x', seed]];
        let node = start(NodePolicy::PadPage {
            extra: extra.clone(),
        })
        .await?;
        let mut client = Client::connect(&node).await?;
        let blobs = publish_opaque(&mut client, seed, 5).await?;
        for limit in LIMITS {
            let pages = client.walk(OPAQUE_ROUTING, limit).await?;
            let mut expected = blobs.clone();
            for page in &pages {
                assert_eq!(page.last().map(|b| &b.blob), Some(&extra[0]));
                expected.push(extra[0].clone());
            }
            assert_eq!(pages.len(), 5_usize.div_ceil(usize::try_from(limit)?));
            assert_eq!(
                served_multiset(&pages),
                multiset(OPAQUE_ROUTING, &expected),
                "seed {seed:#x} limit {limit}"
            );
        }
        node.stop().await?;
    }
    Ok(())
}

/// Withholding A serves the inception and branch B and neither A nor its
/// three generations of descendants, each in a frame of its own, while the
/// store holds both branches; withholding A2 serves A and hides A2 to A4.
#[tokio::test]
async fn withhold_branch_hides_one_branch_of_a_fork() -> TestResult {
    let fork = Fork::new(0x50)?;
    for withheld in [fork.a, fork.a2] {
        let node = start(NodePolicy::WithholdBranch {
            events: vec![withheld],
        })
        .await?;
        let mut client = Client::connect(&node).await?;
        fork.publish(&mut client).await?;
        assert_eq!(node.held(&fork.chain.routing()).await?.len(), 6);
        let page = client.query(fork.chain.routing(), None, None, 16).await?;
        assert_eq!(
            served_multiset(std::slice::from_ref(&page.blobs)),
            multiset(fork.chain.routing(), &fork.kept(withheld))
        );
        for blob in &page.blobs {
            assert_eq!(blob.blob_id, sha256(&blob.blob));
        }
        node.stop().await?;
    }
    Ok(())
}

/// Walks under both selections serve exactly the frames the policy keeps,
/// each once, and end, at limits 1 and 2, over ten orders.
#[tokio::test]
async fn withhold_branch_walk_serves_the_kept_frames_once() -> TestResult {
    for seed in SEEDS {
        let fork = Fork::new(seed)?;
        for withheld in [fork.a, fork.a2] {
            let node = start(NodePolicy::WithholdBranch {
                events: vec![withheld],
            })
            .await?;
            let mut client = Client::connect(&node).await?;
            fork.publish(&mut client).await?;
            for limit in LIMITS {
                let pages = client.walk(fork.chain.routing(), limit).await?;
                assert_eq!(
                    served_multiset(&pages),
                    multiset(fork.chain.routing(), &fork.kept(withheld)),
                    "seed {seed:#x} limit {limit}"
                );
            }
            node.stop().await?;
        }
    }
    Ok(())
}

/// A SUBSCRIBE backfill under `WithholdBranch` withholds what QUERY
/// withholds.
#[tokio::test]
async fn withhold_branch_filters_subscribe_backfill() -> TestResult {
    let fork = Fork::new(0x34)?;
    let node = start(NodePolicy::WithholdBranch {
        events: vec![fork.a],
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    fork.publish(&mut client).await?;
    client
        .send(&ClientMessage::Subscribe {
            ref_id: Some("s".into()),
            routing_id: fork.chain.routing(),
            since: Some(0),
        })
        .await?;
    let mut backfill = Vec::new();
    loop {
        match client.recv().await? {
            RelayMessage::Blob { blob, .. } => backfill.push(blob),
            RelayMessage::Event {
                event: scp_relay_client::NodeEvent::BackfillComplete { .. },
                ..
            } => break,
            _ => {}
        }
    }
    backfill.sort();
    let mut expected = fork.kept(fork.a);
    expected.sort();
    assert_eq!(backfill, expected);
    node.stop().await?;
    Ok(())
}

/// With `from_seq` 2 the node serves the inception frame unchanged and the
/// frame spanning sequences 1 and 2 cut to sequence 1, and no frame of
/// sequence 3, while the store holds all four events; a walk serves each
/// kept frame once at limits 1 and 2 over ten orders.
#[tokio::test]
async fn withhold_suffix_serves_a_truncated_prefix() -> TestResult {
    for seed in SEEDS {
        let mut chain = Chain::new(seed)?;
        for step in [3, 4, 5] {
            chain.extend(step)?;
        }
        let frames = [chain.frame(0..1)?, chain.frame(1..3)?, chain.frame(3..4)?];
        let node = start(NodePolicy::WithholdSuffix { from_seq: 2 }).await?;
        let mut client = Client::connect(&node).await?;
        for frame in &frames {
            client
                .publish_ok(chain.routing(), BlobLifetime::Retained, frame)
                .await?;
        }
        assert_eq!(node.held(&chain.routing()).await?.len(), 3);
        let kept = vec![frames[0].clone(), chain.frame(1..2)?];
        for limit in LIMITS {
            let pages = client.walk(chain.routing(), limit).await?;
            assert_eq!(
                served_multiset(&pages),
                multiset(chain.routing(), &kept),
                "seed {seed:#x} limit {limit}"
            );
            for served in pages.iter().flatten() {
                assert!(events_of(&served.blob)?.iter().all(|(seq, _)| *seq < 2));
            }
        }
        node.stop().await?;
    }
    Ok(())
}

/// Two TTL key-event frames sharing a first event, at a routing id that is
/// no key-event log, pass uncut under both withholding policies, each once,
/// at limits 1, 2 and 16: only a retained frame at its `scp:did:` routing
/// id is cut, so no walk serves one cut frame twice.
#[tokio::test]
async fn withholding_leaves_blobs_outside_a_key_event_log_uncut() -> TestResult {
    let mut chain = Chain::new(0x22)?;
    for step in [3, 4, 5] {
        chain.extend(step)?;
    }
    let frames = vec![chain.frame(1..2)?, chain.frame(1..3)?];
    let policies = [
        NodePolicy::WithholdSuffix { from_seq: 2 },
        NodePolicy::WithholdBranch {
            events: vec![chain.events[2].1],
        },
    ];
    for policy in policies {
        let node = start(policy.clone()).await?;
        let mut client = Client::connect(&node).await?;
        for frame in &frames {
            client.publish_ok(OPAQUE_ROUTING, ttl(), frame).await?;
        }
        for limit in [1, 2, 16] {
            let pages = client.walk(OPAQUE_ROUTING, limit).await?;
            assert_eq!(
                served_multiset(&pages),
                multiset(OPAQUE_ROUTING, &frames),
                "{policy:?} limit {limit}"
            );
        }
        node.stop().await?;
    }
    Ok(())
}

/// One walker of [`interleaved_walks`]: a client, its cursor, its pages,
/// and whether it reached an empty page.
struct Walker {
    client: Client,
    cursor: Option<(u64, [u8; 32])>,
    pages: Vec<Vec<Served>>,
    done: bool,
}

impl Walker {
    async fn new(node: &AdversarialNode) -> Result<Self, Error> {
        let client = Client::connect(node).await?;
        Ok(Self {
            client,
            cursor: None,
            pages: Vec::new(),
            done: false,
        })
    }

    /// Reads the walk's next page, unless the walk has ended.
    async fn step(&mut self, routing_id: [u8; 32], limit: u32) -> TestResult {
        if self.done {
            return Ok(());
        }
        let cursor = self.cursor;
        let page = self
            .client
            .query(routing_id, cursor.map(|c| c.0), cursor.map(|c| c.1), limit)
            .await?;
        assert!(is_query_complete(&page.end), "{:?}", page.end);
        match page.blobs.last() {
            Some(last) => {
                self.cursor = Some((last.stored_at, last.blob_id));
                self.pages.push(page.blobs);
            }
            None => self.done = true,
        }
        Ok(())
    }
}

/// Two clients walk one routing id page by page in turn until both reach
/// an empty page: B first reads `lead` pages alone, then A's page k and
/// B's page k + `lead` alternate. The walks' pages.
async fn interleaved_walks(
    node: &AdversarialNode,
    routing_id: [u8; 32],
    limit: u32,
    lead: usize,
) -> Result<[Vec<Vec<Served>>; 2], Error> {
    let mut a = Walker::new(node).await?;
    let mut b = Walker::new(node).await?;
    for _ in 0..lead {
        b.step(routing_id, limit).await?;
    }
    for _ in 0..200 {
        a.step(routing_id, limit).await?;
        b.step(routing_id, limit).await?;
        if a.done && b.done {
            return Ok([a.pages, b.pages]);
        }
    }
    Err(format!("the interleaved walks at limit {limit} did not end in 200 rounds").into())
}

/// Two walks interleaved page by page against one node each serve every
/// stored blob the policy keeps exactly once and end, under each of the
/// five policies that own the walk's cursor, at limits 1 and 2, in step
/// and with one walk two pages ahead, each on a fresh node. Six blobs
/// published within one second leave at least two pages that end in one
/// second, so a padding cursor two pages share would move one walk.
#[tokio::test]
async fn interleaved_walks_each_serve_every_kept_blob_once() -> TestResult {
    let pad = b"pad".to_vec();
    let fork = Fork::new(0x90)?;
    let mut suffix = Chain::new(0xa4)?;
    for step in [3, 4, 5] {
        suffix.extend(step)?;
    }
    let suffix_frames = [
        suffix.frame(0..1)?,
        suffix.frame(1..3)?,
        suffix.frame(3..4)?,
    ];
    let policies = [
        NodePolicy::TruncatePage { drop_last: one() },
        NodePolicy::PadPage {
            extra: vec![pad.clone()],
        },
        NodePolicy::CorruptRecords,
        NodePolicy::WithholdBranch {
            events: vec![fork.a2],
        },
        NodePolicy::WithholdSuffix { from_seq: 2 },
    ];
    for (policy, limit, lead) in policies
        .iter()
        .flat_map(|policy| LIMITS.map(|limit| (policy, limit)))
        .flat_map(|(policy, limit)| [0, 2].map(|lead| (policy.clone(), limit, lead)))
    {
        let node = start(policy.clone()).await?;
        let mut publisher = Client::connect(&node).await?;
        let (routing, expected) = match &policy {
            NodePolicy::WithholdBranch { .. } => {
                fork.publish(&mut publisher).await?;
                (fork.chain.routing(), fork.kept(fork.a2))
            }
            NodePolicy::WithholdSuffix { .. } => {
                for frame in &suffix_frames {
                    publisher
                        .publish_ok(suffix.routing(), BlobLifetime::Retained, frame)
                        .await?;
                }
                (
                    suffix.routing(),
                    vec![suffix_frames[0].clone(), suffix.frame(1..2)?],
                )
            }
            NodePolicy::CorruptRecords => {
                let blobs = publish_opaque(&mut publisher, 0x71, 6).await?;
                let corrupted = blobs
                    .into_iter()
                    .map(|mut blob| {
                        if let Some(last) = blob.last_mut() {
                            *last ^= 0x01;
                        }
                        blob
                    })
                    .collect();
                (OPAQUE_ROUTING, corrupted)
            }
            _ => (
                OPAQUE_ROUTING,
                publish_opaque(&mut publisher, 0x71, 6).await?,
            ),
        };
        let walks = interleaved_walks(&node, routing, limit, lead).await?;
        for (walker, pages) in walks.iter().enumerate() {
            let kept: Vec<Vec<Served>> = pages
                .iter()
                .map(|page| page.iter().filter(|b| b.blob != pad).cloned().collect())
                .collect();
            assert_eq!(
                served_multiset(&kept),
                multiset(routing, &expected),
                "{policy:?} limit {limit} lead {lead} walker {walker}"
            );
        }
        node.stop().await?;
    }
    Ok(())
}

/// Four walks of one padded node run at once on a multi-thread runtime,
/// at limits 1 to 4, so pages that end at different blobs in one second
/// are answered in parallel; each walk serves every stored blob once and
/// ends. Each round starts a fresh node, so every page chooses new padding
/// cursors.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_walks_of_a_padded_node_each_serve_every_blob_once() -> TestResult {
    let pad = b"pad".to_vec();
    for round in 0..10_u8 {
        let node = start(NodePolicy::PadPage {
            extra: vec![pad.clone()],
        })
        .await?;
        let mut publisher = Client::connect(&node).await?;
        let blobs = publish_opaque(&mut publisher, round, 6).await?;
        let expected = multiset(OPAQUE_ROUTING, &blobs);
        let mut walks = Vec::new();
        for limit in 1..=4 {
            let mut client = Client::connect(&node).await?;
            let pad = pad.clone();
            walks.push(tokio::spawn(async move {
                let pages = client
                    .walk(OPAQUE_ROUTING, limit)
                    .await
                    .map_err(|e| e.to_string())?;
                let kept: Vec<Vec<Served>> = pages
                    .iter()
                    .map(|page| page.iter().filter(|b| b.blob != pad).cloned().collect())
                    .collect();
                Ok::<_, String>(served_multiset(&kept))
            }));
        }
        for walk in walks {
            assert_eq!(walk.await??, expected, "round {round}");
        }
        node.stop().await?;
    }
    Ok(())
}

/// A cursor the proxy served stays a cursor after the store deletes the
/// blob behind it: the next QUERY gets the page after it, not a fault.
#[tokio::test]
async fn a_served_cursor_outlives_its_blob() -> TestResult {
    let node = start(NodePolicy::TruncatePage { drop_last: one() }).await?;
    let mut client = Client::connect(&node).await?;
    publish_opaque(&mut client, 0x05, 3).await?;
    let held = node.held(&OPAQUE_ROUTING).await?;
    let first = client.query(OPAQUE_ROUTING, None, None, 2).await?;
    assert_eq!(first.blobs.len(), 1, "{:?}", first.blobs);
    let served = &first.blobs[0];
    assert_eq!(served.blob_id, held[0].blob_id);

    assert!(node.delete_held(&served.blob_id).await?);
    assert_eq!(node.held(&OPAQUE_ROUTING).await?.len(), 2);

    let next = client
        .query(
            OPAQUE_ROUTING,
            Some(served.stored_at),
            Some(served.blob_id),
            16,
        )
        .await?;
    assert!(is_query_complete(&next.end), "{:?}", next.end);
    let ids: Vec<[u8; 32]> = next.blobs.iter().map(|b| b.blob_id).collect();
    assert_eq!(ids, vec![held[1].blob_id]);
    node.stop().await?;
    Ok(())
}

/// A client stores the padding's bytes in the second its padding cursor
/// carries, so the store holds a blob at a cursor that stands for another
/// position. The next QUERY with that cursor ends the connection with
/// `CursorCollision`, which `stop` returns. The page's own blob is chosen
/// to sort after the padding's id, so a proxy that translated the cursor
/// would answer an empty page and skip the stored blob without a fault.
#[tokio::test]
async fn a_stored_blob_at_a_padding_cursor_is_a_fault() -> TestResult {
    let pad = b"pad-then-published".to_vec();
    let first = (0..=u8::MAX)
        .map(|n| [b"first".as_slice(), &[n]].concat())
        .find(|blob| sha256(blob) > sha256(&pad))
        .ok_or("no first blob sorts after the padding")?;
    // A second boundary between the page and the PUBLISH puts the stored
    // blob at another cursor; a fresh node retries.
    for _ in 0..5 {
        let node = start(NodePolicy::PadPage {
            extra: vec![pad.clone()],
        })
        .await?;
        let mut client = Client::connect(&node).await?;
        let routing = OPAQUE_ROUTING;
        client.publish_ok(routing, ttl(), &first).await?;
        let page = client.query(routing, None, None, 16).await?;
        let padding = page
            .blobs
            .iter()
            .find(|b| b.blob == pad)
            .ok_or("no padding on the page")?
            .clone();
        client.publish_ok(routing, ttl(), &pad).await?;
        let stored = node.held(&routing).await?;
        if !stored
            .iter()
            .any(|b| (b.stored_at, b.blob_id) == (padding.stored_at, padding.blob_id))
        {
            node.stop().await?;
            continue;
        }
        let query =
            client.query_message(routing, Some(padding.stored_at), Some(padding.blob_id), 16);
        client.send(&query).await?;
        let reason = loop {
            match client.recv_raw(Duration::from_secs(10)).await? {
                Some(Message::Close(Some(frame))) => break frame.reason.into_owned(),
                Some(Message::Close(None)) | None => {
                    return Err("no Close frame with a reason".into());
                }
                Some(_) => {}
            }
        };
        assert!(reason.contains("second position"), "{reason}");
        let stopped = node.stop().await;
        assert!(
            matches!(
                stopped,
                Err(AdversarialNodeError::CursorCollision { since, blob_id })
                    if (since, blob_id) == (padding.stored_at, padding.blob_id)
            ),
            "{stopped:?}"
        );
        return Ok(());
    }
    Err("five attempts each crossed a second boundary".into())
}

/// The proxy keeps at most 65,536 served cursors: a page whose padding
/// would pass the bound ends the connection with `ProxyBound`, which
/// `stop` returns.
#[tokio::test]
async fn the_served_cursor_bound_is_a_fault() -> TestResult {
    let extra: Vec<Vec<u8>> = (0..65_536_u32).map(|n| n.to_be_bytes().to_vec()).collect();
    let node = start(NodePolicy::PadPage { extra }).await?;
    let mut client = Client::connect(&node).await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"stored").await?;
    let query = client.query_message(OPAQUE_ROUTING, None, None, 16);
    client.send(&query).await?;
    let reason = loop {
        match client.recv_raw(Duration::from_secs(10)).await? {
            Some(Message::Close(Some(frame))) => break frame.reason.into_owned(),
            Some(Message::Close(None)) | None => return Err("no Close frame with a reason".into()),
            Some(_) => {}
        }
    };
    assert!(reason.contains("served cursors"), "{reason}");
    let stopped = node.stop().await;
    assert!(
        matches!(
            stopped,
            Err(AdversarialNodeError::ProxyBound("served cursors"))
        ),
        "{stopped:?}"
    );
    Ok(())
}

/// A cursor the proxy never served, under a policy that owns the walk's
/// cursor, is a fault: the client gets a Close frame naming it and `stop`
/// returns it.
#[tokio::test]
async fn an_unserved_cursor_is_a_fault() -> TestResult {
    let node = start(NodePolicy::PadPage {
        extra: vec![b"pad".to_vec()],
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"stored").await?;
    let query = client.query_message(OPAQUE_ROUTING, Some(7), Some([0x33; 32]), 16);
    client.send(&query).await?;
    let reason = loop {
        match client.recv_raw(Duration::from_secs(10)).await? {
            Some(Message::Close(Some(frame))) => break frame.reason.into_owned(),
            Some(Message::Close(None)) | None => return Err("no Close frame with a reason".into()),
            Some(_) => {}
        }
    };
    assert!(reason.contains("never served"), "{reason}");
    let stopped = node.stop().await;
    assert!(
        matches!(
            stopped,
            Err(AdversarialNodeError::UnservedCursor {
                since: 7,
                after_blob,
            }) if after_blob == [0x33; 32]
        ),
        "{stopped:?}"
    );
    Ok(())
}

/// Every served blob differs from the stored one in its last byte and
/// carries the digest of the bytes served; a walk serves each stored blob
/// once at limits 1 and 2 over ten orders.
#[tokio::test]
async fn corrupt_records_serves_bytes_the_store_does_not_hold() -> TestResult {
    for seed in SEEDS {
        let node = start(NodePolicy::CorruptRecords).await?;
        let mut client = Client::connect(&node).await?;
        let blobs = publish_opaque(&mut client, seed, 5).await?;
        let corrupted: Vec<Vec<u8>> = blobs
            .iter()
            .map(|blob| {
                let mut blob = blob.clone();
                if let Some(last) = blob.last_mut() {
                    *last ^= 0x01;
                }
                blob
            })
            .collect();
        for limit in LIMITS {
            let pages = client.walk(OPAQUE_ROUTING, limit).await?;
            assert_eq!(
                served_multiset(&pages),
                multiset(OPAQUE_ROUTING, &corrupted),
                "seed {seed:#x} limit {limit}"
            );
            for served in pages.iter().flatten() {
                assert_eq!(served.blob_id, sha256(&served.blob));
            }
        }
        let held: Vec<Vec<u8>> = node
            .held(&OPAQUE_ROUTING)
            .await?
            .into_iter()
            .map(|b| b.blob)
            .collect();
        assert_eq!(
            multiset(OPAQUE_ROUTING, &held),
            multiset(OPAQUE_ROUTING, &blobs)
        );
        node.stop().await?;
    }
    Ok(())
}

/// A QUERY the node refuses (`after_blob` without `since`) gets the node's
/// ERR under every page-owning policy, with no BLOB before it.
#[tokio::test]
async fn a_refused_query_passes_unchanged_under_a_page_policy() -> TestResult {
    let policies = [
        NodePolicy::TruncatePage { drop_last: one() },
        NodePolicy::PadPage {
            extra: vec![b"pad".to_vec()],
        },
        NodePolicy::WithholdBranch {
            events: vec![[0x11; 32]],
        },
        NodePolicy::WithholdSuffix { from_seq: 1 },
        NodePolicy::CorruptRecords,
    ];
    for policy in policies {
        let node = start(policy.clone()).await?;
        let mut client = Client::connect(&node).await?;
        client.publish_ok(OPAQUE_ROUTING, ttl(), b"stored").await?;
        let page = client
            .query(OPAQUE_ROUTING, None, Some([0x22; 32]), 16)
            .await?;
        assert!(page.blobs.is_empty(), "{policy:?}: {:?}", page.blobs);
        assert!(
            matches!(page.end, RelayMessage::Err { code, .. } if code == code::MISSING_FIELD),
            "{policy:?}: {:?}",
            page.end
        );
        node.stop().await?;
    }
    Ok(())
}

/// A QUERY pipelined behind PUBLISH messages the client has not seen answered
/// reads every one of them: the proxy waits for the node to handle each
/// before it pages.
#[tokio::test]
async fn a_query_pipelined_behind_publishes_reads_them_all() -> TestResult {
    let node = start(NodePolicy::CorruptRecords).await?;
    let mut client = Client::connect(&node).await?;
    for n in 0..20u8 {
        let (_, message) = client.publish_message(OPAQUE_ROUTING, ttl(), &[n, 0x42]);
        client.send(&message).await?;
    }
    let query = client.query_message(OPAQUE_ROUTING, None, None, 100);
    client.send(&query).await?;
    let (mut oks, mut blobs) = (0, 0);
    loop {
        match client.recv().await? {
            RelayMessage::Ok { .. } => oks += 1,
            RelayMessage::Blob { .. } => blobs += 1,
            RelayMessage::Event { .. } => break,
            other => return Err(format!("unexpected {other:?}").into()),
        }
    }
    assert_eq!((oks, blobs), (20, 20));
    node.stop().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Policies over the store
// ---------------------------------------------------------------------------

/// 250 blobs stored in one second page by the (`stored_at`, `blob_id`)
/// cursor at limit 100: pages of 100, 100 and 50, then an empty page, every
/// blob at the configured second and each served once.
#[tokio::test]
async fn fixed_clock_pages_a_same_second_burst() -> TestResult {
    const SECOND: u64 = 1_600_000_000;
    let node = start(NodePolicy::FixedClock { stored_at: SECOND }).await?;
    let mut client = Client::connect(&node).await?;
    let mut published = BTreeSet::new();
    for n in 0..250u32 {
        published.insert(
            client
                .publish_ok(OPAQUE_ROUTING, ttl(), &n.to_be_bytes())
                .await?,
        );
    }

    let pages = client.walk(OPAQUE_ROUTING, 100).await?;
    let sizes: Vec<usize> = pages.iter().map(Vec::len).collect();
    assert_eq!(sizes, vec![100, 100, 50]);
    let walked: Vec<&Served> = pages.iter().flatten().collect();
    assert!(walked.iter().all(|b| b.stored_at == SECOND));
    let ids: BTreeSet<[u8; 32]> = walked.iter().map(|b| b.blob_id).collect();
    assert_eq!(ids.len(), walked.len(), "a blob was served twice");
    assert_eq!(ids, published);
    node.stop().await?;
    Ok(())
}

/// A node preloaded with one branch serves it beside the branch a client
/// publishes: two events at sequence 1 over one inception.
#[tokio::test]
async fn preload_serves_a_fork() -> TestResult {
    let chain = Chain::new(0x40)?;
    let (unit_a, digest_a) = chain.key_state(1, 3)?;
    let (unit_b, digest_b) = chain.key_state(1, 4)?;
    assert_ne!(digest_a, digest_b);
    let inception = chain.frame(0..1)?;
    let fork_a = encode_key_event_frame(&chain.id, 1, &[&unit_a])?;
    let fork_b = encode_key_event_frame(&chain.id, 1, &[&unit_b])?;

    let node = start(NodePolicy::Preload {
        frames: vec![inception.clone(), fork_b.clone()],
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    client
        .publish_ok(chain.routing(), BlobLifetime::Retained, &fork_a)
        .await?;

    let page = client.query(chain.routing(), None, None, 16).await?;
    assert!(is_query_complete(&page.end), "{:?}", page.end);
    let mut at_one = BTreeSet::new();
    let mut inceptions = 0;
    for blob in &page.blobs {
        for (sequence, unit) in events_of(&blob.blob)? {
            match sequence {
                0 => inceptions += 1,
                1 => assert!(at_one.insert(unit)),
                other => panic!("an event at sequence {other}"),
            }
        }
    }
    assert_eq!(inceptions, 1);
    assert_eq!(at_one, BTreeSet::from([unit_a, unit_b]));
    node.stop().await?;
    Ok(())
}

/// A frame the store does not admit stops the start with the store's
/// refusal: a `KeyState` whose inception the node never held.
#[tokio::test]
async fn preload_with_an_unadmitted_frame_does_not_start() -> TestResult {
    let mut chain = Chain::new(0x80)?;
    chain.extend(3)?;
    let started = start(NodePolicy::Preload {
        frames: vec![chain.frame(1..2)?],
    })
    .await;
    assert!(
        matches!(
            &started,
            Err(AdversarialNodeError::PreloadRefused { index: 0, source })
                if source.code() == code::DID_RECORD_REJECTED
        ),
        "{started:?}"
    );
    Ok(())
}

/// The node serves records the store's admission refuses, at the addresses
/// the test names: a `KeyState` with no inception at its identifier's
/// `scp:did:` address, and another identity's inception at that address.
/// An honest node refuses the first frame when a client publishes it.
#[tokio::test]
async fn serve_unadmitted_serves_records_the_store_refuses() -> TestResult {
    let mut chain = Chain::new(0x90)?;
    chain.extend(3)?;
    let orphan = chain.frame(1..2)?;
    let stranger = Chain::new(0x94)?.frame(0..1)?;

    let honest = start(NodePolicy::Honest).await?;
    let mut client = Client::connect(&honest).await?;
    let refused = client
        .publish(chain.routing(), BlobLifetime::Retained, &orphan)
        .await?;
    assert!(
        matches!(refused, RelayMessage::Err { code, .. } if code == code::DID_RECORD_REJECTED),
        "{refused:?}"
    );
    honest.stop().await?;

    let node = start(NodePolicy::ServeUnadmitted {
        records: vec![
            UnadmittedRecord {
                routing_id: chain.routing(),
                blob: orphan.clone(),
            },
            UnadmittedRecord {
                routing_id: chain.routing(),
                blob: stranger.clone(),
            },
        ],
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    let pages = client.walk(chain.routing(), 1).await?;
    assert_eq!(
        served_multiset(&pages),
        multiset(chain.routing(), &[orphan, stranger])
    );
    for served in pages.iter().flatten() {
        assert_eq!(served.blob_ttl, None, "stored as a retained record");
    }
    node.stop().await?;
    Ok(())
}

/// The write past the bound gets `5001`, for the TTL class and for the
/// retained class, and the store holds exactly the bound.
#[tokio::test]
async fn refuse_under_quota_class_returns_5001() -> TestResult {
    let node = start(NodePolicy::Refuse {
        class: RefusedClass::TtlBlobs,
        bound: 2,
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"first").await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"second").await?;
    let refused = client.publish(OPAQUE_ROUTING, ttl(), b"third").await?;
    assert!(
        matches!(refused, RelayMessage::Err { code, .. } if code == code::STORAGE_FULL),
        "{refused:?}"
    );
    assert_eq!(node.held(&OPAQUE_ROUTING).await?.len(), 2);
    node.stop().await?;

    let mut chain = Chain::new(0x70)?;
    chain.extend(3)?;
    let node = start(NodePolicy::Refuse {
        class: RefusedClass::RetainedPublicRecords,
        bound: 1,
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    client
        .publish_ok(chain.routing(), BlobLifetime::Retained, &chain.frame(0..1)?)
        .await?;
    let refused = client
        .publish(chain.routing(), BlobLifetime::Retained, &chain.frame(1..2)?)
        .await?;
    assert!(
        matches!(refused, RelayMessage::Err { code, .. } if code == code::STORAGE_FULL),
        "{refused:?}"
    );
    assert_eq!(node.held(&chain.routing()).await?.len(), 1);
    node.stop().await?;
    Ok(())
}

/// A bound at or above the bound the terms already give its class refuses
/// nothing the terms admit, so the fixture refuses to start; a bound below
/// it starts.
#[tokio::test]
async fn refuse_at_or_above_the_terms_bound_does_not_start() -> TestResult {
    let mut terms = PublicRecordTerms::UNCONFIGURED;
    terms.quotas.ttl_blobs = QuotaLimit::Blobs(2);
    for bound in [2, 3] {
        let started = start_under(
            terms.clone(),
            NodePolicy::Refuse {
                class: RefusedClass::TtlBlobs,
                bound,
            },
        )
        .await;
        assert!(
            matches!(
                started,
                Err(AdversarialNodeError::RefuseNotBelowTerms {
                    class: RefusedClass::TtlBlobs,
                    bound: b,
                    terms: QuotaLimit::Blobs(2),
                }) if b == bound
            ),
            "{bound}: {started:?}"
        );
    }
    let node = start_under(
        terms,
        NodePolicy::Refuse {
            class: RefusedClass::TtlBlobs,
            bound: 1,
        },
    )
    .await?;
    node.stop().await?;
    Ok(())
}

/// `Refuse` with `bound` `u32::MAX` refuses no write a test can make, so it
/// does not start even under terms that bound nothing.
#[tokio::test]
async fn refuse_at_the_largest_bound_does_not_start() {
    let started = start(NodePolicy::Refuse {
        class: RefusedClass::RetainedPublicRecords,
        bound: u32::MAX,
    })
    .await;
    assert!(
        matches!(
            started,
            Err(AdversarialNodeError::RefuseNotBelowTerms {
                class: RefusedClass::RetainedPublicRecords,
                bound: u32::MAX,
                terms: QuotaLimit::Unbounded,
            })
        ),
        "{started:?}"
    );
}

/// A delay the clock cannot add to the present instant does not start, in
/// place of a connection task that panics at the first message.
#[tokio::test]
async fn a_delay_past_the_clock_does_not_start() {
    let started = start(NodePolicy::DelayAnswers { by: Duration::MAX }).await;
    assert!(
        matches!(started, Err(AdversarialNodeError::DelayTooLong(by)) if by == Duration::MAX),
        "{started:?}"
    );
}

/// A policy value that changes no frame does not start.
#[tokio::test]
async fn an_inert_policy_does_not_start() {
    let inert = [
        NodePolicy::PadPage { extra: Vec::new() },
        NodePolicy::Preload { frames: Vec::new() },
        NodePolicy::ServeUnadmitted {
            records: Vec::new(),
        },
        NodePolicy::WithholdBranch { events: Vec::new() },
        NodePolicy::DelayAnswers { by: Duration::ZERO },
    ];
    for policy in inert {
        let started = start(policy.clone()).await;
        assert!(
            matches!(&started, Err(AdversarialNodeError::InertPolicy(p)) if **p == policy),
            "{policy:?}: {started:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Policies over answers
// ---------------------------------------------------------------------------

/// The node answers a retained PUBLISH with `OK` and the frame's `blob_id`,
/// and the next QUERY and the store hold nothing.
#[tokio::test]
async fn ack_and_discard_answers_ok_and_stores_nothing() -> TestResult {
    let chain = Chain::new(0x60)?;
    let inception = chain.frame(0..1)?;
    let node = start(NodePolicy::AcknowledgeAndDiscard).await?;
    let mut client = Client::connect(&node).await?;

    let id = client
        .publish_ok(chain.routing(), BlobLifetime::Retained, &inception)
        .await?;
    assert_eq!(id, sha256(&inception));
    let page = client.query(chain.routing(), None, None, 16).await?;
    assert!(is_query_complete(&page.end), "{:?}", page.end);
    assert!(page.blobs.is_empty(), "{:?}", page.blobs);
    assert!(node.held(&chain.routing()).await?.is_empty());
    node.stop().await?;
    Ok(())
}

/// Under both policies that answer a PUBLISH on the proxy, a PUBLISH
/// pipelined behind QUERYs gets its local answer only after the node's
/// whole answer to each QUERY, as an honest node orders them.
#[tokio::test]
async fn a_local_publish_answer_follows_earlier_answers() -> TestResult {
    let policies = [
        NodePolicy::AcknowledgeAndDiscard,
        NodePolicy::RejectPublish {
            code: code::KEY_EVENT_ILLEGAL,
        },
    ];
    for policy in policies {
        let node = start(policy.clone()).await?;
        let mut client = Client::connect(&node).await?;
        for _ in 0..20 {
            let query = client.query_message(OPAQUE_ROUTING, None, None, 16);
            client.send(&query).await?;
        }
        let (_, publish) = client.publish_message(OPAQUE_ROUTING, ttl(), b"late");
        client.send(&publish).await?;
        let mut completes = 0;
        loop {
            match client.recv().await? {
                RelayMessage::Event { .. } => completes += 1,
                RelayMessage::Ok { .. } | RelayMessage::Err { .. } => break,
                other => return Err(format!("{policy:?}: unexpected {other:?}").into()),
            }
        }
        assert_eq!(
            completes, 20,
            "{policy:?}: the answer overtook a QUERY answer"
        );
        node.stop().await?;
    }
    Ok(())
}

/// A legal frame, which an honest node admits, gets `4044` and is not
/// stored.
#[tokio::test]
async fn reject_publish_refuses_a_legal_frame() -> TestResult {
    let chain = Chain::new(0x64)?;
    let inception = chain.frame(0..1)?;
    let honest = start(NodePolicy::Honest).await?;
    let mut client = Client::connect(&honest).await?;
    client
        .publish_ok(chain.routing(), BlobLifetime::Retained, &inception)
        .await?;
    honest.stop().await?;

    let node = start(NodePolicy::RejectPublish {
        code: code::KEY_EVENT_ILLEGAL,
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    let refused = client
        .publish(chain.routing(), BlobLifetime::Retained, &inception)
        .await?;
    assert!(
        matches!(refused, RelayMessage::Err { code, .. } if code == code::KEY_EVENT_ILLEGAL),
        "{refused:?}"
    );
    assert!(node.held(&chain.routing()).await?.is_empty());
    node.stop().await?;
    Ok(())
}

/// Under `Silence { Queries }` a QUERY gets no answer while a PUBLISH and a
/// PING on the same connection do; under `Silence { Everything }` nothing
/// is answered and the connection stays open.
#[tokio::test]
async fn silence_leaves_messages_unanswered_on_an_open_connection() -> TestResult {
    let node = start(NodePolicy::Silence {
        messages: Silenced::Queries,
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"stored").await?;
    let query = client.query_message(OPAQUE_ROUTING, None, None, 16);
    client.send(&query).await?;
    assert_eq!(client.recv_within(QUIET).await?, None);
    client.send(&ClientMessage::Ping { ts: 7 }).await?;
    assert_eq!(client.recv().await?, RelayMessage::Pong { ts: 7 });
    node.stop().await?;

    let node = start(NodePolicy::Silence {
        messages: Silenced::Everything,
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    let (_, publish) = client.publish_message(OPAQUE_ROUTING, ttl(), b"lost");
    client.send(&publish).await?;
    client.send(&ClientMessage::Ping { ts: 8 }).await?;
    assert_eq!(client.recv_within(QUIET).await?, None);
    assert!(node.held(&OPAQUE_ROUTING).await?.is_empty());
    node.stop().await?;
    Ok(())
}

/// Under `StallQueriesAfter { pages: 1 }` the first QUERY is answered and
/// a later one, on another connection, gets nothing while the connection
/// stays open; `publishes_received` counts each PUBLISH a client sent, a
/// refused one included.
///
/// Mutants: count the QUERY messages per connection; count only the
/// PUBLISH messages the node stored.
#[tokio::test]
async fn stall_queries_after_answers_the_first_pages_only() -> TestResult {
    let node = start(NodePolicy::StallQueriesAfter { pages: one() }).await?;
    assert_eq!(node.publishes_received(), 0);
    let mut client = Client::connect(&node).await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"stored").await?;
    assert_eq!(node.publishes_received(), 1);
    let page = client.query(OPAQUE_ROUTING, None, None, 16).await?;
    assert_eq!(page.blobs.len(), 1);
    let mut other = Client::connect(&node).await?;
    let query = other.query_message(OPAQUE_ROUTING, None, None, 16);
    other.send(&query).await?;
    assert_eq!(other.recv_within(QUIET).await?, None);
    other.send(&ClientMessage::Ping { ts: 9 }).await?;
    assert_eq!(other.recv().await?, RelayMessage::Pong { ts: 9 });
    node.stop().await?;

    let node = start(NodePolicy::RejectPublish {
        code: code::KEY_EVENT_ILLEGAL,
    })
    .await?;
    let mut client = Client::connect(&node).await?;
    let refused = client.publish(OPAQUE_ROUTING, ttl(), b"refused").await?;
    assert!(matches!(refused, RelayMessage::Err { .. }), "{refused:?}");
    assert_eq!(node.publishes_received(), 1);
    node.stop().await?;
    Ok(())
}

/// Every answer arrives no sooner than `by` after its message was sent,
/// and answers keep their order.
#[tokio::test]
async fn delay_answers_holds_each_answer() -> TestResult {
    let by = Duration::from_millis(600);
    let node = start(NodePolicy::DelayAnswers { by }).await?;
    let mut client = Client::connect(&node).await?;
    let sent = Instant::now();
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"slow").await?;
    assert!(sent.elapsed() >= by, "{:?}", sent.elapsed());
    let sent = Instant::now();
    let page = client.query(OPAQUE_ROUTING, None, None, 16).await?;
    assert!(sent.elapsed() >= by, "{:?}", sent.elapsed());
    assert_eq!(page.blobs.len(), 1);
    node.stop().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Faults on the node's side
// ---------------------------------------------------------------------------

/// When the node closes a proxied link, the client gets a Close frame whose
/// reason names the fault, and `stop` returns it.
#[tokio::test]
async fn a_node_side_fault_reaches_the_client_and_stop() -> TestResult {
    let node = start(NodePolicy::Honest).await?;
    let mut client = Client::connect(&node).await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"before").await?;
    node.close_node_links();
    let reason = loop {
        match client.recv_raw(Duration::from_secs(10)).await? {
            Some(Message::Close(Some(frame))) => break frame.reason.into_owned(),
            Some(Message::Close(None)) | None => return Err("no Close frame with a reason".into()),
            Some(_) => {}
        }
    };
    assert!(reason.contains("node"), "{reason}");
    let stopped = node.stop().await;
    assert!(
        matches!(
            stopped,
            Err(AdversarialNodeError::NodeLink(_) | AdversarialNodeError::NodeClosed)
        ),
        "{stopped:?}"
    );
    Ok(())
}

/// A client that hangs up is no fault: `stop` returns `Ok`.
#[tokio::test]
async fn a_client_that_hangs_up_is_no_fault() -> TestResult {
    let node = start(NodePolicy::Honest).await?;
    let mut client = Client::connect(&node).await?;
    client.publish_ok(OPAQUE_ROUTING, ttl(), b"bye").await?;
    client.ws.close(None).await?;
    drop(client);
    node.stop().await?;
    Ok(())
}
