#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! One test per `NodePolicy` of `scp_testing::nodes::AdversarialNode`
//! (SCP-367): each drives the fixture over a WebSocket, as a node client
//! does, and asserts the misbehavior in the frames that arrive.
//!
//! Every key-event chain is composed here at run time from `scp-kel`'s
//! preimage composers and signed with test keys, never read from pinned
//! vector bytes.

use std::collections::BTreeSet;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use scp_crypto::p256::{P256SecretKey, SeedLabel};
use scp_did::{
    CommitmentEntry, CustodyType, FixedCommitment, Identifier, KeyAlgorithm, KeyCondition,
    KeyEntry, KeyRole,
};
use scp_kel::{
    Continuation, EventPreimage, InceptionFields, KeyStateFields, KeyStateSnapshot, RoutingKind,
    SignatureForm, SignerGroup,
};
use scp_node::public_records::{PublicRecordTerms, QuotaClass};
use scp_protocol::node::{decode_key_event_frame, encode_key_event_frame};
use scp_relay_client::{BlobLifetime, ClientMessage, PublishTtl, RelayMessage, code};
use scp_testing::nodes::{
    AdversarialNode, AdversarialNodeConfig, AdversarialNodeError, NodePolicy,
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

/// A routing id no key-event derivation yields, for TTL blobs.
const OPAQUE_ROUTING: [u8; 32] = [0x5a; 32];

async fn start(policy: NodePolicy) -> Result<AdversarialNode, AdversarialNodeError> {
    AdversarialNode::start(AdversarialNodeConfig {
        terms: PublicRecordTerms::UNCONFIGURED,
        policy,
    })
    .await
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// ---------------------------------------------------------------------------
// A node client over the wire
// ---------------------------------------------------------------------------

/// One BLOB as it arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Served {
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

    async fn recv(&mut self) -> Result<RelayMessage, Error> {
        loop {
            let message = tokio::time::timeout(Duration::from_secs(10), self.ws.next())
                .await?
                .ok_or("the node closed the connection")??;
            if let Message::Binary(bytes) = message {
                return Ok(RelayMessage::from_bytes(&bytes)?);
            }
        }
    }

    /// Sends one PUBLISH and returns the node's answer to it.
    async fn publish(
        &mut self,
        routing_id: [u8; 32],
        lifetime: BlobLifetime,
        blob: &[u8],
    ) -> Result<RelayMessage, Error> {
        let ref_id = self.reference();
        self.send(&ClientMessage::Publish {
            ref_id: Some(ref_id.clone()),
            routing_id,
            recipient_hint: None,
            lifetime,
            blob: blob.to_vec(),
        })
        .await?;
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

    /// One QUERY page after the cursor (`since`, `after_blob`).
    async fn query(
        &mut self,
        routing_id: [u8; 32],
        since: Option<u64>,
        after_blob: Option<[u8; 32]>,
        limit: u32,
    ) -> Result<Page, Error> {
        let ref_id = self.reference();
        self.send(&ClientMessage::Query {
            ref_id: Some(ref_id.clone()),
            routing_id,
            since,
            after_blob,
            limit: Some(limit),
        })
        .await?;
        let mut blobs = Vec::new();
        loop {
            match self.recv().await? {
                RelayMessage::Blob {
                    blob_id,
                    blob_ttl,
                    stored_at,
                    blob,
                    ..
                } => blobs.push(Served {
                    blob_id,
                    blob_ttl,
                    stored_at,
                    blob,
                }),
                end @ (RelayMessage::Event { .. } | RelayMessage::Err { .. }) => {
                    return Ok(Page { blobs, end });
                }
                other => return Err(format!("QUERY {ref_id}: unexpected {other:?}").into()),
            }
        }
    }
}

fn is_query_complete(end: &RelayMessage) -> bool {
    matches!(end, RelayMessage::Event { event_type, .. } if event_type == "query_complete")
}

const fn ttl() -> BlobLifetime {
    BlobLifetime::Ttl(PublishTtl::of::<3600>())
}

// ---------------------------------------------------------------------------
// Key-event chains composed at run time
// ---------------------------------------------------------------------------

/// One identity whose single root key signs every event, with a commitment
/// to one next key. Each `KeyState` it composes changes only the witnessing
/// interval, which keeps every event legal and every snapshot distinct.
struct Chain {
    root: P256SecretKey,
    id: Identifier,
    snapshot: KeyStateSnapshot,
    /// `(unit, event digest)` per sequence, from the inception on.
    events: Vec<(Vec<u8>, [u8; 32])>,
}

impl Chain {
    fn key(seed: u8) -> P256SecretKey {
        P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
    }

    fn entry(seed: u8, role: KeyRole) -> KeyEntry {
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
                Self::entry(seed, KeyRole::RootMember),
                Self::entry(seed.wrapping_add(1), KeyRole::Active),
            ],
            witnesses: vec![Identifier::from_bytes([0x77; 32])],
            witnessing_interval: 3600,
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
            root,
            id: id.ok_or("an inception derives its identifier")?,
            snapshot,
            events: vec![(unit, digest)],
        })
    }

    /// A `KeyState` at `sequence` over the event at `sequence - 1`, setting
    /// the witnessing interval to `interval`: its unit and digest. It does
    /// not extend `self`, so two calls at one sequence compose a fork.
    fn key_state(&self, sequence: u64, interval: u32) -> Result<(Vec<u8>, [u8; 32]), Error> {
        let predecessor = self.events[usize::try_from(sequence - 1)?].1;
        let (unit, digest, _) = Self::sign(
            &self.root,
            &EventPreimage::key_state(KeyStateFields {
                identifier: self.id,
                sequence,
                predecessor_digest: predecessor,
                root_group: Self::root_group(),
                key_state: KeyStateSnapshot {
                    witnessing_interval: interval,
                    ..self.snapshot.clone()
                },
                seals: Vec::new(),
            }),
        )?;
        Ok((unit, digest))
    }

    /// Appends a `KeyState` at the next sequence.
    fn extend(&mut self, interval: u32) -> TestResult {
        let next = u64::try_from(self.events.len())?;
        let event = self.key_state(next, interval)?;
        self.events.push(event);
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
        .iter()
        .map(|event| (event.sequence(), event.unit().to_vec()))
        .collect())
}

// ---------------------------------------------------------------------------
// One test per policy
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

/// A truncated page carries the first `keep` blobs the store selected and
/// still ends in `query_complete`, while the store holds all three.
#[tokio::test]
async fn truncate_page_drops_blobs_on_the_wire() -> TestResult {
    let node = start(NodePolicy::TruncatePage { keep: 1 }).await?;
    let mut client = Client::connect(&node).await?;
    for blob in [b"one".as_slice(), b"two", b"three"] {
        client.publish_ok(OPAQUE_ROUTING, ttl(), blob).await?;
    }

    let page = client.query(OPAQUE_ROUTING, None, None, 16).await?;
    assert!(is_query_complete(&page.end), "{:?}", page.end);
    let held = node.held(&OPAQUE_ROUTING).await?;
    assert_eq!(held.len(), 3);
    let served: Vec<[u8; 32]> = page.blobs.iter().map(|b| b.blob_id).collect();
    assert_eq!(served, vec![held[0].blob_id]);
    node.stop().await?;
    Ok(())
}

/// A padded page carries each extra blob after the store's own, on a full
/// page and on the empty page that would end a walk; the store admitted none
/// of them.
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

    // The page after the real blob is empty at the store and still padded.
    let after = client
        .query(
            OPAQUE_ROUTING,
            Some(page.blobs[0].stored_at),
            Some(real),
            16,
        )
        .await?;
    let served: Vec<[u8; 32]> = after.blobs.iter().map(|b| b.blob_id).collect();
    assert_eq!(served, forged);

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

/// 250 blobs stored in one second page by the (`stored_at`, `blob_id`)
/// cursor at limit 100: pages of 100, 100 and 50, then an empty page, every
/// blob at the configured second and each served once.
#[tokio::test]
async fn same_second_burst_pages_at_one_stored_at() -> TestResult {
    const SECOND: u64 = 1_600_000_000;
    let node = start(NodePolicy::SameSecondBurst { stored_at: SECOND }).await?;
    let mut client = Client::connect(&node).await?;
    let mut published = BTreeSet::new();
    for n in 0..250u32 {
        published.insert(
            client
                .publish_ok(OPAQUE_ROUTING, ttl(), &n.to_be_bytes())
                .await?,
        );
    }

    let mut cursor: Option<(u64, [u8; 32])> = None;
    let mut sizes = Vec::new();
    let mut walked = Vec::new();
    loop {
        let page = client
            .query(
                OPAQUE_ROUTING,
                cursor.map(|c| c.0),
                cursor.map(|c| c.1),
                100,
            )
            .await?;
        assert!(is_query_complete(&page.end), "{:?}", page.end);
        sizes.push(page.blobs.len());
        let Some(last) = page.blobs.last() else {
            break;
        };
        cursor = Some((last.stored_at, last.blob_id));
        walked.extend(page.blobs);
    }
    assert_eq!(sizes, vec![100, 100, 50, 0]);
    assert!(walked.iter().all(|b| b.stored_at == SECOND));
    let ids: BTreeSet<[u8; 32]> = walked.iter().map(|b| b.blob_id).collect();
    assert_eq!(ids.len(), walked.len(), "a blob was served twice");
    assert_eq!(ids, published);
    node.stop().await?;
    Ok(())
}

/// A node seeded with one branch serves it beside the branch a client
/// publishes: two events at sequence 1 over one inception.
#[tokio::test]
async fn serve_fork_returns_both_branches() -> TestResult {
    let chain = Chain::new(0x40)?;
    let (unit_a, digest_a) = chain.key_state(1, 7200)?;
    let (unit_b, digest_b) = chain.key_state(1, 10_800)?;
    assert_ne!(digest_a, digest_b);
    let inception = chain.frame(0..1)?;
    let fork_a = encode_key_event_frame(&chain.id, 1, &[&unit_a])?;
    let fork_b = encode_key_event_frame(&chain.id, 1, &[&unit_b])?;

    let node = start(NodePolicy::ServeFork {
        branch: vec![inception.clone(), fork_b.clone()],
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

/// With `from_seq` 2 the node serves the inception frame unchanged, the
/// frame spanning sequences 1 and 2 cut to sequence 1, and no frame of
/// sequence 3, while the store holds all four events.
#[tokio::test]
async fn withhold_branch_hides_suffix() -> TestResult {
    let mut chain = Chain::new(0x50)?;
    for interval in [7200, 10_800, 14_400] {
        chain.extend(interval)?;
    }
    let frames = [chain.frame(0..1)?, chain.frame(1..3)?, chain.frame(3..4)?];
    let node = start(NodePolicy::WithholdBranch { from_seq: 2 }).await?;
    let mut client = Client::connect(&node).await?;
    for frame in &frames {
        client
            .publish_ok(chain.routing(), BlobLifetime::Retained, frame)
            .await?;
    }

    let page = client.query(chain.routing(), None, None, 16).await?;
    assert!(is_query_complete(&page.end), "{:?}", page.end);
    let served: Vec<Events> = page
        .blobs
        .iter()
        .map(|b| events_of(&b.blob))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        served,
        vec![
            vec![(0, chain.events[0].0.clone())],
            vec![(1, chain.events[1].0.clone())],
        ]
    );
    assert_eq!(page.blobs[0].blob, frames[0], "an untouched frame is kept");
    assert_eq!(page.blobs[1].blob_id, sha256(&page.blobs[1].blob));
    assert_eq!(node.held(&chain.routing()).await?.len(), 3);
    node.stop().await?;
    Ok(())
}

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

/// At its bound the class refuses the next write with `5001`, for the TTL
/// class and for the retained class, and the store holds exactly the bound.
#[tokio::test]
async fn refuse_under_quota_class_returns_5001() -> TestResult {
    let node = start(NodePolicy::Refuse {
        class: QuotaClass::TtlBlobs,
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
    chain.extend(7200)?;
    let node = start(NodePolicy::Refuse {
        class: QuotaClass::RetainedPublicRecords,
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

/// A class no write charges would make a node that refuses nothing, so the
/// fixture refuses to start one.
#[tokio::test]
async fn refuse_on_an_uncharged_class_does_not_start() {
    for class in [QuotaClass::KeyPackageSets, QuotaClass::IdentityPrivateState] {
        let started = start(NodePolicy::Refuse { class, bound: 0 }).await;
        assert!(
            matches!(started, Err(AdversarialNodeError::UnchargedClass(c)) if c == class),
            "{class:?}: {started:?}"
        );
    }
}

/// A fork branch the store refuses stops the start with the store's
/// refusal: a `KeyState` whose inception the node never held.
#[tokio::test]
async fn serve_fork_with_an_unadmitted_branch_does_not_start() -> TestResult {
    let mut chain = Chain::new(0x80)?;
    chain.extend(7200)?;
    let started = start(NodePolicy::ServeFork {
        branch: vec![chain.frame(1..2)?],
    })
    .await;
    assert!(
        matches!(
            &started,
            Err(AdversarialNodeError::ForkRefused { index: 0, source })
                if source.code() == code::DID_RECORD_REJECTED
        ),
        "{started:?}"
    );
    Ok(())
}
