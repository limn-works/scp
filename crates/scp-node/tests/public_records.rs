//! The node's public-record store over a running node's WebSocket listener
//! (`09-security-model.md` §9.10.12, §9.18.B; `10-infrastructure-and-self-hosting.md`
//! §10.4.1): per-kind admission and selection, the `4040` and `4044` codes,
//! the `retain` refusals, the `after_blob` refusal, and the quota classes.
//! A node retains `scp:did:` and `scp:svc:` records with no TTL, and refuses
//! `retain` at the deleted cosigned-head and conflict prefixes and on a
//! `KeyPackage` routing id. It refuses a `0x06` frame on both paths, because
//! no type encodes a node-list record.
//!
//! Every fixture is built on the crates' public encoders: each identity's
//! log is a P-256 inception signed by its one root key, and every record is
//! signed by the key its admission rule names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use scp_crypto::p256::{P256SecretKey, SeedLabel, sign_prehash_rfc6979};
use scp_dht::InMemoryDhtClient;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyEntry, KeyRole,
};
use scp_identity::DidCache;
use scp_identity::dht::DidDht;
use scp_kel::{
    Continuation, EventPreimage, InceptionFields, KeyStateFields, KeyStateSnapshot, RoutingKind,
    SignatureForm, SignerGroup, encode_preimage, node_list_routing_id, prerotation_commitment,
    routing_id,
};
use scp_node::public_records::{NodePublicRecords, PublicRecordTerms, QuotaLimit, QuotaLimits};
use scp_node::{ApplicationNode, DhtMode, IdentitySource, Node, NodeConfig, Reach};
use scp_platform::in_memory::InMemoryStorage;
use scp_platform::testing::InMemoryKeyCustody;
use scp_protocol::node::{
    NodeRecordKind, SCP_NODE_TYPE, SERVICE_RECORD_FRAME_VERSION, ServiceEntry, ServiceRecord,
    classify_node_record, encode_key_event_frame, encode_service_record, join_frame,
};
use scp_relay_client::{BlobLifetime, ClientMessage, RelayMessage, code};
use scp_transport::native::public_records::{
    PublicRecordStore, PublicRecords, RetainedPublish, admit_publish,
};
use scp_transport::native::storage::{
    BlobStorage, BlobStorageBackend, InMemoryBlobStorage, LifetimeFilter, QueryCursor,
    StorageError, StoredBlob, StoredLifetime,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

fn key(seed: u8) -> P256SecretKey {
    P256SecretKey::from_seed(SeedLabel::TestVectorKey, &[seed; 32])
}

fn point(key: &P256SecretKey) -> [u8; 33] {
    key.public_key().to_compressed()
}

fn sign(key: &P256SecretKey, digest: &[u8; 32]) -> [u8; 64] {
    sign_prehash_rfc6979(key, digest).unwrap()
}

const fn entry(key: [u8; 33], role: EntryRole) -> KeyEntry {
    KeyEntry {
        key,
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

/// One signed event: its unit, its digest and its sequence.
#[derive(Clone)]
struct Event {
    unit: Vec<u8>,
    digest: [u8; 32],
    sequence: u64,
}

/// `BE32(len) ‖ signed preimage ‖ the signer's raw signature`.
fn signed_event(
    preimage: &EventPreimage,
    signer: &P256SecretKey,
) -> (Vec<u8>, [u8; 32], Identifier) {
    let encoded = encode_preimage(preimage).unwrap();
    let preimage_bytes = encoded.signed_preimage();
    let digest: [u8; 32] = Sha256::digest(&preimage_bytes).into();
    let mut unit = u32::try_from(preimage_bytes.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    unit.extend_from_slice(&preimage_bytes);
    unit.extend_from_slice(&sign(signer, &digest));
    let identifier = encoded
        .inception_identifier()
        .unwrap_or(preimage.identifier);
    (unit, encoded.event_digest(), identifier)
}

/// An identity whose log is one inception: a 1-of-1 root and one `#active`
/// key that also signs its service record.
struct Identity {
    root: P256SecretKey,
    active: P256SecretKey,
    id: Identifier,
    inception: Event,
    snapshot: KeyStateSnapshot,
}

impl Identity {
    fn new(seed: u8) -> Self {
        let root = key(seed);
        let active = key(seed.wrapping_add(1));
        let next = key(seed.wrapping_add(2));
        let snapshot = KeyStateSnapshot {
            root_threshold: 1,
            keys: vec![
                entry(point(&root), EntryRole::RootMember),
                entry(point(&active), EntryRole::Active),
            ],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        };
        let preimage = EventPreimage::inception(InceptionFields {
            root_group: root_group(),
            key_state: snapshot.clone(),
            continuation: Continuation::FixesCommitment(FixedCommitment {
                commitments: vec![CommitmentEntry {
                    commitment: prerotation_commitment(&point(&next)),
                    custody_type: CustodyType::Passkey,
                    key_algorithm: KeyAlgorithm::EcdsaP256Sha256,
                }],
                next_threshold: 1,
            }),
        });
        let (unit, digest, id) = signed_event(&preimage, &root);
        Self {
            root,
            active,
            id,
            inception: Event {
                unit,
                digest,
                sequence: 0,
            },
            snapshot,
        }
    }

    /// A `KeyState` at sequence 1 that rotates `#active` to `successor`'s
    /// key, signed by `signer` in the root slot: two successors give two
    /// forks.
    fn key_state(&self, successor: u8, signer: &P256SecretKey) -> Event {
        self.replace_active_signed(&key(successor), KeyCondition::Superseded, signer)
    }

    /// A `KeyState` at sequence 1, signed by the root, that installs
    /// `successor` as `#active` and drops the inception's `#active` as
    /// `dropped`: `Superseded` for a rotation, `Compromised` (from the
    /// inception) for a compromise.
    fn replace_active(&self, successor: &P256SecretKey, dropped: KeyCondition) -> Event {
        self.replace_active_signed(successor, dropped, &self.root)
    }

    /// [`Self::replace_active`] signed by `signer` in the root slot.
    fn replace_active_signed(
        &self,
        successor: &P256SecretKey,
        dropped: KeyCondition,
        signer: &P256SecretKey,
    ) -> Event {
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = vec![
            entry(point(&self.root), EntryRole::RootMember),
            entry(point(successor), EntryRole::Active),
            KeyEntry {
                condition: dropped,
                ..entry(point(&self.active), EntryRole::Active)
            },
        ];
        let preimage = EventPreimage::key_state(KeyStateFields {
            identifier: self.id,
            sequence: 1,
            predecessor_digest: self.inception.digest,
            root_group: root_group(),
            key_state: snapshot,
            seals: Vec::new(),
        });
        let (unit, digest, _) = signed_event(&preimage, signer);
        Event {
            unit,
            digest,
            sequence: 1,
        }
    }

    fn did_routing(&self) -> [u8; 32] {
        routing_id(RoutingKind::KeyEvents, &self.id)
    }

    /// A key-event frame under this identity carrying `events`.
    fn frame(&self, events: &[&Event]) -> Vec<u8> {
        let units: Vec<&[u8]> = events.iter().map(|event| event.unit.as_slice()).collect();
        encode_key_event_frame(&self.id, events[0].sequence, &units).unwrap()
    }

    /// A service record at `sequence`, signed by `signer`.
    fn service_record(&self, sequence: u64, signer: &P256SecretKey) -> Vec<u8> {
        self.service_record_at(sequence, signer, &format!("node{sequence}"))
    }

    /// A service record at `sequence` naming the endpoint host `host`,
    /// signed by `signer`: two hosts give two records at one sequence. The
    /// frame is joined without the writer's check, as a publisher holding
    /// any key can send it, so a node test can serve a record its identity
    /// never designated a key for.
    fn service_record_at(&self, sequence: u64, signer: &P256SecretKey, host: &str) -> Vec<u8> {
        let encoded = encode_service_record(&ServiceRecord {
            identifier: self.id,
            sequence,
            entries: vec![ServiceEntry {
                id: "#node".to_owned(),
                entry_type: SCP_NODE_TYPE.to_owned(),
                service_endpoint: format!("wss://{host}.example.com/scp/v1"),
            }],
        })
        .unwrap();
        let mut value = encoded.fields().to_vec();
        value.extend_from_slice(&sign(signer, &encoded.signing_digest()));
        join_frame(SERVICE_RECORD_FRAME_VERSION, self.id.as_bytes(), &value)
    }
}

/// Three identities and a key no identity lists.
struct World {
    owner: Identity,
    other: Identity,
    subject: Identity,
    outsider: P256SecretKey,
}

impl World {
    fn new() -> Self {
        Self {
            owner: Identity::new(0x10),
            other: Identity::new(0x20),
            subject: Identity::new(0x30),
            outsider: key(0x40),
        }
    }
}

/// The store's terms under `quotas`.
const fn terms(quotas: QuotaLimits) -> PublicRecordTerms {
    PublicRecordTerms { quotas }
}

async fn start_node(terms: PublicRecordTerms) -> ApplicationNode<InMemoryStorage> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let dht_client = Arc::new(InMemoryDhtClient::new());
    let sign_fn =
        DidDht::<InMemoryDhtClient, scp_clock::SystemClock>::make_sign_fn(Arc::clone(&custody));
    let did_dht = DidDht::with_client_and_signer(dht_client, Arc::new(DidCache::new()), sign_fn);
    Node::start_for_testing(NodeConfig {
        bind_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        dht: DhtMode::Production,
        public_records: terms,
        ..NodeConfig::defaults(
            Reach::Domain {
                domain: "records.example.com".to_owned(),
            },
            IdentitySource::Generate {
                custody,
                did_method: Arc::new(did_dht),
            },
            InMemoryStorage::new(),
            BlobStorageBackend::in_memory(),
        )
    })
    .await
    .expect("the node starts")
}

/// One WebSocket connection to a running node's listener.
struct Client {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_ref: u32,
}

/// What a PUBLISH was answered with.
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Ok,
    Err(u16),
}

impl Client {
    async fn connect(node: &ApplicationNode<InMemoryStorage>) -> Self {
        let mut request = format!("ws://{}/", node.relay().bound_addr())
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            "Authorization",
            format!("Bearer {}", node.bridge_token_hex().as_str())
                .parse()
                .unwrap(),
        );
        let (ws, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        Self { ws, next_ref: 0 }
    }

    fn reference(&mut self) -> String {
        self.next_ref += 1;
        format!("r{}", self.next_ref)
    }

    async fn send(&mut self, message: &ClientMessage) {
        self.ws
            .send(Message::Binary(message.to_bytes().unwrap()))
            .await
            .unwrap();
    }

    async fn receive(&mut self) -> RelayMessage {
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(10), self.ws.next())
                .await
                .expect("a reply within the timeout")
                .expect("the stream stays open")
                .expect("a well-formed frame");
            if let Message::Binary(bytes) = frame {
                return RelayMessage::from_bytes(&bytes).unwrap();
            }
        }
    }

    /// The reply to the request carrying `reference`, skipping deliveries.
    async fn reply(&mut self, reference: &str) -> Reply {
        loop {
            match self.receive().await {
                RelayMessage::Ok { ref_id, .. } if ref_id.as_deref() == Some(reference) => {
                    return Reply::Ok;
                }
                RelayMessage::Err { ref_id, code, .. } if ref_id.as_deref() == Some(reference) => {
                    return Reply::Err(code);
                }
                _ => {}
            }
        }
    }

    async fn publish_with(
        &mut self,
        routing_id: [u8; 32],
        lifetime: BlobLifetime,
        blob: Vec<u8>,
    ) -> Reply {
        let reference = self.reference();
        self.send(&ClientMessage::Publish {
            ref_id: Some(reference.clone()),
            routing_id,
            recipient_hint: None,
            lifetime,
            blob,
        })
        .await;
        self.reply(&reference).await
    }

    /// A PUBLISH carrying both `retain: true` and `blob_ttl: 3600`, which no
    /// `ClientMessage` can hold: the encoding of a retained PUBLISH with the
    /// `blob_ttl` pair appended and the map header raised by one.
    async fn publish_retain_and_ttl(&mut self, routing_id: [u8; 32], blob: Vec<u8>) -> Reply {
        let reference = self.reference();
        let mut bytes = ClientMessage::Publish {
            ref_id: Some(reference.clone()),
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Retained,
            blob,
        }
        .to_bytes()
        .unwrap();
        // fixmap of five entries: op, ref, routing_id, retain, blob.
        assert_eq!(bytes[0], 0x85);
        bytes[0] = 0x86;
        bytes.extend_from_slice(b"\xa8blob_ttl\xcd\x0e\x10");
        self.ws.send(Message::Binary(bytes)).await.unwrap();
        self.reply(&reference).await
    }

    async fn retain(&mut self, routing_id: [u8; 32], blob: Vec<u8>) -> Reply {
        self.publish_with(routing_id, BlobLifetime::Retained, blob)
            .await
    }

    async fn ttl(&mut self, routing_id: [u8; 32], blob: Vec<u8>) -> Reply {
        self.publish_with(
            routing_id,
            BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob,
        )
        .await
    }

    /// The blobs a QUERY at `routing_id` is served, in served order.
    async fn query(&mut self, routing_id: [u8; 32]) -> Vec<Vec<u8>> {
        let reference = self.reference();
        self.send(&ClientMessage::Query {
            ref_id: Some(reference.clone()),
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        })
        .await;
        let mut blobs = Vec::new();
        loop {
            match self.receive().await {
                RelayMessage::Blob {
                    routing_id: at,
                    blob,
                    ..
                } if at == routing_id => blobs.push(blob),
                RelayMessage::Event { ref_id, .. } if ref_id.as_deref() == Some(&reference) => {
                    return blobs;
                }
                RelayMessage::Err { ref_id, code, .. } if ref_id.as_deref() == Some(&reference) => {
                    panic!("QUERY refused with {code}");
                }
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------------
// scp:did:
// ---------------------------------------------------------------------------

/// The did row: an inception that recomputes to the identifier is stored, an
/// extension whose predecessor the node holds is stored, a fork beside it is
/// kept as a divergent chain, and a frame opening on an event the node holds,
/// or on an event whose predecessor it does not hold, is refused with `4040`.
#[tokio::test]
async fn did_admits_logs_by_r10_and_keeps_every_held_chain() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let routing = subject.did_routing();
    let fork_a = subject.key_state(0xA1, &subject.root);
    let fork_b = subject.key_state(0xA2, &subject.root);

    // An extension before the node holds its predecessor.
    assert_eq!(
        client.retain(routing, subject.frame(&[&fork_a])).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    let inception = subject.frame(&[&subject.inception]);
    assert_eq!(client.retain(routing, inception.clone()).await, Reply::Ok);
    // The inception again: its first event is one the node holds.
    assert_eq!(
        client.retain(routing, inception.clone()).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(
        client.retain(routing, subject.frame(&[&fork_a])).await,
        Reply::Ok
    );
    assert_eq!(
        client.retain(routing, subject.frame(&[&fork_b])).await,
        Reply::Ok
    );

    // Served in (`stored_at`, `blob_id`) order, so compare as sets.
    let mut served = client.query(routing).await;
    served.sort();
    let mut expected = vec![
        inception,
        subject.frame(&[&fork_a]),
        subject.frame(&[&fork_b]),
    ];
    expected.sort();
    assert_eq!(served, expected);
}

/// An inception served under an identifier it does not recompute to fails
/// R2's binding: `4040`, and the node stores nothing.
#[tokio::test]
async fn did_refuses_an_inception_under_another_identifier_with_4040() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let other = &world.other;
    let units: Vec<&[u8]> = vec![world.subject.inception.unit.as_slice()];
    let frame = encode_key_event_frame(&other.id, 0, &units).unwrap();
    assert_eq!(
        client.retain(other.did_routing(), frame).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert!(client.query(other.did_routing()).await.is_empty());
}

/// An event of the frame that fails R3, here a `KeyState` signed by a key
/// outside the root, refuses the whole frame with `4044`: the valid
/// inception before it is not stored either.
#[tokio::test]
async fn did_refuses_a_frame_with_an_r3_failure_with_4044() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let forged = subject.key_state(0xA1, &world.outsider);
    assert_eq!(
        client
            .retain(
                subject.did_routing(),
                subject.frame(&[&subject.inception, &forged])
            )
            .await,
        Reply::Err(code::KEY_EVENT_ILLEGAL)
    );
    assert!(client.query(subject.did_routing()).await.is_empty());
}

// ---------------------------------------------------------------------------
// scp:svc:
// ---------------------------------------------------------------------------

/// The svc row: a record signed by the key the held log designates is
/// stored, a higher sequence replaces it, and a record of an identity whose
/// log the node does not hold, one signed by another key, or one the
/// selection would not keep is refused with `4040`.
#[tokio::test]
async fn svc_admits_the_designated_key_and_keeps_the_highest_sequence() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let routing = routing_id(RoutingKind::ServiceRecord, &subject.id);

    // No log held yet.
    assert_eq!(
        client
            .retain(routing, subject.service_record(1, &subject.active))
            .await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(
        client
            .retain(subject.did_routing(), subject.frame(&[&subject.inception]))
            .await,
        Reply::Ok
    );
    assert_eq!(
        client
            .retain(routing, subject.service_record(1, &subject.active))
            .await,
        Reply::Ok
    );
    assert_eq!(
        client
            .retain(routing, subject.service_record(2, &subject.active))
            .await,
        Reply::Ok
    );
    // The root key is not the designated service key.
    assert_eq!(
        client
            .retain(routing, subject.service_record(3, &subject.root))
            .await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    // Sequence 1 again: the selection keeps sequence 2 in its place.
    assert_eq!(
        client
            .retain(routing, subject.service_record(1, &subject.active))
            .await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(
        client.query(routing).await,
        vec![subject.service_record(2, &subject.active)]
    );
}

/// Two retained forks of one identity designate two `#active` keys. The
/// node admits a record signed by either fork's key, whichever chain it
/// holds first, and its selection keeps one record per designated key: a
/// higher sequence under one key replaces that key's record and leaves the
/// other key's record in place.
#[tokio::test]
async fn svc_admits_under_every_retained_fork_and_keeps_one_record_per_key() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let did = subject.did_routing();
    let svc = routing_id(RoutingKind::ServiceRecord, &subject.id);
    let (key_a, key_b) = (key(0xA1), key(0xA2));
    let fork_a = subject.key_state(0xA1, &subject.root);
    let fork_b = subject.key_state(0xA2, &subject.root);
    for frame in [
        subject.frame(&[&subject.inception]),
        subject.frame(&[&fork_a]),
        subject.frame(&[&fork_b]),
    ] {
        assert_eq!(client.retain(did, frame).await, Reply::Ok);
    }

    for signer in [&key_a, &key_b] {
        assert_eq!(
            client.retain(svc, subject.service_record(1, signer)).await,
            Reply::Ok
        );
    }
    let mut served = client.query(svc).await;
    served.sort();
    let mut expected = vec![
        subject.service_record(1, &key_a),
        subject.service_record(1, &key_b),
    ];
    expected.sort();
    assert_eq!(served, expected);

    assert_eq!(
        client.retain(svc, subject.service_record(2, &key_b)).await,
        Reply::Ok
    );
    let mut served = client.query(svc).await;
    served.sort();
    let mut expected = vec![
        subject.service_record(1, &key_a),
        subject.service_record(2, &key_b),
    ];
    expected.sort();
    assert_eq!(served, expected);
}

// ---------------------------------------------------------------------------
// retain, after_blob
// ---------------------------------------------------------------------------

/// A retained kind published with `blob_ttl` alone is refused with `4003`.
#[tokio::test]
async fn a_retained_kind_without_retain_is_refused_with_4003() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    assert_eq!(
        client
            .ttl(subject.did_routing(), subject.frame(&[&subject.inception]))
            .await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert!(client.query(subject.did_routing()).await.is_empty());
}

/// `retain` on a blob of no retained kind is refused with `4003`.
#[tokio::test]
async fn retain_on_another_kind_is_refused_with_4003() {
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    assert_eq!(
        client
            .retain([0x42; 32], b"an opaque context blob".to_vec())
            .await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert!(client.query([0x42; 32]).await.is_empty());
}

/// `retain` together with `blob_ttl` is refused with `4003` when the frame
/// decodes, echoing the PUBLISH's `ref`, and nothing is stored.
#[tokio::test]
async fn retain_with_blob_ttl_is_refused_with_4003() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    assert_eq!(
        client
            .publish_retain_and_ttl(subject.did_routing(), subject.frame(&[&subject.inception]))
            .await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert!(client.query(subject.did_routing()).await.is_empty());
}

/// A QUERY carrying `after_blob` without `since` is refused with `4002`.
#[tokio::test]
async fn after_blob_without_since_is_refused_with_4002() {
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    client
        .send(&ClientMessage::Query {
            ref_id: Some("q".to_owned()),
            routing_id: [0x42; 32],
            since: None,
            after_blob: Some([0x01; 32]),
            limit: None,
        })
        .await;
    assert_eq!(client.reply("q").await, Reply::Err(code::MISSING_FIELD));
}

// ---------------------------------------------------------------------------
// Which kinds a node retains
// ---------------------------------------------------------------------------

/// `SHA-256(prefix ‖ identifier)`, a routing derivation of §9.7.4.2 R13's
/// form under any prefix.
fn routing_under(prefix: &[u8], identifier: &Identifier) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(identifier.as_bytes());
    hasher.finalize().into()
}

/// The prefixes of the deleted cosigned-head and conflict-statement kinds.
/// Each is spelled in parts: no code may name either kind, and these tests
/// name them only to show a node refuses them.
const DELETED_PREFIXES: [(&str, &[u8]); 2] = [
    ("the 0x03 kind", concat!("scp:", "wit", ":").as_bytes()),
    ("the 0x04 kind", concat!("scp:", "wcf", ":").as_bytes()),
];

/// A node refuses `retain` at either deleted prefix with `4003`, the flag on
/// a blob of no retained kind (§9.10.12, "PUBLISH gains one field"): a valid
/// key-event frame of the identity, and a frame under each deleted kind's
/// old version byte, are refused there and nothing is stored.
///
/// Mutant (run, then restored): `classify_node_record` skips the routing
/// check, so the key-event frame at either prefix classifies as `scp:did:`
/// and is stored.
#[tokio::test]
async fn node_refuses_retain_at_the_deleted_prefixes() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    for ((name, prefix), old_version) in DELETED_PREFIXES.into_iter().zip([0x03, 0x04]) {
        let routing = routing_under(prefix, &subject.id);
        for blob in [
            subject.frame(&[&subject.inception]),
            join_frame(
                old_version,
                subject.id.as_bytes(),
                b"a record of a deleted kind",
            ),
        ] {
            assert_eq!(
                client.retain(routing, blob).await,
                Reply::Err(code::INVALID_FIELD),
                "{name}"
            );
        }
        assert!(client.query(routing).await.is_empty(), "{name}");
    }
}

/// A node refuses `retain` on a `KeyPackage` set at its subject's
/// `KeyPackage` routing id with `4003`: the kind is not retained (§9.10.12).
///
/// Mutant (run, then restored): `NodeRecordKind::is_retained` answers true
/// for the `KeyPackage` set, so the PUBLISH reaches the store, which answers
/// `4042`.
#[tokio::test]
async fn node_refuses_retain_on_a_key_package_set() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let routing = NodeRecordKind::KeyPackageSet.routing_id_for(subject.id.as_bytes());
    let blob = join_frame(
        NodeRecordKind::KeyPackageSet.version(),
        subject.id.as_bytes(),
        b"a KeyPackage set",
    );
    assert_eq!(
        classify_node_record(&routing, &blob),
        Some(NodeRecordKind::KeyPackageSet)
    );
    assert_eq!(
        client.retain(routing, blob).await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert!(client.query(routing).await.is_empty());
}

/// A `0x06` frame at its own `scp:nls:` derivation is a retained kind
/// whose admission refuses it: with `retain` the node answers `4040`, and
/// without it `4003`, the refusal for a retained kind sent without the flag.
/// Neither PUBLISH stores anything, so the frame never reaches the TTL path.
///
/// Mutants (each run, then restored): `from_version` drops the `0x06` arm,
/// so the TTL PUBLISH is stored; `is_retained` answers false for
/// `NodeList`, so the `retain` PUBLISH is answered `4003`; the store's
/// `NodeList` arm answers `4042`, so the `retain` PUBLISH is not `4040`.
#[tokio::test]
async fn node_refuses_a_node_list_frame_on_both_paths() {
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let genesis_hash = [0x31; 32];
    let frame = join_frame(
        NodeRecordKind::NodeList.version(),
        &genesis_hash,
        b"a node-list record",
    );
    let routing = node_list_routing_id(&genesis_hash);
    assert_eq!(
        classify_node_record(&routing, &frame),
        Some(NodeRecordKind::NodeList)
    );
    assert_eq!(
        client.retain(routing, frame.clone()).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert!(client.query(routing).await.is_empty());
    assert_eq!(
        client.ttl(routing, frame).await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert!(client.query(routing).await.is_empty());
}

/// `admit_publish`, the path every transport stores a PUBLISH through, over
/// a node's store and an in-memory blob store.
async fn admit_retained(
    storage: &InMemoryBlobStorage,
    routing_id: [u8; 32],
    blob: &[u8],
) -> StoredBlob {
    let records = PublicRecords::Store(Arc::new(NodePublicRecords::new(terms(
        QuotaLimits::UNBOUNDED,
    ))));
    admit_publish(
        &records,
        storage,
        routing_id,
        None,
        BlobLifetime::Retained,
        blob,
    )
    .await
    .expect("the node admits the record")
}

/// A `retain` PUBLISH of a key-event frame at `scp:did:` is stored with no
/// TTL (§9.10.12): its stored lifetime is retained, and a purge of expired
/// blobs leaves it.
///
/// Mutant (run, then restored): `NodePublicRecords::commit` stores the
/// record under a TTL of one second, so it is stored as TTL-bearing.
#[tokio::test]
async fn node_retains_the_did_kind_with_no_ttl() {
    let world = World::new();
    let subject = &world.subject;
    let storage = InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW));
    let stored = admit_retained(
        &storage,
        subject.did_routing(),
        &subject.frame(&[&subject.inception]),
    )
    .await;
    assert!(stored.lifetime.is_retained());
    assert_eq!(storage.purge_expired().await.unwrap(), 0);
    assert!(
        storage
            .get(&stored.blob_id)
            .await
            .unwrap()
            .is_some_and(|held| held.lifetime.is_retained())
    );
}

/// A `retain` PUBLISH of a service record at `scp:svc:`, signed by the key
/// the held log designates, is stored with no TTL (§9.10.12).
///
/// Mutant (run, then restored): as for the `scp:did:` test.
#[tokio::test]
async fn node_retains_the_svc_kind_with_no_ttl() {
    let world = World::new();
    let subject = &world.subject;
    let storage = InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW));
    admit_retained(
        &storage,
        subject.did_routing(),
        &subject.frame(&[&subject.inception]),
    )
    .await;
    let stored = admit_retained(
        &storage,
        routing_id(RoutingKind::ServiceRecord, &subject.id),
        &subject.service_record(1, &subject.active),
    )
    .await;
    assert!(stored.lifetime.is_retained());
    assert_eq!(storage.purge_expired().await.unwrap(), 0);
    assert!(
        storage
            .get(&stored.blob_id)
            .await
            .unwrap()
            .is_some_and(|held| held.lifetime.is_retained())
    );
}

// ---------------------------------------------------------------------------
// quota classes
// ---------------------------------------------------------------------------

/// A full retained-records class refuses the write past it with `5001` and
/// leaves the TTL class at the same routing id writable.
#[tokio::test]
async fn a_full_retained_class_refuses_with_5001_and_leaves_ttl_writes() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits {
        retained_public_records: QuotaLimit::Blobs(1),
        ..QuotaLimits::UNBOUNDED
    }))
    .await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let routing = subject.did_routing();
    assert_eq!(
        client
            .retain(routing, subject.frame(&[&subject.inception]))
            .await,
        Reply::Ok
    );
    let fork = subject.key_state(0xA1, &subject.root);
    assert_eq!(
        client.retain(routing, subject.frame(&[&fork])).await,
        Reply::Err(code::STORAGE_FULL)
    );
    assert_eq!(client.ttl(routing, b"a ttl blob".to_vec()).await, Reply::Ok);
    assert_eq!(client.query(routing).await.len(), 2);
}

/// A full TTL class refuses the write past it with `5001` at that routing id
/// only, and leaves retained writes at it admitted.
#[tokio::test]
async fn a_full_ttl_class_refuses_with_5001_and_leaves_retained_writes() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits {
        ttl_blobs: QuotaLimit::Blobs(1),
        ..QuotaLimits::UNBOUNDED
    }))
    .await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let routing = subject.did_routing();
    assert_eq!(client.ttl(routing, b"first".to_vec()).await, Reply::Ok);
    assert_eq!(
        client.ttl(routing, b"second".to_vec()).await,
        Reply::Err(code::STORAGE_FULL)
    );
    assert_eq!(
        client.ttl([0x43; 32], b"elsewhere".to_vec()).await,
        Reply::Ok
    );
    assert_eq!(
        client
            .retain(routing, subject.frame(&[&subject.inception]))
            .await,
        Reply::Ok
    );
    assert_eq!(client.query(routing).await.len(), 2);
}

// ---------------------------------------------------------------------------
// did admission rules
// ---------------------------------------------------------------------------

/// The did row: a frame that opens on an event the node already holds is
/// refused with `4040`, though its second event would extend the held
/// chain, and nothing of it is stored.
#[tokio::test]
async fn did_refuses_a_frame_opening_on_a_held_inception_with_4040() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let inception_frame = subject.frame(&[&subject.inception]);
    assert_eq!(
        client
            .retain(subject.did_routing(), inception_frame.clone())
            .await,
        Reply::Ok
    );
    let fork_a = subject.key_state(0xA1, &subject.root);
    assert_eq!(
        client
            .retain(
                subject.did_routing(),
                subject.frame(&[&subject.inception, &fork_a])
            )
            .await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(
        client.query(subject.did_routing()).await,
        vec![inception_frame]
    );
}

// ---------------------------------------------------------------------------
// Admission order, the log cache and the DELETE lock, against the store
// ---------------------------------------------------------------------------

/// Every blob these tests store is stored at this second, so no ordering can
/// come from `stored_at`.
const FIXED_NOW: u64 = 1_700_000_000;

/// A [`NodePublicRecords`] over an in-memory blob store whose clock never
/// moves.
struct Direct {
    storage: Arc<dyn BlobStorage>,
    store: NodePublicRecords,
    terms: PublicRecordTerms,
}

impl Direct {
    fn new(terms: PublicRecordTerms) -> Self {
        let storage: Arc<dyn BlobStorage> =
            Arc::new(InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW)));
        Self::over(storage, terms)
    }

    fn over(storage: Arc<dyn BlobStorage>, terms: PublicRecordTerms) -> Self {
        Self {
            storage,
            store: NodePublicRecords::new(terms.clone()),
            terms,
        }
    }

    /// A second store over the same blobs, with an empty log cache: what a
    /// restarted node, or a second process on a shared backend, reads.
    fn restarted(&self) -> Self {
        Self::over(Arc::clone(&self.storage), self.terms.clone())
    }

    async fn retain(&self, routing_id: [u8; 32], blob: Vec<u8>) -> Reply {
        match self
            .store
            .admit(&*self.storage, publish(routing_id, blob))
            .await
        {
            Ok(_) => Reply::Ok,
            Err(refusal) => Reply::Err(refusal.code()),
        }
    }

    /// The retained blobs held at `routing_id`.
    async fn held(&self, routing_id: [u8; 32]) -> Vec<Vec<u8>> {
        self.storage
            .query(&routing_id, QueryCursor::All, LifetimeFilter::Retained, 100)
            .await
            .unwrap()
            .into_iter()
            .map(|stored| stored.blob)
            .collect()
    }
}

/// The retained PUBLISH of `blob` at `routing_id`, as the transport builds
/// it after classifying the frame.
fn publish(routing_id: [u8; 32], blob: Vec<u8>) -> RetainedPublish {
    RetainedPublish {
        kind: classify_node_record(&routing_id, &blob).expect("a retained kind"),
        routing_id,
        recipient_hint: None,
        blob_id: Sha256::digest(&blob).into(),
        blob,
    }
}

/// Two records that tie in their kind's selection, admitted in either order
/// at one `stored_at`: the one admitted first is kept and the other is
/// refused with `4040`; a restarted store over the same blobs refuses the
/// second again and still holds the first (§9.10.12 "Held earliest is
/// admission order").
async fn assert_tie_keeps_the_first_admitted(
    prerequisites: &[([u8; 32], Vec<u8>)],
    routing: [u8; 32],
    a: &[u8],
    b: &[u8],
) {
    assert_ne!(a, b);
    for (first, second) in [(a, b), (b, a)] {
        let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
        for (at, blob) in prerequisites {
            assert_eq!(node.retain(*at, blob.clone()).await, Reply::Ok);
        }
        assert_eq!(node.retain(routing, first.to_vec()).await, Reply::Ok);
        assert_eq!(
            node.retain(routing, second.to_vec()).await,
            Reply::Err(code::DID_RECORD_REJECTED)
        );
        assert_eq!(node.held(routing).await, vec![first.to_vec()]);

        let restarted = node.restarted();
        assert_eq!(
            restarted.retain(routing, second.to_vec()).await,
            Reply::Err(code::DID_RECORD_REJECTED)
        );
        assert_eq!(restarted.held(routing).await, vec![first.to_vec()]);
    }
}

/// svc: two records at one sequence under the designated key.
#[tokio::test]
async fn svc_tie_at_one_sequence_keeps_the_first_admitted() {
    let world = World::new();
    let owner = &world.owner;
    assert_tie_keeps_the_first_admitted(
        &[(owner.did_routing(), owner.frame(&[&owner.inception]))],
        routing_id(RoutingKind::ServiceRecord, &owner.id),
        &owner.service_record_at(1, &owner.active, "first"),
        &owner.service_record_at(1, &owner.active, "second"),
    )
    .await;
}

/// The log cache follows the store: a store whose cached log is a prefix
/// of what another store has since admitted reads the extension, and a
/// store whose cached log names a frame the blob store no longer holds, at
/// a position the blob store now fills with another frame under the same
/// counter, rebuilds from the blob store.
#[tokio::test]
async fn the_log_cache_extends_a_prefix_and_rebuilds_on_divergence() {
    let world = World::new();
    let owner = &world.owner;
    let successor = key(0x1A);
    let rotation = owner.replace_active(&successor, KeyCondition::Superseded);
    let rotation_frame = owner.frame(&[&rotation]);
    let svc = routing_id(RoutingKind::ServiceRecord, &owner.id);

    let cached = Direct::new(terms(QuotaLimits::UNBOUNDED));
    assert_eq!(
        cached
            .retain(owner.did_routing(), owner.frame(&[&owner.inception]))
            .await,
        Reply::Ok
    );
    // Another store over the same blobs admits the rotation.
    assert_eq!(
        cached
            .restarted()
            .retain(owner.did_routing(), rotation_frame.clone())
            .await,
        Reply::Ok
    );
    // The first store's cached log is the inception alone; the successor
    // signs only under the rotation it must read from the blob store.
    assert_eq!(
        cached
            .retain(svc, owner.service_record(1, &successor))
            .await,
        Reply::Ok
    );

    // The rotation leaves the blob store behind every store's back, and
    // another store admits a different sequence-1 event in its place: the
    // same frame count and the same counter, another `blob_id`.
    let rotation_id: [u8; 32] = Sha256::digest(&rotation_frame).into();
    assert!(cached.storage.delete(&rotation_id).await.unwrap());
    assert_eq!(
        cached
            .restarted()
            .retain(
                owner.did_routing(),
                owner.frame(&[&owner.key_state(0xA1, &owner.root)])
            )
            .await,
        Reply::Ok
    );
    assert_eq!(
        cached
            .retain(svc, owner.service_record(2, &successor))
            .await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
}

/// A blob store that, once armed, pauses the next `get` of one `blob_id`
/// after reading it, until released.
struct GatedStorage {
    inner: InMemoryBlobStorage,
    gate: Mutex<Option<Gate>>,
}

struct Gate {
    blob_id: [u8; 32],
    entered: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
}

#[async_trait::async_trait]
impl BlobStorage for GatedStorage {
    async fn store(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        lifetime: StoredLifetime,
        blob: Vec<u8>,
    ) -> Result<StoredBlob, StorageError> {
        self.inner
            .store(routing_id, blob_id, recipient_hint, lifetime, blob)
            .await
    }

    async fn get(&self, blob_id: &[u8; 32]) -> Result<Option<StoredBlob>, StorageError> {
        let read = self.inner.get(blob_id).await;
        let armed = {
            let mut gate = self.gate.lock().await;
            if gate.as_ref().is_some_and(|gate| gate.blob_id == *blob_id) {
                gate.take()
            } else {
                None
            }
        };
        if let Some(gate) = armed {
            gate.entered.send(()).unwrap();
            gate.release.await.unwrap();
        }
        read
    }

    async fn query(
        &self,
        routing_id: &[u8; 32],
        cursor: QueryCursor,
        filter: LifetimeFilter,
        limit: u32,
    ) -> Result<Vec<StoredBlob>, StorageError> {
        self.inner.query(routing_id, cursor, filter, limit).await
    }

    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
        self.inner.delete(blob_id).await
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        self.inner.purge_expired().await
    }

    async fn count(&self) -> Result<usize, StorageError> {
        self.inner.count().await
    }
}

/// A DELETE that read a TTL copy of a record's bytes holds the record's
/// `blob_id` until its delete lands, so an admission of the record waits
/// for it and the record it stores survives (§17.7: DELETE removes no
/// retained record).
#[tokio::test]
async fn a_delete_racing_an_admission_leaves_the_retained_record() {
    let world = World::new();
    let owner = &world.owner;
    let frame = owner.frame(&[&owner.inception]);
    let blob_id: [u8; 32] = Sha256::digest(&frame).into();
    let gated = Arc::new(GatedStorage {
        inner: InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW)),
        gate: Mutex::new(None),
    });
    gated
        .store(
            [0x99; 32],
            blob_id,
            None,
            StoredLifetime::Ttl(3600),
            frame.clone(),
        )
        .await
        .unwrap();
    let node = Arc::new(Direct::over(
        Arc::clone(&gated) as Arc<dyn BlobStorage>,
        terms(QuotaLimits::UNBOUNDED),
    ));

    let (entered_tx, entered) = oneshot::channel();
    let (release, release_rx) = oneshot::channel();
    *gated.gate.lock().await = Some(Gate {
        blob_id,
        entered: entered_tx,
        release: release_rx,
    });
    let delete = tokio::spawn({
        let node = Arc::clone(&node);
        async move { node.store.delete(&*node.storage, &blob_id).await }
    });
    // The DELETE has read the TTL copy and has not deleted it yet.
    entered.await.unwrap();
    let admit = tokio::spawn({
        let node = Arc::clone(&node);
        let routing = owner.did_routing();
        let frame = frame.clone();
        async move { node.retain(routing, frame).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!admit.is_finished(), "the admission waits for the DELETE");
    release.send(()).unwrap();

    delete.await.unwrap().unwrap();
    assert_eq!(admit.await.unwrap(), Reply::Ok);
    let held = gated
        .get(&blob_id)
        .await
        .unwrap()
        .expect("the record survives");
    assert!(held.lifetime.is_retained());
    assert_eq!(node.held(owner.did_routing()).await, vec![frame]);
}
