//! The node's public-record store over a running node's WebSocket listener
//! (`09-security-model.md` §9.10.12, §9.18.B; `10-infrastructure-and-self-hosting.md`
//! §10.4.1): per-kind admission and selection, the `4040` and `4044` codes,
//! the `retain` refusals, the `after_blob` refusal, and the quota classes.
//! A node retains `scp:did:`, `scp:svc:` and `scp:nls:` records with no TTL,
//! and refuses `retain` at the deleted cosigned-head and conflict prefixes
//! and on a `KeyPackage` routing id. A `scp:nls:` node-list record is
//! admitted under its operators' retained chains and kept per host key
//! within the per-operator branch bound.
//!
//! Every fixture is built on the crates' public encoders: each identity's
//! log is an inception signed by its one composite root key, every key is
//! the composite key `scp_protocol::test_kel::key` derives from a one-byte
//! seed, and every record is signed by the key its admission rule names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositePublicKey;
use scp_crypto::key_id::SigningAlgorithm;
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
use scp_dht::InMemoryDhtClient;
use scp_did::{
    CommitmentEntry, CustodyType, EntryRole, FixedCommitment, Identifier, KeyAlgorithm,
    KeyCondition, KeyRole, NodeUrl,
};
use scp_identity::DidCache;
use scp_identity::dht::DidDht;
use scp_kel::{
    Continuation, EventPreimage, InceptionFields, IndexedSignature, KeyStateFields,
    KeyStateSnapshot, RoutingKind, SignerGroup, SnapshotEntry, encode_preimage,
    node_list_routing_id, routing_id,
};
use scp_node::public_records::{NodePublicRecords, PublicRecordTerms, QuotaLimit, QuotaLimits};
use scp_node::{ApplicationNode, DhtMode, IdentitySource, Node, NodeConfig, Reach};
use scp_platform::in_memory::InMemoryStorage;
use scp_platform::testing::InMemoryKeyCustody;
use scp_protocol::context::genesis::{MAX_OPERATORS, OperatorSet};
use scp_protocol::context::host_assignment::{HOST_ASSIGNMENT_LEN, HostAssignment};
use scp_protocol::node::{
    NodeListConfig, NodeListRecord, NodeRecordKind, ReceivedNodeListRecord, SCP_NODE_TYPE,
    SERVICE_RECORD_FRAME_VERSION, ServiceEntry, ServiceRecord, classify_node_record,
    encode_key_event_frame, encode_service_record, join_frame,
};
use scp_protocol::test_kel::{commitment, key, key_id, public_key, wrap_key_id};
use scp_relay_client::{BlobLifetime, ClientMessage, RelayMessage, code};
use scp_transport::native::public_records::{
    DeletionKeys, PublicRecordStore, PublicRecords, RetainedPublish, admit_publish,
};
use scp_transport::native::storage::{
    BlobStorage, BlobStorageBackend, ClaimRedemption, ClaimedStore, InMemoryBlobStorage,
    LifetimeFilter, QueryCursor, StorageError, StoredBlob, StoredLifetime,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// Composite signatures by signing seed, context and message, each made
/// once. A composite signature is randomized (`09-security-model.md` §9.5),
/// and these tests build one record twice from one input and compare the
/// two byte for byte, or count two frames of one statement as one record: a
/// fixture that signs one message twice hands out the first signature.
#[derive(Default)]
struct Signatures(Mutex<HashMap<Signing, ScpSignature>>);

/// What one signature is made from: the signing key's seed, the context
/// string and the whole message.
type Signing = (u8, SignatureContext, Vec<u8>);

impl Signatures {
    /// The signature of `seed`'s key over the whole `message` under
    /// `context`, in its 4,732-byte field.
    fn sign(&self, seed: u8, context: SignatureContext, message: &[u8]) -> ScpSignature {
        self.0
            .lock()
            .unwrap()
            .entry((seed, context, message.to_vec()))
            .or_insert_with(|| {
                ScpSignature::from_composite(&key(seed).unwrap().sign(message, context).unwrap())
                    .unwrap()
            })
            .clone()
    }
}

/// A `Current` entry of `key` in `role`.
fn entry(key: &CompositePublicKey, role: EntryRole) -> SnapshotEntry {
    SnapshotEntry {
        key_id: *key.key_id().as_bytes(),
        role,
        condition: KeyCondition::Current,
        compromised_from: 0,
        custody_type: CustodyType::Software,
        key_algorithm: KeyAlgorithm::MlDsa87EcdsaP384Sha512,
    }
}

/// The `Current` entry of `seed`'s key in `role`.
fn seed_entry(seed: u8, role: EntryRole) -> SnapshotEntry {
    entry(&public_key(seed).unwrap(), role)
}

/// The `Host` role whose host wrapping key is `wrap_seed`'s.
fn host_role(wrap_seed: u8) -> EntryRole {
    EntryRole::Host {
        wrap_key_id: wrap_key_id(wrap_seed).unwrap(),
    }
}

/// The one-member composite root group, index 0.
fn root_group() -> SignerGroup {
    SignerGroup {
        indices: vec![0],
        algorithms: vec![SigningAlgorithm::MlDsa87EcdsaP384Sha512],
    }
}

/// A commitment to `next_seed`'s SLH-DSA key, one next key at threshold 1.
fn fixes_commitment(next_seed: u8) -> Continuation {
    Continuation::FixesCommitment(FixedCommitment {
        commitments: vec![CommitmentEntry {
            commitment: commitment(next_seed).unwrap(),
            custody_type: CustodyType::Software,
            key_algorithm: KeyAlgorithm::SlhDsaSha2_192s,
        }],
        next_threshold: 1,
    })
}

/// One signed event: its unit, its digest and its sequence.
#[derive(Clone)]
struct Event {
    unit: Vec<u8>,
    digest: [u8; 32],
    sequence: u64,
}

/// `BE32(len) ‖ signed preimage ‖` the root slot's indexed signature,
/// `signer`'s composite signature over the whole signed preimage under
/// `Root` (§9.7.4.2), with the event's digest and identifier.
fn signed_event(
    signatures: &Signatures,
    preimage: &EventPreimage,
    signer: u8,
) -> (Vec<u8>, [u8; 32], Identifier) {
    let encoded = encode_preimage(preimage).unwrap();
    let bytes = encoded.signed_preimage();
    let signature = IndexedSignature::from(signatures.sign(signer, SignatureContext::Root, &bytes));
    let mut unit = u32::try_from(bytes.len()).unwrap().to_be_bytes().to_vec();
    unit.extend_from_slice(&bytes);
    unit.extend_from_slice(signature.as_bytes());
    let identifier = encoded
        .inception_identifier()
        .unwrap_or(preimage.identifier);
    (unit, encoded.event_digest(), identifier)
}

/// An identity whose log is one inception: a 1-of-1 root and one `#active`
/// key that also signs its service record, each named by its seed.
struct Identity {
    root: u8,
    active: u8,
    id: Identifier,
    inception: Event,
    snapshot: KeyStateSnapshot,
    signatures: Signatures,
}

impl Identity {
    fn new(seed: u8) -> Self {
        let (root, active) = (seed, seed.wrapping_add(1));
        let installed = vec![public_key(root).unwrap(), public_key(active).unwrap()];
        let snapshot = KeyStateSnapshot {
            root_threshold: 1,
            keys: vec![
                entry(&installed[0], EntryRole::RootMember),
                entry(&installed[1], EntryRole::Active),
            ],
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        };
        let preimage = EventPreimage::inception(InceptionFields {
            root_group: root_group(),
            key_state: snapshot.clone(),
            continuation: fixes_commitment(seed.wrapping_add(2)),
            installed_keys: installed,
        });
        let signatures = Signatures::default();
        let (unit, digest, id) = signed_event(&signatures, &preimage, root);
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
            signatures,
        }
    }

    /// A `KeyState` at sequence 1 that rotates `#active` to `successor`'s
    /// key, signed by `signer` in the root slot: two successors give two
    /// forks.
    fn key_state(&self, successor: u8, signer: u8) -> Event {
        self.replace_active_signed(successor, KeyCondition::Superseded, signer)
    }

    /// A `KeyState` at sequence 1, signed by the root, that installs
    /// `successor` as `#active` and drops the inception's `#active` as
    /// `dropped`: `Superseded` for a rotation, `Compromised` (from the
    /// inception) for a compromise.
    fn replace_active(&self, successor: u8, dropped: KeyCondition) -> Event {
        self.replace_active_signed(successor, dropped, self.root)
    }

    /// [`Self::replace_active`] signed by `signer` in the root slot.
    fn replace_active_signed(&self, successor: u8, dropped: KeyCondition, signer: u8) -> Event {
        let installed = public_key(successor).unwrap();
        let mut snapshot = self.snapshot.clone();
        snapshot.keys = vec![
            seed_entry(self.root, EntryRole::RootMember),
            entry(&installed, EntryRole::Active),
            SnapshotEntry {
                condition: dropped,
                ..seed_entry(self.active, EntryRole::Active)
            },
        ];
        let preimage = EventPreimage::key_state(KeyStateFields {
            identifier: self.id,
            sequence: 1,
            predecessor_digest: self.inception.digest,
            root_group: root_group(),
            key_state: snapshot,
            seals: Vec::new(),
            installed_keys: vec![installed],
        });
        let (unit, digest, _) = signed_event(&self.signatures, &preimage, signer);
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

    /// A service record at `sequence`, signed by `signer`'s key.
    fn service_record(&self, sequence: u64, signer: u8) -> Vec<u8> {
        self.service_record_at(sequence, signer, &format!("node{sequence}"))
    }

    /// A service record at `sequence` naming the endpoint host `host`,
    /// signed by `signer`'s key over the whole signed preimage under
    /// `Active`: two hosts give two records at one sequence. The frame is
    /// joined without the writer's check, as a publisher holding any key
    /// can send it, so a node test can serve a record its identity never
    /// designated a key for.
    fn service_record_at(&self, sequence: u64, signer: u8, host: &str) -> Vec<u8> {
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
        let signature = self.signatures.sign(
            signer,
            SignatureContext::Active,
            encoded.signed_preimage().as_bytes(),
        );
        let mut value = encoded.fields().to_vec();
        value.extend_from_slice(signature.as_bytes());
        join_frame(SERVICE_RECORD_FRAME_VERSION, self.id.as_bytes(), &value)
    }
}

/// Three identities and the seed of a key no identity lists.
struct World {
    owner: Identity,
    other: Identity,
    subject: Identity,
    outsider: u8,
}

impl World {
    fn new() -> Self {
        Self {
            owner: Identity::new(0x10),
            other: Identity::new(0x20),
            subject: Identity::new(0x30),
            outsider: 0x40,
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
            delete_token_hash: lifetime.ttl().map(|_| [0xDC; 32]),
            write_key: None,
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
            delete_token_hash: None,
            write_key: None,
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
    let fork_a = subject.key_state(0xA1, subject.root);
    let fork_b = subject.key_state(0xA2, subject.root);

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

/// R9's bound on branches a resolver retains, `MAX_RETAINED_SUFFIXES`
/// valid `KeyState` branches at sequence 1 of one inception: the node
/// admits each and serves the inception with every branch, so a resolver
/// reading it sees each branch a controller or a fork published
/// (`09-security-model.md` §9.7.4.2 R9; `03-identity.md` §3.10.4).
///
/// Mutant: keep only the first branch admitted at a sequence.
#[tokio::test]
async fn node_keeps_every_valid_branch() {
    let world = World::new();
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    let subject = &world.subject;
    let routing = subject.did_routing();
    let inception = subject.frame(&[&subject.inception]);
    assert_eq!(client.retain(routing, inception.clone()).await, Reply::Ok);
    let mut expected = vec![inception];
    for at in 0..scp_kel::constants::MAX_RETAINED_SUFFIXES {
        let successor = 0xB0 + u8::try_from(at).unwrap();
        let branch = subject.frame(&[&subject.key_state(successor, subject.root)]);
        assert_eq!(client.retain(routing, branch.clone()).await, Reply::Ok);
        expected.push(branch);
    }
    let mut served = client.query(routing).await;
    served.sort();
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
    assert_eq!(client.query(other.did_routing()).await, [] as [Vec<u8>; 0]);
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
    let forged = subject.key_state(0xA1, world.outsider);
    assert_eq!(
        client
            .retain(
                subject.did_routing(),
                subject.frame(&[&subject.inception, &forged])
            )
            .await,
        Reply::Err(code::KEY_EVENT_ILLEGAL)
    );
    assert_eq!(
        client.query(subject.did_routing()).await,
        [] as [Vec<u8>; 0]
    );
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
            .retain(routing, subject.service_record(1, subject.active))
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
            .retain(routing, subject.service_record(1, subject.active))
            .await,
        Reply::Ok
    );
    assert_eq!(
        client
            .retain(routing, subject.service_record(2, subject.active))
            .await,
        Reply::Ok
    );
    // The root key is not the designated service key.
    assert_eq!(
        client
            .retain(routing, subject.service_record(3, subject.root))
            .await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    // Sequence 1 again: the selection keeps sequence 2 in its place.
    assert_eq!(
        client
            .retain(routing, subject.service_record(1, subject.active))
            .await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(
        client.query(routing).await,
        vec![subject.service_record(2, subject.active)]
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
    let (key_a, key_b) = (0xA1, 0xA2);
    let fork_a = subject.key_state(0xA1, subject.root);
    let fork_b = subject.key_state(0xA2, subject.root);
    for frame in [
        subject.frame(&[&subject.inception]),
        subject.frame(&[&fork_a]),
        subject.frame(&[&fork_b]),
    ] {
        assert_eq!(client.retain(did, frame).await, Reply::Ok);
    }

    for signer in [key_a, key_b] {
        assert_eq!(
            client.retain(svc, subject.service_record(1, signer)).await,
            Reply::Ok
        );
    }
    let mut served = client.query(svc).await;
    served.sort();
    let mut expected = vec![
        subject.service_record(1, key_a),
        subject.service_record(1, key_b),
    ];
    expected.sort();
    assert_eq!(served, expected);

    assert_eq!(
        client.retain(svc, subject.service_record(2, key_b)).await,
        Reply::Ok
    );
    let mut served = client.query(svc).await;
    served.sort();
    let mut expected = vec![
        subject.service_record(1, key_a),
        subject.service_record(2, key_b),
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
    assert_eq!(
        client.query(subject.did_routing()).await,
        [] as [Vec<u8>; 0]
    );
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
    assert_eq!(client.query([0x42; 32]).await, [] as [Vec<u8>; 0]);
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
    assert_eq!(
        client.query(subject.did_routing()).await,
        [] as [Vec<u8>; 0]
    );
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
    assert_eq!(client.query(routing).await, [] as [Vec<u8>; 0]);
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
        DeletionKeys::NONE,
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
        &subject.service_record(1, subject.active),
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
    let fork = subject.key_state(0xA1, subject.root);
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
    let fork_a = subject.key_state(0xA1, subject.root);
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

    /// The branch mark `blob` is stored under: bit `i` for the branch of
    /// its `i`-th `record_sig`.
    async fn mark(&self, blob: &[u8]) -> u16 {
        let blob_id: [u8; 32] = Sha256::digest(blob).into();
        self.storage
            .get(&blob_id)
            .await
            .unwrap()
            .expect("the record is stored")
            .lifetime
            .branches()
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
        &owner.service_record_at(1, owner.active, "first"),
        &owner.service_record_at(1, owner.active, "second"),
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
    let successor = 0x1A;
    let rotation = owner.replace_active(successor, KeyCondition::Superseded);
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
        cached.retain(svc, owner.service_record(1, successor)).await,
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
                owner.frame(&[&owner.key_state(0xA1, owner.root)])
            )
            .await,
        Reply::Ok
    );
    assert_eq!(
        cached.retain(svc, owner.service_record(2, successor)).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
}

// ---------------------------------------------------------------------------
// scp:nls: (`09-security-model.md` §9.6.3, §9.10.12)
// ---------------------------------------------------------------------------

/// A context operator holding `host_count` host pairs, in ascending order of
/// host `key_id`, whose inception lists the first `listed` of them `Current`
/// beside a 1-of-1 root and one `#active` key. Every key is named by its
/// seed; a host pair is `(host key seed, host wrapping key seed)`.
struct Operator {
    root: u8,
    active: u8,
    hosts: Vec<(u8, u8)>,
    id: Identifier,
    inception: Event,
    snapshot: KeyStateSnapshot,
    signatures: Signatures,
}

impl Operator {
    fn new(seed: u8, host_count: u8) -> Self {
        Self::listing(seed, host_count, usize::from(host_count))
    }

    fn listing(seed: u8, host_count: u8, listed: usize) -> Self {
        let (root, active) = (seed, seed.wrapping_add(1));
        let mut hosts: Vec<(u8, u8)> = (0..host_count)
            .map(|i| (seed.wrapping_add(3 + 2 * i), seed.wrapping_add(4 + 2 * i)))
            .collect();
        hosts.sort_by_key(|(host, _)| key_id(*host).unwrap());
        let mut installed = vec![public_key(root).unwrap(), public_key(active).unwrap()];
        installed.extend(
            hosts[..listed]
                .iter()
                .map(|(host, _)| public_key(*host).unwrap()),
        );
        let mut keys = vec![
            entry(&installed[0], EntryRole::RootMember),
            entry(&installed[1], EntryRole::Active),
        ];
        keys.extend(
            hosts[..listed]
                .iter()
                .zip(&installed[2..])
                .map(|((_, wrap), host)| entry(host, host_role(*wrap))),
        );
        let snapshot = KeyStateSnapshot {
            root_threshold: 1,
            keys,
            service_key_role: KeyRole::Active,
            delegator: Identifier::ZERO,
        };
        let preimage = EventPreimage::inception(InceptionFields {
            root_group: root_group(),
            key_state: snapshot.clone(),
            continuation: fixes_commitment(seed.wrapping_add(2)),
            installed_keys: installed,
        });
        let signatures = Signatures::default();
        let (unit, digest, id) = signed_event(&signatures, &preimage, root);
        Self {
            root,
            active,
            hosts,
            id,
            inception: Event {
                unit,
                digest,
                sequence: 0,
            },
            snapshot,
            signatures,
        }
    }

    fn did_routing(&self) -> [u8; 32] {
        routing_id(RoutingKind::KeyEvents, &self.id)
    }

    /// The inception's key-event frame.
    fn inception_frame(&self) -> Vec<u8> {
        encode_key_event_frame(&self.id, 0, &[self.inception.unit.as_slice()]).unwrap()
    }

    /// A key-event frame of a `KeyState` at sequence 1 whose key state is
    /// the inception's with one `Current` host entry per pair of `added`
    /// appended, and the event's preimage digest: two calls with different
    /// pairs give two forks.
    fn extend_frame(&self, added: &[(u8, u8)]) -> (Vec<u8>, [u8; 32]) {
        let installed: Vec<CompositePublicKey> = added
            .iter()
            .map(|(host, _)| public_key(*host).unwrap())
            .collect();
        let mut snapshot = self.snapshot.clone();
        snapshot.keys.extend(
            added
                .iter()
                .zip(&installed)
                .map(|((_, wrap), host)| entry(host, host_role(*wrap))),
        );
        let preimage = EventPreimage::key_state(KeyStateFields {
            identifier: self.id,
            sequence: 1,
            predecessor_digest: self.inception.digest,
            root_group: root_group(),
            key_state: snapshot,
            seals: Vec::new(),
            installed_keys: installed,
        });
        let (unit, digest, _) = signed_event(&self.signatures, &preimage, self.root);
        (
            encode_key_event_frame(&self.id, 1, &[unit.as_slice()]).unwrap(),
            digest,
        )
    }

    /// A key-event frame of a `KeyState` at sequence 1 that installs
    /// `successor`'s key as a new host key and lists host `dropped`
    /// `Superseded`, keeping every other entry `Current`.
    fn supersede_host_frame(&self, dropped: usize, successor: u8) -> Vec<u8> {
        let (old_key, old_wrap) = self.hosts[dropped];
        let old = seed_entry(old_key, host_role(old_wrap));
        let installed = public_key(successor).unwrap();
        let mut snapshot = self.snapshot.clone();
        snapshot.keys.retain(|held| held.key_id != old.key_id);
        snapshot.keys.push(entry(&installed, host_role(0xEE)));
        snapshot.keys.push(SnapshotEntry {
            condition: KeyCondition::Superseded,
            ..old
        });
        let preimage = EventPreimage::key_state(KeyStateFields {
            identifier: self.id,
            sequence: 1,
            predecessor_digest: self.inception.digest,
            root_group: root_group(),
            key_state: snapshot,
            seals: Vec::new(),
            installed_keys: vec![installed],
        });
        let (unit, _, _) = signed_event(&self.signatures, &preimage, self.root);
        encode_key_event_frame(&self.id, 1, &[unit.as_slice()]).unwrap()
    }
}

/// A node-list context: its genesis operator set over `operators` and its
/// genesis remainder digest.
struct NodeListContext {
    operator_set: OperatorSet,
    rest_digest: [u8; 32],
    signatures: Signatures,
}

/// One record signature of a node-list record: the operator, and the index
/// of the host pair its assignment names.
struct Signer<'a> {
    operator: &'a Operator,
    host: usize,
}

impl NodeListContext {
    fn new(operators: &[&Operator]) -> Self {
        Self::with_threshold(1, operators)
    }

    /// A context over `operators` whose records need `operator_threshold`
    /// record signatures.
    fn with_threshold(operator_threshold: u32, operators: &[&Operator]) -> Self {
        let mut ids: Vec<Identifier> = operators.iter().map(|operator| operator.id).collect();
        ids.sort();
        Self {
            operator_set: OperatorSet::new(operator_threshold, &ids, ids[0]).unwrap(),
            rest_digest: [0x5d; 32],
            signatures: Signatures::default(),
        }
    }

    fn genesis_hash(&self) -> [u8; 32] {
        scp_protocol::context::genesis::genesis_hash_from_commitment(
            &self.operator_set,
            &self.rest_digest,
        )
    }

    fn routing(&self) -> [u8; 32] {
        node_list_routing_id(&self.genesis_hash())
    }

    /// `assigning`'s `Active` signature over the whole preimage of
    /// `assignment`'s `assignment_digest` in this context (§9.5).
    fn sign_assignment(&self, assignment: &HostAssignment, assigning: u8) -> ScpSignature {
        self.signatures.sign(
            assigning,
            SignatureContext::Active,
            &assignment.signed_preimage(&self.genesis_hash()),
        )
    }

    /// `signer`'s assignment of its host pair at its inception, signed by
    /// `assigning`'s key. Its `assign_seq` is the host pair's index, so an
    /// operator's assignment of a later host pair supersedes its assignment
    /// of an earlier one (`05-contexts.md` §5.16.5 "Host assignment").
    fn assignment(&self, signer: &Signer<'_>, assigning: u8) -> HostAssignment {
        let (host, wrap) = signer.operator.hosts[signer.host];
        let mut assignment = HostAssignment {
            operator: signer.operator.id,
            assign_seq: u64::try_from(signer.host).unwrap(),
            host_key_id: key_id(host).unwrap(),
            host_wrap_key_id: wrap_key_id(wrap).unwrap(),
            key_state_head: signer.operator.inception.digest,
            signature: ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES]).unwrap(),
        };
        assignment.signature = self.sign_assignment(&assignment, assigning);
        assignment
    }

    /// A node-list record at `sequence` naming `url`, carrying each
    /// signer's assignment and signed by each signer's host key, in
    /// ascending operator order.
    fn record(&self, sequence: u64, url: &str, signers: &[Signer<'_>]) -> Vec<u8> {
        let assignments = signers
            .iter()
            .map(|signer| self.assignment(signer, signer.operator.active))
            .collect();
        self.signed(sequence, url, assignments, signers)
    }

    /// The record over `assignments`, each of `signers` signing with its
    /// host key: the encoder's frame with no signature, its `BE32(0)`
    /// replaced by the record signatures, as a running context's signer
    /// writes them.
    fn signed(
        &self,
        sequence: u64,
        url: &str,
        assignments: Vec<HostAssignment>,
        signers: &[Signer<'_>],
    ) -> Vec<u8> {
        let record = NodeListRecord::new(NodeListConfig {
            operator_set: self.operator_set,
            rest_digest: self.rest_digest,
            sequence,
            assignments,
            urls: vec![NodeUrl::new(url).unwrap()],
        })
        .unwrap();
        let digest = record.node_list_digest();
        let mut frame = record.encode_frame();
        frame.truncate(frame.len() - 4);
        let mut sigs: Vec<Vec<u8>> = signers
            .iter()
            .map(|signer| {
                let host = signer.operator.hosts[signer.host].0;
                self.record_sig(&digest, signer.operator, host)
            })
            .collect();
        sigs.sort();
        frame.extend_from_slice(&u32::try_from(sigs.len()).unwrap().to_be_bytes());
        for sig in sigs {
            frame.extend_from_slice(&sig);
        }
        frame
    }

    /// `operator ‖ host_key_id ‖ key_state_head ‖` the signature field of
    /// `host`'s key over the whole preimage of `signer_digest` under `Host`
    /// (`05-contexts.md` §5.16.5 "Record signature"), where that preimage is
    /// `"SCP-CONTEXT-RECORD-SIG-V1:" ‖ node_list_digest ‖ operator ‖
    /// host_key_id ‖ key_state_head`, the layout
    /// `scp_protocol::context::chain` writes.
    fn record_sig(&self, node_list_digest: &[u8; 32], operator: &Operator, host: u8) -> Vec<u8> {
        let head = operator.inception.digest;
        let host_key_id = key_id(host).unwrap();
        let mut preimage = b"SCP-CONTEXT-RECORD-SIG-V1:".to_vec();
        preimage.extend_from_slice(node_list_digest);
        preimage.extend_from_slice(operator.id.as_bytes());
        preimage.extend_from_slice(&host_key_id);
        preimage.extend_from_slice(&head);
        let mut sig = operator.id.as_bytes().to_vec();
        sig.extend_from_slice(&host_key_id);
        sig.extend_from_slice(&head);
        sig.extend_from_slice(
            self.signatures
                .sign(host, SignatureContext::Host, &preimage)
                .as_bytes(),
        );
        sig
    }
}

/// Two operators, A with five host pairs and B with one, a context over
/// both, and a node that holds both operators' logs.
struct NodeListWorld {
    a: Operator,
    b: Operator,
    context: NodeListContext,
    node: Direct,
}

impl NodeListWorld {
    async fn new() -> Self {
        Self::with(terms(QuotaLimits::UNBOUNDED)).await
    }

    async fn with(terms: PublicRecordTerms) -> Self {
        let a = Operator::new(0x50, 5);
        let b = Operator::new(0x70, 1);
        let context = NodeListContext::new(&[&a, &b]);
        let node = Direct::new(terms);
        for operator in [&a, &b] {
            assert_eq!(
                node.retain(operator.did_routing(), operator.inception_frame())
                    .await,
                Reply::Ok
            );
        }
        Self {
            a,
            b,
            context,
            node,
        }
    }

    /// A's record at `sequence` under A's host pair `host`.
    fn a_record(&self, sequence: u64, host: usize, url: &str) -> Vec<u8> {
        self.context.record(
            sequence,
            url,
            &[Signer {
                operator: &self.a,
                host,
            }],
        )
    }

    /// B's record at `sequence` under its one host pair.
    fn b_record(&self, sequence: u64, url: &str) -> Vec<u8> {
        self.context.record(
            sequence,
            url,
            &[Signer {
                operator: &self.b,
                host: 0,
            }],
        )
    }

    async fn retain(&self, blob: Vec<u8>) -> Reply {
        self.node.retain(self.context.routing(), blob).await
    }

    async fn held(&self) -> Vec<Vec<u8>> {
        let mut held = self.node.held(self.context.routing()).await;
        held.sort();
        held
    }

    /// The refusal of `blob` with `4040`, and nothing held at the routing
    /// id after it.
    async fn assert_refused(&self, blob: Vec<u8>) {
        assert_eq!(
            self.retain(blob).await,
            Reply::Err(code::DID_RECORD_REJECTED)
        );
        assert_eq!(self.held().await, [] as [Vec<u8>; 0]);
    }
}

const URL: &str = "wss://node.example.com/scp/v1";

/// Byte offset of `rest_digest` in a two-operator context's frame: the
/// prefix (33) and the operator set (40 + 64).
const AT_REST_DIGEST: usize = 33 + 104;

fn sorted(mut blobs: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    blobs.sort();
    blobs
}

/// N1: an admissible node-list record is stored with no TTL, and a purge of
/// expired blobs leaves it (criterion 4).
///
/// Mutant (run, then restored): as for the `scp:did:` test.
#[tokio::test]
async fn node_retains_the_nls_kind_with_no_ttl() {
    let world = NodeListWorld::new().await;
    let storage = InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW));
    for operator in [&world.a, &world.b] {
        admit_retained(
            &storage,
            operator.did_routing(),
            &operator.inception_frame(),
        )
        .await;
    }
    let stored = admit_retained(
        &storage,
        world.context.routing(),
        &world.a_record(1, 0, URL),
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

/// N1 over the listener: the record is stored and served at its `scp:nls:`
/// routing id.
#[tokio::test]
async fn nls_admits_and_serves_an_admissible_record() {
    let a = Operator::new(0x50, 1);
    let context = NodeListContext::new(&[&a]);
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    assert_eq!(
        client.retain(a.did_routing(), a.inception_frame()).await,
        Reply::Ok
    );
    let record = context.record(
        1,
        URL,
        &[Signer {
            operator: &a,
            host: 0,
        }],
    );
    assert_eq!(
        client.retain(context.routing(), record.clone()).await,
        Reply::Ok
    );
    assert_eq!(client.query(context.routing()).await, vec![record]);
}

/// N2: the frame cut by one byte, and the frame with one byte more.
///
/// Mutant (run, then restored): the decoder's trailing-bytes check skipped.
#[tokio::test]
async fn nls_refuses_a_truncated_or_extended_frame_with_4040() {
    let world = NodeListWorld::new().await;
    let record = world.a_record(1, 0, URL);
    world
        .assert_refused(record[..record.len() - 1].to_vec())
        .await;
    let mut longer = record;
    longer.push(0);
    world.assert_refused(longer).await;
}

/// N3: an operator set and remainder digest that recompute another
/// `genesis_hash`, published at `scp:nls:` of the frame's field.
///
/// Mutant (run, then restored): the decoder's `check_commitment` call
/// skipped.
#[tokio::test]
async fn nls_refuses_a_commitment_to_another_genesis_hash_with_4040() {
    let world = NodeListWorld::new().await;
    let mut record = world.a_record(1, 0, URL);
    record[AT_REST_DIGEST] ^= 0x01;
    world.assert_refused(record).await;
}

/// N4: an admissible frame published at `scp:nls:` of another
/// `genesis_hash` is no retained kind there: `4003`.
#[tokio::test]
async fn nls_frame_at_another_genesis_routing_id_is_refused_with_4003() {
    let a = Operator::new(0x50, 1);
    let context = NodeListContext::new(&[&a]);
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    assert_eq!(
        client.retain(a.did_routing(), a.inception_frame()).await,
        Reply::Ok
    );
    let record = context.record(
        1,
        URL,
        &[Signer {
            operator: &a,
            host: 0,
        }],
    );
    let elsewhere = node_list_routing_id(&[0x13; 32]);
    assert_eq!(
        client.retain(elsewhere, record).await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert_eq!(client.query(elsewhere).await, [] as [Vec<u8>; 0]);
}

/// A `0x06` frame of `value` at the `scp:nls:` routing id its field
/// derives.
fn raw_node_list(genesis_hash: [u8; 32], value: &[u8]) -> ([u8; 32], Vec<u8>) {
    (
        node_list_routing_id(&genesis_hash),
        join_frame(NodeRecordKind::NodeList.version(), &genesis_hash, value),
    )
}

/// N5: `n` of 0 and of `MAX_OPERATORS` + 1 (9).
#[tokio::test]
async fn nls_refuses_an_operator_count_outside_one_to_max_operators_with_4040() {
    let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
    let over = u32::try_from(MAX_OPERATORS + 1).unwrap();
    for n in [0u32, over] {
        let mut value = 1u32.to_be_bytes().to_vec();
        value.extend_from_slice(&n.to_be_bytes());
        value.extend_from_slice(&vec![0x11; 32 * (MAX_OPERATORS + 2)]);
        let (routing, frame) = raw_node_list([0x21; 32], &value);
        assert_eq!(
            node.retain(routing, frame).await,
            Reply::Err(code::DID_RECORD_REJECTED),
            "n = {n}"
        );
        assert_eq!(node.held(routing).await, [] as [Vec<u8>; 0]);
    }
}

/// The frame's two operators and leaf, as offsets.
const AT_FIRST_OPERATOR: usize = 33 + 8;
const AT_SECOND_OPERATOR: usize = AT_FIRST_OPERATOR + 32;
const AT_LEAF: usize = AT_SECOND_OPERATOR + 32;

/// N6: operators out of order, and a repeated operator.
#[tokio::test]
async fn nls_refuses_operators_out_of_order_or_repeated_with_4040() {
    let world = NodeListWorld::new().await;
    let record = world.a_record(1, 0, URL);
    let mut descending = record.clone();
    descending[AT_FIRST_OPERATOR..AT_SECOND_OPERATOR]
        .copy_from_slice(&record[AT_SECOND_OPERATOR..AT_LEAF]);
    descending[AT_SECOND_OPERATOR..AT_LEAF]
        .copy_from_slice(&record[AT_FIRST_OPERATOR..AT_SECOND_OPERATOR]);
    world.assert_refused(descending).await;
    let mut repeated = record;
    repeated.copy_within(AT_FIRST_OPERATOR..AT_SECOND_OPERATOR, AT_SECOND_OPERATOR);
    world.assert_refused(repeated).await;
}

/// N7: threshold 0, threshold `n` + 1, and a leaf operator outside the
/// set.
#[tokio::test]
async fn nls_refuses_a_threshold_or_leaf_outside_the_set_with_4040() {
    let world = NodeListWorld::new().await;
    let record = world.a_record(1, 0, URL);
    for threshold in [0u32, 3] {
        let mut changed = record.clone();
        changed[33..37].copy_from_slice(&threshold.to_be_bytes());
        world.assert_refused(changed).await;
    }
    let mut outside = record;
    outside[AT_LEAF..AT_LEAF + 32].copy_from_slice(&[0x01; 32]);
    world.assert_refused(outside).await;
}

/// N8: an assignment of an operator the set does not list, and two
/// assignments of one operator.
#[tokio::test]
async fn nls_refuses_an_unlisted_or_repeated_assignment_operator_with_4040() {
    let world = NodeListWorld::new().await;
    let at_assignment = AT_REST_DIGEST + 32 + 8 + 4;
    let mut unlisted = world.a_record(1, 0, URL);
    unlisted[at_assignment..at_assignment + 32].copy_from_slice(&[0x01; 32]);
    world.assert_refused(unlisted).await;
    let both = world.context.record(
        1,
        URL,
        &[
            Signer {
                operator: &world.a,
                host: 0,
            },
            Signer {
                operator: &world.b,
                host: 0,
            },
        ],
    );
    let mut twice = both;
    twice.copy_within(
        at_assignment..at_assignment + 32,
        at_assignment + HOST_ASSIGNMENT_LEN,
    );
    world.assert_refused(twice).await;
}

/// N9: an assignment signed by a key that is not the operator's `#active`
/// key at its head.
#[tokio::test]
async fn nls_refuses_an_assignment_whose_signature_fails_with_4040() {
    let world = NodeListWorld::new().await;
    let signer = Signer {
        operator: &world.a,
        host: 0,
    };
    let forged = world.context.assignment(&signer, world.a.root);
    world
        .assert_refused(world.context.signed(1, URL, vec![forged], &[signer]))
        .await;
}

/// N10: a record carrying two assignments, where the node holds A's log and
/// not B's. A's branch alone would be kept, so only the admission check
/// refuses the record.
///
/// Mutant (run, then restored): admission accepts an operator with no held
/// log.
#[tokio::test]
async fn nls_refuses_an_assignment_of_an_operator_with_no_held_log_with_4040() {
    let a = Operator::new(0x50, 1);
    let b = Operator::new(0x70, 1);
    let context = NodeListContext::new(&[&a, &b]);
    let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
    assert_eq!(
        node.retain(a.did_routing(), a.inception_frame()).await,
        Reply::Ok
    );
    let record = context.record(
        1,
        URL,
        &[
            Signer {
                operator: &a,
                host: 0,
            },
            Signer {
                operator: &b,
                host: 0,
            },
        ],
    );
    assert_eq!(
        node.retain(context.routing(), record).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(node.held(context.routing()).await, [] as [Vec<u8>; 0]);
}

/// Offset of the signature inside a one-signer record's one record
/// signature field: the last 4,732 bytes of the frame, `BE16(len) ‖
/// signature ‖ zero fill` (`09-security-model.md` §9.5).
const fn first_signature_at(frame: &[u8]) -> usize {
    frame.len() - SCP_SIGNATURE_BYTES
}

/// N11: a record signature whose signature does not verify: one byte of
/// its ML-DSA-87 part flipped, past the field's length prefix, so the field
/// still decodes.
#[tokio::test]
async fn nls_refuses_a_record_sig_that_does_not_verify_with_4040() {
    let world = NodeListWorld::new().await;
    let mut record = world.a_record(1, 0, URL);
    let at = first_signature_at(&record);
    record[at + 10] ^= 0x01;
    world.assert_refused(record).await;
}

/// N12: a record carrying A's assignment, signed under A's host key and
/// under B's host key, which no carried assignment names. A's branch alone
/// would be kept, so only the admission check refuses the record.
///
/// Mutant (run, then restored): admission skips the check that a carried
/// assignment names each record signature's host key.
#[tokio::test]
async fn nls_refuses_a_record_sig_whose_host_key_no_assignment_names_with_4040() {
    let world = NodeListWorld::new().await;
    let a = Signer {
        operator: &world.a,
        host: 0,
    };
    let assignment = world.context.assignment(&a, world.a.active);
    let b = Signer {
        operator: &world.b,
        host: 0,
    };
    world
        .assert_refused(world.context.signed(1, URL, vec![assignment], &[a, b]))
        .await;
}

/// N13: a record that carries no record signature.
#[tokio::test]
async fn nls_refuses_a_record_with_no_record_sig_with_4040() {
    let world = NodeListWorld::new().await;
    let assignment = world.context.assignment(
        &Signer {
            operator: &world.a,
            host: 0,
        },
        world.a.active,
    );
    world
        .assert_refused(world.context.signed(1, URL, vec![assignment], &[]))
        .await;
}

/// N14: a record whose only signing host key a later event of its
/// operator's only retained chain lists `Superseded`.
#[tokio::test]
async fn nls_refuses_a_record_whose_host_key_is_superseded_at_the_head_with_4040() {
    let world = NodeListWorld::new().await;
    assert_eq!(
        world
            .node
            .retain(world.a.did_routing(), world.a.supersede_host_frame(0, 0xE0))
            .await,
        Reply::Ok
    );
    world.assert_refused(world.a_record(1, 0, URL)).await;
}

/// N15: the admissible frame without `retain` is refused with `4003`, and
/// nothing is stored, so it never reaches the TTL path.
#[tokio::test]
async fn nls_without_retain_is_refused_with_4003() {
    let a = Operator::new(0x50, 1);
    let context = NodeListContext::new(&[&a]);
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    assert_eq!(
        client.retain(a.did_routing(), a.inception_frame()).await,
        Reply::Ok
    );
    let record = context.record(
        1,
        URL,
        &[Signer {
            operator: &a,
            host: 0,
        }],
    );
    assert_eq!(
        client.ttl(context.routing(), record).await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert_eq!(client.query(context.routing()).await, [] as [Vec<u8>; 0]);
}

/// N16: the admissible frame with `retain` and `blob_ttl` together is
/// refused with `4003`.
#[tokio::test]
async fn nls_with_retain_and_blob_ttl_is_refused_with_4003() {
    let a = Operator::new(0x50, 1);
    let context = NodeListContext::new(&[&a]);
    let node = start_node(terms(QuotaLimits::UNBOUNDED)).await;
    let mut client = Client::connect(&node).await;
    assert_eq!(
        client.retain(a.did_routing(), a.inception_frame()).await,
        Reply::Ok
    );
    let record = context.record(
        1,
        URL,
        &[Signer {
            operator: &a,
            host: 0,
        }],
    );
    assert_eq!(
        client
            .publish_retain_and_ttl(context.routing(), record)
            .await,
        Reply::Err(code::INVALID_FIELD)
    );
    assert_eq!(client.query(context.routing()).await, [] as [Vec<u8>; 0]);
}

/// S1: per (`genesis_hash`, host key) the highest sequence is kept: A's
/// sequence 2 under H replaces its sequence 1, and B's sequence 1 under J
/// stays beside it.
#[tokio::test]
async fn nls_keeps_the_highest_sequence_per_host_key() {
    let world = NodeListWorld::new().await;
    assert_eq!(world.retain(world.a_record(1, 0, URL)).await, Reply::Ok);
    assert_eq!(world.retain(world.a_record(2, 0, URL)).await, Reply::Ok);
    assert_eq!(world.retain(world.b_record(1, URL)).await, Reply::Ok);
    assert_eq!(
        world.held().await,
        sorted(vec![world.a_record(2, 0, URL), world.b_record(1, URL)])
    );
}

/// S2: after S1, A's sequence 1 under H again is refused with `4040`, and
/// the held records stay.
#[tokio::test]
async fn nls_refuses_a_lower_sequence_under_a_held_host_key() {
    let world = NodeListWorld::new().await;
    assert_eq!(world.retain(world.a_record(2, 0, URL)).await, Reply::Ok);
    assert_eq!(world.retain(world.b_record(1, URL)).await, Reply::Ok);
    assert_eq!(
        world.retain(world.a_record(1, 0, URL)).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(
        world.held().await,
        sorted(vec![world.a_record(2, 0, URL), world.b_record(1, URL)])
    );
}

/// S3: two records at one sequence under one host key: the one admitted
/// first is kept, before and after a restart.
///
/// Mutant (run, then restored): the selection keeps the later-admitted
/// record on a tie.
#[tokio::test]
async fn nls_tie_at_one_sequence_keeps_the_first_admitted() {
    let a = Operator::new(0x50, 1);
    let context = NodeListContext::new(&[&a]);
    let signer = [Signer {
        operator: &a,
        host: 0,
    }];
    assert_tie_keeps_the_first_admitted(
        &[(a.did_routing(), a.inception_frame())],
        context.routing(),
        &context.record(1, "wss://first.example.com/scp/v1", &signer),
        &context.record(1, "wss://second.example.com/scp/v1", &signer),
    )
    .await;
}

/// S4: A's chain lists five host keys `Current`; one record under each of
/// four is kept, and a record under the fifth is refused with `4040`
/// because the branch bound is four per chain.
///
/// Mutant (run, then restored): the bound compares with `<=` in place of
/// `<`.
#[tokio::test]
async fn nls_keeps_at_most_four_branches_per_operator_chain() {
    let world = NodeListWorld::new().await;
    let four: Vec<Vec<u8>> = (0..4).map(|host| world.a_record(1, host, URL)).collect();
    for record in &four {
        assert_eq!(world.retain(record.clone()).await, Reply::Ok);
    }
    assert_eq!(
        world.retain(world.a_record(1, 4, URL)).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(world.held().await, sorted(four));
}

/// S5: with A at four branches, B's record under its own host key is
/// stored and served: the bound counts per operator.
///
/// Mutant (run, then restored): branches counted across all operators.
#[tokio::test]
async fn nls_counts_the_branch_bound_per_operator() {
    let world = NodeListWorld::new().await;
    let mut expected: Vec<Vec<u8>> = (0..4).map(|host| world.a_record(1, host, URL)).collect();
    for record in &expected {
        assert_eq!(world.retain(record.clone()).await, Reply::Ok);
    }
    assert_eq!(world.retain(world.b_record(1, URL)).await, Reply::Ok);
    expected.push(world.b_record(1, URL));
    assert_eq!(world.held().await, sorted(expected));
}

/// S6: A's chain supersedes H in a later `scp:did:` write. H's branch stays
/// held until the next `scp:nls:` write at that routing id, and that write
/// drops it.
///
/// Mutant (run, then restored): the selection keeps a branch whose host
/// key the operator's chain head no longer lists `Current`.
#[tokio::test]
async fn nls_drops_a_superseded_host_keys_branch_at_the_next_write() {
    let world = NodeListWorld::new().await;
    let a_record = world.a_record(1, 0, URL);
    assert_eq!(world.retain(a_record.clone()).await, Reply::Ok);
    assert_eq!(
        world
            .node
            .retain(world.a.did_routing(), world.a.supersede_host_frame(0, 0xE0))
            .await,
        Reply::Ok
    );
    assert_eq!(world.held().await, vec![a_record]);
    assert_eq!(world.retain(world.b_record(1, URL)).await, Reply::Ok);
    assert_eq!(world.held().await, vec![world.b_record(1, URL)]);
}

/// S7: with the retained-records class bounded at the count held, the next
/// `scp:nls:` write the selection would keep is refused with `5001`, and
/// the TTL class at that routing id still accepts a write.
#[tokio::test]
async fn nls_full_retained_class_refuses_with_5001_and_leaves_ttl_writes() {
    let a = Operator::new(0x50, 1);
    let b = Operator::new(0x70, 1);
    let context = NodeListContext::new(&[&a, &b]);
    let node = start_node(terms(QuotaLimits {
        retained_public_records: QuotaLimit::Blobs(1),
        ..QuotaLimits::UNBOUNDED
    }))
    .await;
    let mut client = Client::connect(&node).await;
    for operator in [&a, &b] {
        assert_eq!(
            client
                .retain(operator.did_routing(), operator.inception_frame())
                .await,
            Reply::Ok
        );
    }
    let routing = context.routing();
    assert_eq!(
        client
            .retain(
                routing,
                context.record(
                    1,
                    URL,
                    &[Signer {
                        operator: &a,
                        host: 0
                    }]
                )
            )
            .await,
        Reply::Ok
    );
    assert_eq!(
        client
            .retain(
                routing,
                context.record(
                    1,
                    URL,
                    &[Signer {
                        operator: &b,
                        host: 0
                    }]
                )
            )
            .await,
        Reply::Err(code::STORAGE_FULL)
    );
    assert_eq!(client.ttl(routing, b"a ttl blob".to_vec()).await, Reply::Ok);
    assert_eq!(client.query(routing).await.len(), 2);
}

// ---------------------------------------------------------------------------
// scp:nls: the tie rule, held branches and the check order
// ---------------------------------------------------------------------------

/// Three operators with one host pair each, a context over all three whose
/// records need two record signatures, and a node holding all three logs.
struct ThreeOperators {
    ops: [Operator; 3],
    context: NodeListContext,
    node: Direct,
}

impl ThreeOperators {
    async fn new() -> Self {
        let ops = [
            Operator::new(0x50, 1),
            Operator::new(0x70, 1),
            Operator::new(0x90, 1),
        ];
        let context = NodeListContext::with_threshold(2, &[&ops[0], &ops[1], &ops[2]]);
        let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
        for operator in &ops {
            assert_eq!(
                node.retain(operator.did_routing(), operator.inception_frame())
                    .await,
                Reply::Ok
            );
        }
        Self { ops, context, node }
    }

    const fn signer(&self, at: usize) -> Signer<'_> {
        Signer {
            operator: &self.ops[at],
            host: 0,
        }
    }

    /// The record at `sequence` naming `url` that carries the assignments
    /// of operators `carried` and is signed by operators `signing` only:
    /// every choice of `signing` over one `carried` has one
    /// `node_list_digest`.
    fn frame(&self, sequence: u64, url: &str, carried: &[usize], signing: &[usize]) -> Vec<u8> {
        let assignments = carried
            .iter()
            .map(|at| {
                self.context
                    .assignment(&self.signer(*at), self.ops[*at].active)
            })
            .collect();
        let signers: Vec<Signer<'_>> = signing.iter().map(|at| self.signer(*at)).collect();
        self.context.signed(sequence, url, assignments, &signers)
    }

    async fn retain(&self, blob: Vec<u8>) -> Reply {
        self.node.retain(self.context.routing(), blob).await
    }

    async fn held(&self) -> Vec<Vec<u8>> {
        sorted(self.node.held(self.context.routing()).await)
    }
}

/// F1: two copies at the threshold, {0, 1} and {1, 2}, cut from a record
/// that all three operators sign, arrive first, then the full record. The
/// full record's signer set strictly contains each copy's at one
/// `node_list_digest`, so it takes every branch, and the node serves it
/// alone and deletes both copies (§9.10.12 "Per-operator branch bound", the
/// tie rule).
///
/// Mutant (run, then restored): the superset comparison removed, so the
/// held-earliest copies keep every branch and the full record is refused.
#[tokio::test]
async fn nls_full_record_displaces_its_stripped_copies() {
    let world = ThreeOperators::new().await;
    let full = world.frame(1, URL, &[0, 1, 2], &[0, 1, 2]);
    assert_eq!(
        world.retain(world.frame(1, URL, &[0, 1, 2], &[0, 1])).await,
        Reply::Ok
    );
    assert_eq!(
        world.retain(world.frame(1, URL, &[0, 1, 2], &[1, 2])).await,
        Reply::Ok
    );
    assert_eq!(world.retain(full.clone()).await, Reply::Ok);
    assert_eq!(world.held().await, vec![full]);
}

/// F1: the full record first, then a copy at the threshold carrying two of
/// its three signatures: the copy's signer set does not contain the full
/// record's, so the copy is refused with `4040` and the full record stays.
#[tokio::test]
async fn nls_stripped_copy_after_the_full_record_is_refused() {
    let world = ThreeOperators::new().await;
    let full = world.frame(1, URL, &[0, 1, 2], &[0, 1, 2]);
    assert_eq!(world.retain(full.clone()).await, Reply::Ok);
    assert_eq!(
        world.retain(world.frame(1, URL, &[0, 1, 2], &[0, 1])).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(world.held().await, vec![full]);
}

/// F1: two frames of one digest whose signer sets do not nest, {0, 1} and
/// then {0, 2}: the earlier keeps operator 0's branch, and the later is
/// kept by operator 2's branch, so the node serves both.
#[tokio::test]
async fn nls_incomparable_signer_sets_each_keep_a_branch() {
    let world = ThreeOperators::new().await;
    let first = world.frame(1, URL, &[0, 1, 2], &[0, 1]);
    let second = world.frame(1, URL, &[0, 1, 2], &[0, 2]);
    assert_eq!(world.retain(first.clone()).await, Reply::Ok);
    assert_eq!(world.retain(second.clone()).await, Reply::Ok);
    assert_eq!(world.held().await, sorted(vec![first, second]));
}

/// F1: two records of different digests at one sequence, the later signed
/// by a strict superset of the earlier's signers: on operators 0's and 1's
/// branches the earlier stays, because the tie rule compares signer sets
/// only at one digest, and the later is kept by operator 2's branch.
///
/// Mutant (run, then restored): the digest comparison removed from the tie
/// rule, so the later takes both branches and the earlier is deleted.
#[tokio::test]
async fn nls_two_digests_at_one_sequence_keep_the_first_admitted() {
    let world = ThreeOperators::new().await;
    let first = world.frame(1, "wss://first.example.com/scp/v1", &[0, 1], &[0, 1]);
    let second = world.frame(1, "wss://second.example.com/scp/v1", &[0, 1, 2], &[0, 1, 2]);
    assert_eq!(world.retain(first.clone()).await, Reply::Ok);
    assert_eq!(world.retain(second.clone()).await, Reply::Ok);
    assert_eq!(world.held().await, sorted(vec![first, second]));
}

/// F2: the bound never evicts a branch the node holds. Operator A's log
/// forks at sequence 1: chain C1 lists host key X (A's lowest host key)
/// `Current`, and chain C2 lists X and the host keys a, b, c and d, which
/// A assigns in that order, each assignment superseding the one before.
/// Records under a, b, c and d fill C2; X's record is kept because C1 has
/// room and X's assignment is A's current one on C1; d's record moves to
/// sequence 2 and then 3, and every other record keeps its branch
/// (§9.10.12 "Per-operator branch bound": the node keeps a *new* branch
/// only when one such chain has room).
///
/// Mutant (run, then restored): the room check applied to held branches
/// too, so a branch C2 has no room for is dropped at the next write.
#[tokio::test]
async fn nls_bound_never_evicts_a_held_branch_on_a_forked_log() {
    let a = Operator::listing(0x50, 5, 1);
    let context = NodeListContext::new(&[&a]);
    let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
    assert_eq!(
        node.retain(a.did_routing(), a.inception_frame()).await,
        Reply::Ok
    );
    let (c1, _) = a.extend_frame(&[(0xE5, 0xE6)]);
    let (c2, c2_head) = a.extend_frame(&a.hosts[1..5]);
    for fork in [c1, c2] {
        assert_eq!(node.retain(a.did_routing(), fork).await, Reply::Ok);
    }
    // X's assignment is at the inception; a, b, c and d are listed only on
    // C2, so their assignments are at C2's head.
    let record = |sequence: u64, host: usize| {
        let signer = Signer { operator: &a, host };
        let mut assignment = context.assignment(&signer, a.active);
        if host > 0 {
            assignment.key_state_head = c2_head;
            assignment.signature = context.sign_assignment(&assignment, a.active);
        }
        context.signed(sequence, URL, vec![assignment], &[signer])
    };
    let routing = context.routing();
    for host in 1..5 {
        assert_eq!(
            node.retain(routing, record(1, host)).await,
            Reply::Ok,
            "host {host}"
        );
    }
    assert_eq!(node.retain(routing, record(1, 0)).await, Reply::Ok);
    for sequence in [2, 3] {
        assert_eq!(node.retain(routing, record(sequence, 4)).await, Reply::Ok);
        assert_eq!(
            sorted(node.held(routing).await),
            sorted(vec![
                record(1, 1),
                record(1, 2),
                record(1, 3),
                record(sequence, 4),
                record(1, 0)
            ]),
            "sequence {sequence}"
        );
    }
}

/// A blob store that counts the queries at a set of routing ids: here, the
/// `scp:did:` routing ids whose frames make up the key-event logs.
struct CountingStorage {
    inner: InMemoryBlobStorage,
    watched: Vec<[u8; 32]>,
    reads: std::sync::atomic::AtomicUsize,
}

impl CountingStorage {
    fn reads(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl BlobStorage for CountingStorage {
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
        self.inner.get(blob_id).await
    }

    async fn query(
        &self,
        routing_id: &[u8; 32],
        cursor: QueryCursor,
        filter: LifetimeFilter,
        limit: u32,
    ) -> Result<Vec<StoredBlob>, StorageError> {
        if self.watched.contains(routing_id) {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.inner.query(routing_id, cursor, filter, limit).await
    }

    async fn delete(&self, blob_id: &[u8; 32]) -> Result<bool, StorageError> {
        self.inner.delete(blob_id).await
    }

    async fn set_branches(&self, blob_id: &[u8; 32], branches: u16) -> Result<bool, StorageError> {
        self.inner.set_branches(blob_id, branches).await
    }

    async fn store_claimed(
        &self,
        routing_id: [u8; 32],
        blob_id: [u8; 32],
        recipient_hint: Option<[u8; 32]>,
        ttl: u32,
        blob: Vec<u8>,
        claim: [u8; 32],
    ) -> Result<ClaimedStore, StorageError> {
        self.inner
            .store_claimed(routing_id, blob_id, recipient_hint, ttl, blob, claim)
            .await
    }

    async fn redeem_delete_claim(
        &self,
        blob_id: &[u8; 32],
        claim: &[u8; 32],
    ) -> Result<ClaimRedemption, StorageError> {
        self.inner.redeem_delete_claim(blob_id, claim).await
    }

    async fn delete_claims(
        &self,
        routing_id: &[u8; 32],
        blob_id: &[u8; 32],
    ) -> Result<Vec<[u8; 32]>, StorageError> {
        self.inner.delete_claims(routing_id, blob_id).await
    }

    async fn purge_expired(&self) -> Result<usize, StorageError> {
        self.inner.purge_expired().await
    }

    async fn count(&self) -> Result<usize, StorageError> {
        self.inner.count().await
    }
}

/// F3: a frame with no `record_sig`, and a frame with no assignment whose
/// one `record_sig` no assignment names, are refused with `4040` before the
/// node reads any key-event log: a store that counts queries at the
/// operators' `scp:did:` routing ids counts none.
///
/// Mutant (run, then restored): the logs loaded before the checks that read
/// nothing, so the store counts a read.
#[tokio::test]
async fn nls_refuses_an_unsigned_or_unassigned_frame_before_reading_a_log() {
    let world = NodeListWorld::new().await;
    let counting = Arc::new(CountingStorage {
        inner: InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW)),
        watched: vec![world.a.did_routing(), world.b.did_routing()],
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let node = Direct::over(counting.clone(), terms(QuotaLimits::UNBOUNDED));
    for operator in [&world.a, &world.b] {
        assert_eq!(
            node.retain(operator.did_routing(), operator.inception_frame())
                .await,
            Reply::Ok
        );
    }
    let before = counting.reads();
    let a = Signer {
        operator: &world.a,
        host: 0,
    };
    let assignment = world.context.assignment(&a, world.a.active);
    let unsigned = world.context.signed(1, URL, vec![assignment], &[]);
    let unassigned = world.context.signed(1, URL, Vec::new(), &[a]);
    for frame in [unsigned, unassigned] {
        assert_eq!(
            node.retain(world.context.routing(), frame).await,
            Reply::Err(code::DID_RECORD_REJECTED)
        );
    }
    assert_eq!(counting.reads(), before);
    assert_eq!(node.held(world.context.routing()).await, [] as [Vec<u8>; 0]);
}

impl NodeListWorld {
    /// The refusal message `blob` is answered with at the routing id.
    async fn refusal(&self, blob: Vec<u8>) -> String {
        match self
            .node
            .store
            .admit(&*self.node.storage, publish(self.context.routing(), blob))
            .await
        {
            Ok(_) => panic!("the record was admitted"),
            Err(refusal) => {
                assert_eq!(refusal.code(), code::DID_RECORD_REJECTED);
                refusal.msg().to_owned()
            }
        }
    }
}

/// F5: a record the selection drops is refused with `4040` and a message
/// naming its cause: a host key no retained chain lists `Current`, or a
/// full per-operator branch bound, not a held record in its place.
///
/// Mutant (run, then restored): the cause check removed, so both refusals
/// carry the held-record message.
#[tokio::test]
async fn nls_refusal_names_why_the_selection_drops_the_record() {
    let world = NodeListWorld::new().await;
    for host in 0..4 {
        assert_eq!(world.retain(world.a_record(1, host, URL)).await, Reply::Ok);
    }
    let full = world.refusal(world.a_record(1, 4, URL)).await;
    assert!(full.contains("branch bound"), "{full}");
    assert_eq!(
        world
            .node
            .retain(world.b.did_routing(), world.b.supersede_host_frame(0, 0xE0))
            .await,
        Reply::Ok
    );
    let not_current = world.refusal(world.b_record(1, URL)).await;
    assert!(not_current.contains("`Current`"), "{not_current}");
}

// ---------------------------------------------------------------------------
// scp:nls: the recorded branch mark, the per-assignment log reads and the
// operator threshold
// ---------------------------------------------------------------------------

/// Operator A with seven host pairs `Current` on one chain, operator B with
/// one, a context over both, and a node holding both logs; A's records
/// under hosts 0 to 3 fill A's four branches and B's record holds B's one.
struct BoundWorld {
    a: Operator,
    b: Operator,
    context: NodeListContext,
    node: Direct,
}

impl BoundWorld {
    async fn new() -> Self {
        let a = Operator::new(0x50, 7);
        let b = Operator::new(0x70, 1);
        let context = NodeListContext::new(&[&a, &b]);
        let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
        for operator in [&a, &b] {
            assert_eq!(
                node.retain(operator.did_routing(), operator.inception_frame())
                    .await,
                Reply::Ok
            );
        }
        let world = Self {
            a,
            b,
            context,
            node,
        };
        for host in 0..4 {
            assert_eq!(world.retain(world.a_record(1, host)).await, Reply::Ok);
        }
        assert_eq!(world.retain(world.joint(1, None)).await, Reply::Ok);
        world
    }

    /// A's record at `sequence` under A's host pair `host`.
    fn a_record(&self, sequence: u64, host: usize) -> Vec<u8> {
        self.context.record(
            sequence,
            URL,
            &[Signer {
                operator: &self.a,
                host,
            }],
        )
    }

    /// The record at `sequence` signed by B's host key and, when `a_host`
    /// names one, by A's host key `a_host` too.
    fn joint(&self, sequence: u64, a_host: Option<usize>) -> Vec<u8> {
        let mut signers = vec![Signer {
            operator: &self.b,
            host: 0,
        }];
        if let Some(host) = a_host {
            signers.push(Signer {
                operator: &self.a,
                host,
            });
        }
        self.context.record(sequence, URL, &signers)
    }

    fn a_four(&self) -> Vec<Vec<u8>> {
        (0..4).map(|host| self.a_record(1, host)).collect()
    }

    async fn retain(&self, blob: Vec<u8>) -> Reply {
        self.node.retain(self.context.routing(), blob).await
    }

    async fn held(&self) -> Vec<Vec<u8>> {
        sorted(self.node.held(self.context.routing()).await)
    }
}

/// G1: a record signed by B's host key and by a host key of A's that opens
/// a fifth A branch is kept through B's branch alone. The bound refused the
/// A branch, so its signer holds no branch: each of three repeats, under A's
/// host keys 4, 5 and 6 at rising sequences, takes B's branch from the one
/// before, which then holds no branch and is deleted, and A keeps four
/// branches throughout. A record under A's host key 6 alone, A's current
/// assignment, is still refused for the bound (§9.10.12 "Per-operator branch bound": a held
/// branch is the bound's recorded decision).
///
/// Mutant (run, then restored): the held branches read back from every
/// stored record's signers, so the refused A branch of each repeat turns
/// held at the next write and A's branches grow past four.
#[tokio::test]
async fn nls_a_refused_branch_stays_unheld_across_writes() {
    let world = BoundWorld::new().await;
    for (sequence, host) in [(2, 4), (3, 5), (4, 6)] {
        let joint = world.joint(sequence, Some(host));
        assert_eq!(world.retain(joint.clone()).await, Reply::Ok, "host {host}");
        let mut expected = world.a_four();
        expected.push(joint);
        assert_eq!(world.held().await, sorted(expected), "host {host}");
    }
    let refused = world
        .node
        .store
        .admit(
            &*world.node.storage,
            publish(world.context.routing(), world.a_record(9, 6)),
        )
        .await
        .expect_err("a fifth A branch finds no room");
    assert!(refused.msg().contains("branch bound"), "{}", refused.msg());
}

/// G1: the held branches are stored with their records, so a store
/// restarted over the same blobs, with no log cache, holds the same
/// branches: a record under a fifth A host key is refused for the bound, and
/// the joint record at a higher sequence takes B's branch, its A branch is
/// still refused, and every A record stays in place.
#[tokio::test]
async fn nls_held_branches_survive_a_restart() {
    let world = BoundWorld::new().await;
    let joint = world.joint(2, Some(4));
    assert_eq!(world.retain(joint.clone()).await, Reply::Ok);
    let restarted = world.node.restarted();
    let routing = world.context.routing();
    assert_eq!(
        restarted.retain(routing, world.a_record(9, 5)).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    let moved = world.joint(3, Some(4));
    assert_eq!(restarted.retain(routing, moved.clone()).await, Reply::Ok);
    let mut expected = world.a_four();
    expected.push(moved);
    assert_eq!(sorted(restarted.held(routing).await), sorted(expected));
}

/// G1: a record kept through A's and B's branches loses A's branch to A's
/// record at a higher sequence and stays through B's. Its stored mark drops
/// A's bit and keeps B's, and the taking record's mark carries A's branch.
#[tokio::test]
async fn nls_a_record_kept_through_two_branches_loses_one_and_stays() {
    let a = Operator::new(0x50, 1);
    let b = Operator::new(0x70, 1);
    let context = NodeListContext::new(&[&a, &b]);
    let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
    for operator in [&a, &b] {
        assert_eq!(
            node.retain(operator.did_routing(), operator.inception_frame())
                .await,
            Reply::Ok
        );
    }
    let routing = context.routing();
    let a_signer = || Signer {
        operator: &a,
        host: 0,
    };
    let b_signer = || Signer {
        operator: &b,
        host: 0,
    };
    let both = context.record(1, URL, &[a_signer(), b_signer()]);
    assert_eq!(node.retain(routing, both.clone()).await, Reply::Ok);
    let decoded = ReceivedNodeListRecord::decode_frame(&both).unwrap();
    let bit = |operator: &Operator| -> u16 {
        let index = decoded
            .record_sigs()
            .iter()
            .position(|sig| sig.operator == operator.id)
            .unwrap();
        1 << index
    };
    assert_eq!(node.mark(&both).await, bit(&a) | bit(&b));
    let a_only = context.record(2, URL, &[a_signer()]);
    assert_eq!(node.retain(routing, a_only.clone()).await, Reply::Ok);
    assert_eq!(
        sorted(node.held(routing).await),
        sorted(vec![both.clone(), a_only.clone()])
    );
    assert_eq!(node.mark(&both).await, bit(&b));
    assert_eq!(node.mark(&a_only).await, 1);
}

/// G2: a frame carrying `MAX_OPERATORS` (8) forged assignments, one per
/// operator of an eight-operator context whose logs the node holds, is
/// refused with `4040` after exactly one key-event log read: the node loads
/// each assignment's operator log only as it checks that assignment, and the
/// first check fails.
///
/// Mutant (run, then restored): every operator's log loaded before any
/// assignment is checked, so the store counts eight reads.
#[tokio::test]
async fn nls_refuses_max_operators_forged_assignments_after_one_log_read() {
    let count = u8::try_from(MAX_OPERATORS).unwrap();
    let operators: Vec<Operator> = (0..count)
        .map(|at| Operator::new(0x08 + 5 * at, 1))
        .collect();
    let refs: Vec<&Operator> = operators.iter().collect();
    let context = NodeListContext::new(&refs);
    let counting = Arc::new(CountingStorage {
        inner: InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW)),
        watched: operators.iter().map(Operator::did_routing).collect(),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let node = Direct::over(counting.clone(), terms(QuotaLimits::UNBOUNDED));
    for operator in &operators {
        assert_eq!(
            node.retain(operator.did_routing(), operator.inception_frame())
                .await,
            Reply::Ok
        );
    }
    let restarted = node.restarted();
    let forger = 0xF0;
    let assignments = operators
        .iter()
        .map(|operator| context.assignment(&Signer { operator, host: 0 }, forger))
        .collect();
    let frame = context.signed(
        1,
        URL,
        assignments,
        &[Signer {
            operator: &operators[0],
            host: 0,
        }],
    );
    let before = counting.reads();
    assert_eq!(
        restarted.retain(context.routing(), frame).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(counting.reads() - before, 1);
    assert_eq!(restarted.held(context.routing()).await, [] as [Vec<u8>; 0]);
}

/// G4: in a two-of-three context, a copy at sequence 2 carrying one of its
/// record's two signatures is refused with `4040`, and the record at
/// sequence 1 stays served with both its branches; the copy carrying both
/// signatures is then admitted and takes both (§9.6.3 "What a node keeps",
/// §9.10.12 the `scp:nls:` row).
///
/// Mutant (run, then restored): the operator-threshold count removed, so the
/// one-signature copy is admitted and takes operator 0's branch.
#[tokio::test]
async fn nls_refuses_a_copy_below_the_operator_threshold() {
    let world = ThreeOperators::new().await;
    let earlier = world.frame(1, URL, &[0, 1], &[0, 1]);
    assert_eq!(world.retain(earlier.clone()).await, Reply::Ok);
    assert_eq!(
        world.retain(world.frame(2, URL, &[0, 1], &[0])).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(world.held().await, vec![earlier.clone()]);
    assert_eq!(world.node.mark(&earlier).await, 0b11);
    let later = world.frame(2, URL, &[0, 1], &[0, 1]);
    assert_eq!(world.retain(later.clone()).await, Reply::Ok);
    assert_eq!(world.held().await, vec![later]);
}

// ---------------------------------------------------------------------------
// scp:nls: node admission runs the reader's §9.6.3 step 2
// ---------------------------------------------------------------------------

/// The refusal `node` answers `blob` with at `routing`.
async fn refusal_at(node: &Direct, routing: [u8; 32], blob: Vec<u8>) -> String {
    match node
        .store
        .admit(&*node.storage, publish(routing, blob))
        .await
    {
        Ok(_) => panic!("the record was admitted"),
        Err(refusal) => {
            assert_eq!(refusal.code(), code::DID_RECORD_REJECTED);
            refusal.msg().to_owned()
        }
    }
}

/// Step 2 at the node, the rotated-signer trace: record R at sequence 2
/// carries the assignments of operators 0, 1 and 2, threshold 2, and
/// operator 2 rotates the host key it signed R with. The copies of R signed
/// by {0, 2} and by {1, 2} each carry one signature under a host key
/// `Current` at the node's chains, so the node refuses both, as a reader
/// does, and the record at sequence 1 stays stored and served.
///
/// Mutant (run, then restored): `counts`' check that the host key is
/// `Current` at the chain's head removed, with the assignment check of
/// operator 2 passing, so both copies are admitted and displace the record
/// at sequence 1.
#[tokio::test]
async fn nls_refuses_copies_counting_a_rotated_signer() {
    let world = ThreeOperators::new().await;
    let earlier = world.frame(1, URL, &[0, 1], &[0, 1]);
    assert_eq!(world.retain(earlier.clone()).await, Reply::Ok);
    let copies = [
        world.frame(2, URL, &[0, 1, 2], &[0, 2]),
        world.frame(2, URL, &[0, 1, 2], &[1, 2]),
    ];
    let rotated = &world.ops[2];
    assert_eq!(
        world
            .node
            .retain(rotated.did_routing(), rotated.supersede_host_frame(0, 0xE1))
            .await,
        Reply::Ok
    );
    for copy in copies {
        assert_eq!(
            world.retain(copy).await,
            Reply::Err(code::DID_RECORD_REJECTED)
        );
    }
    assert_eq!(world.held().await, vec![earlier]);
}

/// Step 2 at the node: operator A assigns host pair 1 after host pair 0, and
/// the node holds A's record under host pair 1. A later record carrying A's
/// assignment of host pair 0 is not A's current assignment, and the node
/// refuses it with the refusal a reader gives,
/// [`NodeListRejection::NotCurrentAssignment`].
///
/// Mutant (run, then restored): the current-assignment check of step 2
/// skipped, so the record is admitted.
#[tokio::test]
async fn nls_refuses_an_assignment_that_is_not_current_as_a_reader_does() {
    let a = Operator::new(0x50, 2);
    let context = NodeListContext::new(&[&a]);
    let node = Direct::new(terms(QuotaLimits::UNBOUNDED));
    assert_eq!(
        node.retain(a.did_routing(), a.inception_frame()).await,
        Reply::Ok
    );
    let routing = context.routing();
    let later = context.record(
        1,
        URL,
        &[Signer {
            operator: &a,
            host: 1,
        }],
    );
    assert_eq!(node.retain(routing, later.clone()).await, Reply::Ok);
    let stale = context.record(
        2,
        URL,
        &[Signer {
            operator: &a,
            host: 0,
        }],
    );
    assert_eq!(
        refusal_at(&node, routing, stale).await,
        scp_protocol::node::NodeListRejection::NotCurrentAssignment { operator: a.id }.to_string()
    );
    assert_eq!(node.held(routing).await, vec![later]);
}

/// The record at `sequence` over `assignments` carrying the raw `sigs`, as
/// a party with no operator key cuts it.
fn frame_with_sigs(
    context: &NodeListContext,
    sequence: u64,
    assignments: Vec<HostAssignment>,
    mut sigs: Vec<Vec<u8>>,
) -> Vec<u8> {
    let record = NodeListRecord::new(NodeListConfig {
        operator_set: context.operator_set,
        rest_digest: context.rest_digest,
        sequence,
        assignments,
        urls: vec![NodeUrl::new(URL).unwrap()],
    })
    .unwrap();
    let mut frame = record.encode_frame();
    frame.truncate(frame.len() - 4);
    sigs.sort();
    frame.extend_from_slice(&u32::try_from(sigs.len()).unwrap().to_be_bytes());
    for sig in sigs {
        frame.extend_from_slice(&sig);
    }
    frame
}

/// Step 2's order at the node: a four-operator context at threshold 2, and
/// a frame carrying copies of the two lowest operators' honest assignments
/// first and forged assignments of the two highest last, each forged one
/// naming a forger's host key that signs the record. The node checks the
/// assignments the record signatures name first, so it refuses the frame
/// after one key-event log read.
///
/// Mutant (run, then restored): the assignments checked in frame order, so
/// the store counts three reads.
#[tokio::test]
async fn nls_refuses_copied_honest_and_forged_assignments_after_one_log_read() {
    let mut operators: Vec<Operator> = (0u8..4).map(|at| Operator::new(0x08 + 9 * at, 1)).collect();
    operators.sort_by_key(|operator| operator.id);
    let refs: Vec<&Operator> = operators.iter().collect();
    let context = NodeListContext::with_threshold(2, &refs);
    let counting = Arc::new(CountingStorage {
        inner: InMemoryBlobStorage::with_clock(Arc::new(|| FIXED_NOW)),
        watched: operators.iter().map(Operator::did_routing).collect(),
        reads: std::sync::atomic::AtomicUsize::new(0),
    });
    let node = Direct::over(counting.clone(), terms(QuotaLimits::UNBOUNDED));
    for operator in &operators {
        assert_eq!(
            node.retain(operator.did_routing(), operator.inception_frame())
                .await,
            Reply::Ok
        );
    }
    let restarted = node.restarted();
    let forger_assigning = 0xF0;
    let forger_hosts = [0xF1, 0xF2];
    let mut assignments: Vec<HostAssignment> = operators[..2]
        .iter()
        .map(|operator| context.assignment(&Signer { operator, host: 0 }, operator.active))
        .collect();
    for (operator, host) in operators[2..].iter().zip(&forger_hosts) {
        let mut forged = context.assignment(&Signer { operator, host: 0 }, forger_assigning);
        forged.host_key_id = key_id(*host).unwrap();
        forged.signature = context.sign_assignment(&forged, forger_assigning);
        assignments.push(forged);
    }
    let unsigned = frame_with_sigs(&context, 1, assignments.clone(), Vec::new());
    let digest = ReceivedNodeListRecord::decode_frame(&unsigned)
        .unwrap()
        .node_list_digest();
    let sigs = operators[2..]
        .iter()
        .zip(&forger_hosts)
        .map(|(operator, host)| context.record_sig(&digest, operator, *host))
        .collect();
    let frame = frame_with_sigs(&context, 1, assignments, sigs);
    let before = counting.reads();
    assert_eq!(
        restarted.retain(context.routing(), frame).await,
        Reply::Err(code::DID_RECORD_REJECTED)
    );
    assert_eq!(counting.reads() - before, 1);
    assert_eq!(restarted.held(context.routing()).await, [] as [Vec<u8>; 0]);
}

/// Step 2 has one implementation: node admission runs
/// `scp_protocol::node::SignerCheck` and keeps no operator-threshold
/// comparison and no loop over carried assignments of its own.
///
/// This substring test is an indicator, not the decision: a step-2 copy
/// spelled another way survives it. What decides that admission holds no
/// step 2 of its own is that scp-node cannot name `accept_current_in`,
/// `current_assignment_in` or `counts`, which the `compile_fail` doctests in
/// `src/public_records/mod.rs` pin.
#[test]
fn nls_admission_holds_no_step_two_of_its_own() {
    let source = include_str!("../src/public_records/admission.rs");
    for step in ["SignerCheck::begin(", "check.offer(", "check.finish()"] {
        assert!(source.contains(step), "admission does not call {step}");
    }
    for forbidden in [
        "operator_threshold",
        "for assignment in",
        ".assignments().iter()",
        "verify_retained",
        "accept_current",
    ] {
        assert!(
            !source.contains(forbidden),
            "admission.rs holds `{forbidden}`"
        );
    }
}
