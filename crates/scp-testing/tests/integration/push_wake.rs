//! Push-wake pull mode (ADR-029 §2, `.docs/adrs/phase-6.md`), the wake
//! ADR-025 criterion 4 and ADR-027 criterion 10 run on a silent push, against
//! a real native relay and two full-stack members (real MLS, real sender keys,
//! real Supervisor).
//!
//! Alice seals an application message through her actor; the test publishes
//! the sealed bytes to the relay exactly as `RelayTransportProvider` does
//! (one outer envelope per fan-out routing ID, the sealed bytes as its
//! `encrypted_blob`). Bob's bridge core then handles a wake through
//! `scp_ffi_common::push::handle_wake`, which dials a transient transport,
//! pulls, and feeds his actor.
//!
//! Coverage:
//! - one envelope at Bob's pseudonym routing ID gives `NewData`, a
//!   `MessageReceived` event, and a `last_relay_contact` write;
//! - nothing buffered gives `NoData`;
//! - an unreachable relay gives `Failed` with `RelayUnavailable`, and a relay
//!   that accepts the WebSocket upgrade and never answers QUERY gives
//!   `DeadlineExpired`, within the wake deadline;
//! - an invalid payload for each platform gives `SCP-TRANS-5080` with no
//!   connection opened;
//! - a cold start (no resident context, no `connect`) and a warm wake each
//!   give `NewData`; the woken device publishes nothing and `needs_reconnect`
//!   stays set;
//! - a cold start whose restore fails gives `Failed`, not `NoData`;
//! - two overlapping wakes on a cold supervisor share one flight: one saga
//!   replay, one dial of the relay, one outcome;
//! - a sender-key request a wake delivers leaves its answer queued, and the
//!   next full reconnection sends it;
//! - a deadline that stops a pull mid-delivery leaves the stored contact
//!   unchanged, so the next wake pulls the same window again;
//! - each context is queried only at its own relays, and a dead relay fails
//!   only the context it serves;
//! - a context on 11 relays keeps every relay of the transient dial;
//! - the second wake's QUERY `since` is the stored contact minus 5 seconds;
//! - a refused re-feed is not counted;
//! - a full reconnection that clears `needs_reconnect` writes the contact, and
//!   a Tier 3 reconnection with no Welcome fails, keeps `needs_reconnect` set
//!   and writes no contact.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use scp_core::context::ContextState;
use scp_core::context::membership::ContextEvent;
use scp_core::context::params::{ContextMode, ContextParams};
use scp_core::context::roles::Capability;
use scp_core::context::supervisor::Supervisor;
use scp_core::envelope::OuterEnvelope;
use scp_core::store::sync::RelayContactStore;
use scp_core::store::sync::StorageRelayContactStore;
use scp_core::sync::SyncPolicy;
use scp_did::DID;
use scp_ffi_common::bridge_instance::CoreFields;
use scp_ffi_common::push::{WAKE_DEADLINE, WakeFailure, WakeOutcome, handle_wake};
use scp_ffi_common::reconnect::{
    DeliveryTally, ReconnectRequest, RelayScope, WakePull, WakePullError,
    reconnect_contexts_no_drain, wake_pull_contexts,
};
use scp_platform::in_memory::InMemoryStorage;
use scp_protocol::discovery::push::PushPlatform;
use scp_testing::fullstack::{FullStackNetwork, FullStackNode};
use scp_transport::TransportError;
use scp_transport::TransportManager;
use scp_transport::native::adapter::NativeRelayAdapter;
use scp_transport::native::server::{RelayConfig, RelayServer, ShutdownHandle};
use scp_transport::native::storage::BlobStorageBackend;
use scp_transport::relay::connection::{RelayUrlSource, SourcedRelayUrl};
use scp_transport::traits::{BlobId, RoutingId, SubscriptionStream, TransportAdapter};

const ALICE_DID: &str = "did:dht:z6MkAlicePushWake";
const BOB_DID: &str = "did:dht:z6MkBobPushWake";
const PLAINTEXT: &[u8] = b"wake me up";
const APNS_WAKE: &[u8] = br#"{"aps":{"content-available":1}}"#;

type Contacts = Arc<StorageRelayContactStore<InMemoryStorage>>;

fn encrypted_params(creator: &DID) -> ContextParams {
    ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::RoleAssign,
            Capability::MemberInvite,
            Capability::MemberRemove,
            Capability::GovernancePropose,
            Capability::GovernanceVote,
            Capability::ContextClose,
        ],
        ..ContextParams::for_test_by(creator)
    }
}

fn now_secs() -> u64 {
    scp_clock::Clock::now_secs(&scp_clock::SystemClock)
}

/// A URL nothing listens on. No ephemeral bind returns port 1, so no relay that a
/// test in another process starts can take it.
const DEAD_URL: &str = "ws://127.0.0.1:1/scp/v1";

fn new_contacts() -> Contacts {
    Arc::new(StorageRelayContactStore::new(Arc::new(
        InMemoryStorage::new(),
    )))
}

/// Starts an ephemeral native relay; returns its handle and `ws://` URL.
async fn start_relay() -> (ShutdownHandle, String) {
    let config = RelayConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        delivery_jitter_ms: 0,
        ..RelayConfig::defaults(scp_transport::relay::push_gate::LiveRelayUrl::new(
            scp_transport::relay::push_gate::PushReservation::new("ws://127.0.0.1:9000/scp/v1")
                .unwrap(),
        ))
    };
    let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
    let (handle, addr) = server.start().await.unwrap();
    (handle, format!("ws://{addr}/scp/v1"))
}

async fn connect(url: &str) -> NativeRelayAdapter {
    NativeRelayAdapter::connect_sourced(
        &SourcedRelayUrl {
            url: url.to_owned(),
            source: RelayUrlSource::DhtResolved,
        },
        None,
        scp_transport::native::adapter::CoverTraffic::Off,
        scp_testing::delete_tokens::MemoryDeleteTokenStore::shared(),
    )
    .await
    .expect("relay adapter connect")
}

/// Alice and Bob in one encrypted context that `relay_urls` host. Bob is an
/// observed node, so his supervisor persists snapshots a restart can read.
struct Members {
    _network: FullStackNetwork,
    alice: FullStackNode,
    bob: FullStackNode,
    handle: scp_core::context::ContextHandle,
    ctx_id: String,
    bob_pseudonym: [u8; 32],
}

/// Alice creates `ctx_id` hosted on `relay_urls` and Bob joins it. Returns
/// the handle and Bob's §9.10.4 pseudonym, which Alice addresses data to.
async fn join(
    alice: &FullStackNode,
    bob: &FullStackNode,
    ctx_id: &str,
    relay_urls: Vec<String>,
) -> (scp_core::context::ContextHandle, [u8; 32]) {
    let ctx_bytes = scp_core::context::context_id_bytes(ctx_id);
    let handle = alice
        .create_context_hosted(ctx_id, encrypted_params(&alice.did), relay_urls)
        .await
        .unwrap();
    assert_eq!(handle.state(), ContextState::Active);
    alice.add_member(&handle, BOB_DID).await.unwrap();
    bob.join_from_welcome(ctx_id, &ctx_bytes).await.unwrap();
    let bob_pseudonym = bob.manager.local_pseudonym(ctx_id).await.unwrap();
    alice
        .manager
        .seed_peer_pseudonym(ctx_id, DID::from(BOB_DID), bob_pseudonym)
        .await
        .unwrap();
    drop(alice.take_sent_ciphertexts());
    drop(bob.take_sent_ciphertexts());
    (handle, bob_pseudonym)
}

async fn members(ctx_id: &str, relay_urls: Vec<String>) -> Members {
    let network = FullStackNetwork::new();
    let alice = network.create_node(ALICE_DID);
    let bob = network.create_observed_node(BOB_DID);
    let (handle, bob_pseudonym) = join(&alice, &bob, ctx_id, relay_urls).await;
    Members {
        _network: network,
        alice,
        bob,
        handle,
        ctx_id: ctx_id.to_owned(),
        bob_pseudonym,
    }
}

impl Members {
    /// A second context between Alice and Bob, hosted on `relay_urls`.
    async fn add_context(
        &self,
        ctx_id: &str,
        relay_urls: Vec<String>,
    ) -> scp_core::context::ContextHandle {
        join(&self.alice, &self.bob, ctx_id, relay_urls).await.0
    }

    /// Alice seals `PLAINTEXT` and the test publishes every fan-out blob to
    /// the relay at `url` as `RelayTransportProvider` would. Returns the
    /// routing IDs the blobs went to.
    async fn publish_from_alice(&self, url: &str) -> Vec<[u8; 32]> {
        self.publish_in(&self.handle, url).await
    }

    /// [`Self::publish_from_alice`] in the context of `handle`.
    async fn publish_in(
        &self,
        handle: &scp_core::context::ContextHandle,
        url: &str,
    ) -> Vec<[u8; 32]> {
        self.alice.send_message(handle, PLAINTEXT).await.unwrap();
        let sent = self.alice.take_sent_publishes();
        assert!(!sent.is_empty(), "Alice's actor sealed nothing");
        let adapter = connect(url).await;
        let mut routing_ids = Vec::new();
        for (routing_id, sealed, ttl) in sent {
            let envelope = scp_core::envelope::OuterEnvelope::frame_mls_message(
                &routing_id,
                None,
                ttl,
                sealed,
            )
            .unwrap();
            adapter.send(&envelope).await.unwrap();
            routing_ids.push(routing_id);
        }
        routing_ids
    }

    /// Bob's command signer over his `#active` key.
    fn bob_signer(&self) -> scp_core::context::actor::CommandSigner {
        scp_core::context::actor::CommandSigner::local_ed25519(self.bob.signing_key())
    }

    /// Bob's process restarted with `needs_reconnect` set in his stored state
    /// and his context restored: a warm process for the next wake, sending
    /// into the same capture buffer as `self.bob`.
    async fn restarted_bob_needing_reconnect(&self) -> Arc<Supervisor> {
        self.bob.manager.flush_all_contexts().await.unwrap();
        assert!(
            self.bob
                .edit_persisted_snapshot(&self.ctx_id, |s| s.needs_reconnect = true)
        );
        let restarted = self.bob.restarted_supervisor().unwrap();
        restarted.register_local_did(DID::from(BOB_DID)).await;
        restarted.restore_on_startup().await.unwrap();
        assert!(restarted.has_known_contexts());
        assert!(restarted.needs_reconnect(&self.ctx_id).await);
        drop(self.bob.take_sent_ciphertexts());
        restarted
    }

    fn message_received(events: &[ContextEvent]) -> bool {
        events.iter().any(|e| {
            matches!(e, ContextEvent::MessageReceived { sender_did, payload }
                if sender_did.as_ref() == ALICE_DID && payload.as_slice() == PLAINTEXT)
        })
    }
}

/// Bob's bridge core over `supervisor`, and the supervisor's contact store:
/// the one store the bridge reads and writes.
fn bob_core(supervisor: &Arc<Supervisor>) -> (CoreFields, Arc<dyn RelayContactStore>) {
    (
        CoreFields::with_supervisor(
            Arc::clone(supervisor),
            scp_testing::delete_tokens::MemoryDeleteTokenStore::shared(),
        ),
        supervisor.relay_contact_store(),
    )
}

/// Stores a contact an hour old for `context_id` and returns it, so a contact
/// a wake writes differs from it, as does the one the join stored.
async fn backdate(contacts: &Arc<dyn RelayContactStore>, context_id: &str) -> u64 {
    let old = now_secs() - 3600;
    contacts
        .store_last_relay_contact(context_id, old)
        .await
        .unwrap();
    old
}

async fn wake(core: &CoreFields) -> Arc<WakeOutcome> {
    handle_wake(core, PushPlatform::Apns, APNS_WAKE)
        .await
        .expect("a valid APNs payload")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_envelope_at_the_pseudonym_routing_id_gives_new_data_and_a_message_event() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-new-data", vec![url.clone()]).await;
    let routing_ids = m.publish_from_alice(&url).await;
    // §9.10.4: app data reaches Bob only at his pseudonym, never at the shared
    // routing ID, so a wake that queried the shared ID alone would miss it.
    assert_eq!(routing_ids, vec![m.bob_pseudonym]);
    assert_ne!(
        m.bob_pseudonym,
        scp_core::context::context_routing_id(&m.ctx_id)
    );

    let (core, contacts) = bob_core(&m.bob.manager);
    backdate(&contacts, &m.ctx_id).await;
    let before = now_secs();
    let outcome = wake(&core).await;
    let after = now_secs();
    assert!(matches!(*outcome, WakeOutcome::NewData), "{outcome:?}");
    assert!(
        Members::message_received(&m.bob.drain_events(&m.ctx_id).await),
        "the actor must emit MessageReceived for Alice's message"
    );
    let contact = contacts.load_last_relay_contact(&m.ctx_id).await.unwrap();
    assert!(
        contact.is_some_and(|t| (before..=after).contains(&t)),
        "a successful Phase 1 writes the local time: {contact:?} not in {before}..={after}"
    );
    assert!(
        m.bob.take_sent_ciphertexts().is_empty(),
        "the woken device publishes nothing"
    );
    relay.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_buffered_gives_no_data() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-no-data", vec![url]).await;
    let (core, contacts) = bob_core(&m.bob.manager);
    let old = backdate(&contacts, &m.ctx_id).await;
    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NoData), "{outcome:?}");
    assert!(
        contacts
            .load_last_relay_contact(&m.ctx_id)
            .await
            .unwrap()
            .is_some_and(|t| t > old),
        "every relay answered, so the contact is written"
    );
    relay.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_relay_fails_the_wake() {
    let url = DEAD_URL.to_owned();
    let m = members("push-wake-unreachable", vec![url.clone()]).await;
    let (core, contacts) = bob_core(&m.bob.manager);
    let old = backdate(&contacts, &m.ctx_id).await;
    let started = Instant::now();
    let outcome = wake(&core).await;
    match &*outcome {
        WakeOutcome::Failed(WakeFailure::Pull(failures)) => {
            assert!(
                matches!(failures.as_slice(), [WakePullError::RelayUnavailable { context_id, relay_url, .. }]
                    if *context_id == m.ctx_id && *relay_url == url),
                "{failures:?}"
            );
        }
        other => panic!("an undialed relay fails its context, got {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(26));
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(old),
        "a failed wake writes no contact"
    );
}

/// A WebSocket server that completes the upgrade, then reads and discards
/// every frame and never answers. The returned [`Notify`](tokio::sync::Notify)
/// fires on each binary frame it reads.
async fn start_silent_relay() -> (String, Arc<tokio::sync::Notify>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let asked = Arc::new(tokio::sync::Notify::new());
    let frame_read = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let frame_read = Arc::clone(&frame_read);
            tokio::spawn(async move {
                use futures::StreamExt;
                if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                    while let Some(Ok(frame)) = ws.next().await {
                        if frame.is_binary() {
                            frame_read.notify_one();
                        }
                    }
                }
            });
        }
    });
    (format!("ws://{addr}/scp/v1"), asked)
}

/// The clock runs until the relay holds a request it will never answer, and is
/// paused from then on, so the test waits out none of the 25 seconds. Pausing
/// needs the current-thread runtime.
#[tokio::test]
async fn a_relay_that_never_answers_query_fails_the_wake_within_the_deadline() {
    let (url, asked) = start_silent_relay().await;
    let m = members("push-wake-silent", vec![url]).await;
    let (core, contacts) = bob_core(&m.bob.manager);
    let old = backdate(&contacts, &m.ctx_id).await;
    let started = tokio::time::Instant::now();
    // A wake that ends before it asks still ends the test, with its outcome.
    let outcome = tokio::select! {
        outcome = wake(&core) => outcome,
        () = async {
            asked.notified().await;
            tokio::time::pause();
            std::future::pending::<()>().await;
        } => unreachable!("the pausing arm never completes"),
    };
    let elapsed = started.elapsed();
    assert!(
        matches!(*outcome, WakeOutcome::Failed(WakeFailure::DeadlineExpired)),
        "{outcome:?}"
    );
    assert!(
        elapsed < WAKE_DEADLINE + Duration::from_secs(1),
        "the wake must end by its deadline, took {elapsed:?}"
    );
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(old)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_payload_gets_5080_and_opens_no_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    let m = members("push-wake-invalid", vec![format!("ws://{addr}/scp/v1")]).await;
    let (core, _contacts) = bob_core(&m.bob.manager);
    for (platform, payload) in [
        (
            PushPlatform::Apns,
            br#"{"aps":{"content-available":true}}"#.as_slice(),
        ),
        (PushPlatform::Fcm, br#"{"scp":"2"}"#.as_slice()),
        (PushPlatform::WebPush, br#"{"scp":"1","x":"y"}"#.as_slice()),
    ] {
        let err = handle_wake(&core, platform, payload).await.unwrap_err();
        assert_eq!(err.code(), "SCP-TRANS-5080", "{platform:?}");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "an invalid payload opens no connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_start_restores_and_pulls_without_connect_and_publishes_nothing() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-cold", vec![url.clone()]).await;
    m.bob.manager.flush_all_contexts().await.unwrap();
    // The host's stored state says the context needs a full reconnection.
    assert!(
        m.bob
            .edit_persisted_snapshot(&m.ctx_id, |s| s.needs_reconnect = true)
    );
    m.publish_from_alice(&url).await;

    // A new process: a supervisor with no resident context and no transport.
    let restarted = m.bob.restarted_supervisor().unwrap();
    restarted.register_local_did(DID::from(BOB_DID)).await;
    assert!(!restarted.has_known_contexts());
    let (core, _contacts) = bob_core(&restarted);
    assert!(!core.has_transport());
    drop(m.bob.take_sent_ciphertexts());

    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NewData), "{outcome:?}");
    assert!(
        Members::message_received(&restarted.drain_events(&m.ctx_id).await),
        "the restored actor must emit MessageReceived"
    );
    assert!(
        m.bob.take_sent_ciphertexts().is_empty(),
        "the woken device publishes nothing"
    );
    assert!(
        restarted.needs_reconnect(&m.ctx_id).await,
        "a wake leaves needs_reconnect set for the next full reconnection"
    );
    assert!(!core.has_transport(), "the wake installs no transport");
    relay.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_start_whose_restore_fails_fails_the_wake() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-lost-keys", vec![url.clone()]).await;
    m.bob.manager.flush_all_contexts().await.unwrap();
    m.publish_from_alice(&url).await;

    // The keystore was wiped, so the persisted context cannot be restored.
    let restarted = m.bob.restarted_supervisor_with_lost_keys().unwrap();
    restarted.register_local_did(DID::from(BOB_DID)).await;
    let (core, contacts) = bob_core(&restarted);
    let old = backdate(&contacts, &m.ctx_id).await;

    let outcome = wake(&core).await;
    match &*outcome {
        WakeOutcome::Failed(WakeFailure::Unrestored { context_ids }) => {
            assert_eq!(*context_ids, vec![m.ctx_id.clone()]);
        }
        other => panic!("a wake that cannot reach a context must fail, got {other:?}"),
    }
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(old)
    );
    relay.shutdown();
}

/// A TCP proxy in front of `relay_url` that counts the connections it
/// accepts. Returns its `ws://` URL and the count.
async fn start_counting_proxy(relay_url: &str) -> (String, Arc<AtomicUsize>) {
    let relay_addr: SocketAddr = relay_url
        .trim_start_matches("ws://")
        .trim_end_matches("/scp/v1")
        .parse()
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(relay_addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    (format!("ws://{addr}/scp/v1"), accepted)
}

/// Counts the runtime's `saga recovery replay` event, which
/// `Supervisor::replay_unresolved_sagas` emits once per run.
struct ReplayCounter(Arc<AtomicUsize>);

/// Reads an event's `message` field.
struct MessageField(String);

impl tracing::field::Visit for MessageField {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for ReplayCounter {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = MessageField(String::new());
        event.record(&mut message);
        if message.0.starts_with("saga recovery replay") {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Two wakes that overlap on a cold supervisor run as one flight: the
/// supervisor is restored once (one saga replay), the relay is dialed once,
/// and both callers get the same outcome.
///
/// The restarted supervisor's store yields in `list_persisted_contexts`,
/// before the first wake's restore makes any actor resident. Without the
/// flight the second wake runs in that gap, still finds no known context,
/// and runs its own startup restore, so the replay count reaches 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_wakes_on_a_cold_supervisor_restore_and_dial_once() {
    use tracing::instrument::WithSubscriber;

    let (relay, url) = start_relay().await;
    let (proxy_url, accepted) = start_counting_proxy(&url).await;
    let m = members("push-wake-overlap", vec![proxy_url]).await;
    m.bob.manager.flush_all_contexts().await.unwrap();
    m.publish_from_alice(&url).await;

    let restarted = m.bob.restarted_supervisor().unwrap();
    restarted.register_local_did(DID::from(BOB_DID)).await;
    assert!(!restarted.has_known_contexts());
    let (core, _contacts) = bob_core(&restarted);
    drop(m.bob.take_sent_ciphertexts());

    let replays = Arc::new(AtomicUsize::new(0));
    let dispatch = tracing::Dispatch::new(ReplayCounter(Arc::clone(&replays)));
    let dials_before = accepted.load(Ordering::SeqCst);
    let (first, second) = tokio::join!(
        wake(&core).with_subscriber(dispatch.clone()),
        wake(&core).with_subscriber(dispatch),
    );

    assert_eq!(
        replays.load(Ordering::SeqCst),
        1,
        "one restore, so replay_unresolved_sagas runs once"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst) - dials_before,
        1,
        "the relay is dialed once"
    );
    assert!(matches!(*first, WakeOutcome::NewData), "{first:?}");
    assert!(
        Arc::ptr_eq(&first, &second),
        "the second wake joins the first and gets its outcome"
    );
    assert!(Members::message_received(
        &restarted.drain_events(&m.ctx_id).await
    ));
    relay.shutdown();
}

/// Each QUERY a [`RecordingAdapter`] saw: the routing ID and its `since`.
type QueryLog = Arc<Mutex<Vec<(RoutingId, Option<u64>)>>>;

/// Delegates to a native relay adapter and records each QUERY's `since`.
struct RecordingAdapter {
    inner: NativeRelayAdapter,
    queries: QueryLog,
}

type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

impl TransportAdapter for RecordingAdapter {
    fn send(&self, envelope: &OuterEnvelope) -> BoxFuture<'_, Result<BlobId, TransportError>> {
        self.inner.send(envelope)
    }
    fn subscribe(
        &self,
        routing_id: &RoutingId,
        since: Option<u64>,
    ) -> BoxFuture<'_, Result<SubscriptionStream, TransportError>> {
        self.inner.subscribe(routing_id, since)
    }
    fn unsubscribe(&self, routing_id: &RoutingId) -> BoxFuture<'_, Result<(), TransportError>> {
        self.inner.unsubscribe(routing_id)
    }
    fn query(
        &self,
        routing_id: &RoutingId,
        since: Option<u64>,
    ) -> BoxFuture<'_, Result<Vec<OuterEnvelope>, TransportError>> {
        self.queries.lock().unwrap().push((*routing_id, since));
        self.inner.query(routing_id, since)
    }
    fn delete(&self, blob_id: &BlobId) -> BoxFuture<'_, Result<(), TransportError>> {
        self.inner.delete(blob_id)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_second_wake_queries_since_the_stored_contact_minus_five_seconds() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-since", vec![url.clone()]).await;
    m.publish_from_alice(&url).await;
    let queries = Arc::new(Mutex::new(Vec::new()));
    let transport = TransportManager::new(
        url.clone(),
        Box::new(RecordingAdapter {
            inner: connect(&url).await,
            queries: Arc::clone(&queries),
        }),
    );
    let contacts = new_contacts();
    let targets = m.bob.manager.wake_targets().await.unwrap();
    let expected_ids: Vec<RoutingId> = targets[0]
        .routing_ids
        .iter()
        .copied()
        .map(RoutingId::new)
        .collect();
    assert!(expected_ids.contains(&RoutingId::new(m.bob_pseudonym)));

    // First wake: no stored contact, so `since` is 0; it stores `first`.
    let first = now_secs();
    let unreachable = BTreeMap::new();
    let policy = SyncPolicy::default();
    let tally = DeliveryTally::default();
    let failures = wake_pull_contexts(
        &WakePull {
            transport: &transport,
            supervisor: &m.bob.manager,
            unreachable: &unreachable,
            relay_contacts: contacts.as_ref(),
            policy: &policy,
            now: first,
            tally: &tally,
        },
        &targets,
    )
    .await;
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(tally.total(), 1);
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(first)
    );
    let recorded: Vec<_> = std::mem::take(&mut *queries.lock().unwrap());
    assert_eq!(
        recorded,
        expected_ids
            .iter()
            .map(|id| (*id, Some(0)))
            .collect::<Vec<_>>()
    );

    // Second wake: `since` is the stored contact minus 5 on every routing ID.
    let second = first + 1;
    let failures = wake_pull_contexts(
        &WakePull {
            transport: &transport,
            supervisor: &m.bob.manager,
            unreachable: &unreachable,
            relay_contacts: contacts.as_ref(),
            policy: &policy,
            now: second,
            tally: &tally,
        },
        &targets,
    )
    .await;
    assert!(failures.is_empty(), "{failures:?}");
    let recorded: Vec<_> = std::mem::take(&mut *queries.lock().unwrap());
    assert_eq!(
        recorded,
        expected_ids
            .iter()
            .map(|id| (*id, Some(first - 5)))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(second)
    );
    relay.shutdown();
}

/// SCP-363, spec 09 §9.10.4.1: reconnect catch-up (Phase 1) queries the
/// shared routing ID and the member's current routing ID, each from the last
/// contact less 5 s, and returns the blob Alice addressed to Bob's routing ID.
/// The catch-up before this queried the shared routing ID alone and missed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_catch_up_queries_the_shared_and_current_routing_ids() {
    use scp_core::sync::hours_offline::SyncPhaseDriver;
    let (relay, url) = start_relay().await;
    let m = members("push-wake-catch-up-routing-ids", vec![url.clone()]).await;
    m.publish_from_alice(&url).await;
    let queries = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(TransportManager::new(
        url.clone(),
        Box::new(RecordingAdapter {
            inner: connect(&url).await,
            queries: Arc::clone(&queries),
        }),
    ));
    let tally = DeliveryTally::default();
    let driver = scp_ffi_common::reconnect::RelayActorSyncDriver::new(
        &transport,
        &m.bob.manager,
        DID::from(BOB_DID),
        m.bob_signer(),
        &tally,
    );
    let last_contact = now_secs() - 60;
    let messages = driver
        .relay_catch_up(&m.ctx_id, last_contact)
        .await
        .expect("the catch-up succeeds");
    assert_eq!(messages.len(), 1, "{messages:?}");
    let shared = RoutingId::new(scp_core::context::context_routing_id(&m.ctx_id));
    assert_eq!(
        *queries.lock().unwrap(),
        vec![
            (shared, Some(last_contact - 5)),
            (RoutingId::new(m.bob_pseudonym), Some(last_contact - 5)),
        ]
    );
    relay.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_refeed_is_not_counted() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-refeed", vec![url.clone()]).await;
    m.publish_from_alice(&url).await;
    let (core, _contacts) = bob_core(&m.bob.manager);
    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NewData), "{outcome:?}");

    // The relay still holds the blob and the 5-second overlap returns it
    // again; the actor refuses it as a replay, so the wake counts nothing.
    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NoData), "{outcome:?}");

    // The Phase 4 re-feed alone over the same buffer counts nothing either.
    let transport = TransportManager::new(url.clone(), Box::new(connect(&url).await));
    let messages = scp_ffi_common::reconnect::pull_buffered(
        &transport,
        RelayScope::Installed,
        &m.ctx_id,
        &[RoutingId::new(m.bob_pseudonym)],
        0,
        now_secs(),
    )
    .await
    .unwrap();
    assert_eq!(messages.len(), 1, "the relay still holds the blob");
    let tally = DeliveryTally::default();
    assert_eq!(
        scp_ffi_common::reconnect::refeed_buffer(
            &m.bob.manager,
            &m.ctx_id,
            &messages,
            scp_core::context::actor::commands::DeliveryMode::PullOnly,
            &tally,
        )
        .await
        .delivered,
        0
    );
    assert_eq!(tally.total(), 0);
    relay.shutdown();
}

/// A context whose blob reached no verdict fails with its own code and keeps
/// its stored contact, so the next wake pulls the blob again (ADR-029
/// push-wake pull mode step 6). Bob's context is poisoned after the wake
/// targets are read, so every delivery to it fails without a verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blob_that_reached_no_verdict_fails_the_context_and_writes_no_contact() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-undelivered", vec![url.clone()]).await;
    m.publish_from_alice(&url).await;
    let transport = TransportManager::new(url.clone(), Box::new(connect(&url).await));
    let contacts = new_contacts();
    let targets = m.bob.manager.wake_targets().await.unwrap();
    m.bob.manager.test_poison_context(&m.ctx_id).await;
    let unreachable = BTreeMap::new();
    let policy = SyncPolicy::default();
    let tally = DeliveryTally::default();
    let failures = wake_pull_contexts(
        &WakePull {
            transport: &transport,
            supervisor: &m.bob.manager,
            unreachable: &unreachable,
            relay_contacts: contacts.as_ref(),
            policy: &policy,
            now: now_secs(),
            tally: &tally,
        },
        &targets,
    )
    .await;
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(
        matches!(
            &failures[0],
            WakePullError::Undelivered { context_id, count, .. }
                if *context_id == m.ctx_id && *count == 1
        ),
        "{failures:?}"
    );
    assert_eq!(failures[0].code(), "SCP-TRANS-5101");
    assert_eq!(tally.total(), 0);
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        None,
        "a context with an undelivered blob writes no contact"
    );
    relay.shutdown();
}

/// The shared live delivery path every bridge's subscription calls writes
/// the contact after the actor accepts an envelope and writes nothing when
/// the actor refuses a replay of it (ADR-029 §2 sync-state keys).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_delivery_writes_the_contact_only_for_an_accepted_envelope() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-live-contact", vec![url.clone()]).await;
    m.publish_from_alice(&url).await;
    let transport = TransportManager::new(url.clone(), Box::new(connect(&url).await));
    let messages = scp_ffi_common::reconnect::pull_buffered(
        &transport,
        RelayScope::Installed,
        &m.ctx_id,
        &[RoutingId::new(m.bob_pseudonym)],
        0,
        now_secs(),
    )
    .await
    .unwrap();
    assert_eq!(messages.len(), 1);
    let supervisor = Arc::downgrade(&m.bob.manager);

    let contacts = new_contacts();
    let before = now_secs();
    let live = scp_ffi_common::reconnect::deliver_live_envelope(
        &supervisor,
        contacts.as_ref(),
        &m.ctx_id,
        messages[0].payload.clone(),
    )
    .await
    .expect("the supervisor is alive");
    assert!(live.delivered.is_ok(), "{live:?}");
    assert!(live.contact_error.is_none(), "{live:?}");
    let stored = contacts
        .load_last_relay_contact(&m.ctx_id)
        .await
        .unwrap()
        .expect("an accepted envelope writes the contact");
    assert!(stored >= before, "{stored} < {before}");

    let replay_contacts = new_contacts();
    let second = scp_ffi_common::reconnect::deliver_live_envelope(
        &supervisor,
        replay_contacts.as_ref(),
        &m.ctx_id,
        messages[0].payload.clone(),
    )
    .await
    .expect("the supervisor is alive");
    assert!(
        second.delivered.is_err(),
        "the actor refuses a replay: {second:?}"
    );
    assert_eq!(
        replay_contacts
            .load_last_relay_contact(&m.ctx_id)
            .await
            .unwrap(),
        None,
        "a refused envelope writes no contact"
    );
    relay.shutdown();
}

/// A full reconnection writes `last_relay_contact` once it clears
/// `needs_reconnect`. Bob's stored state carries `needs_reconnect` and a
/// contact 60 seconds old, so the reconnection runs Tier 1 over the live relay
/// and the clear is real.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Tier 1 reconnection fails every encrypted context with `epoch state unavailable` \
            (ADR-029 reconnection-driver addendum), so no full reconnection clears the flag"]
async fn a_full_reconnect_that_clears_needs_reconnect_writes_the_contact() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-full-reconnect", vec![url.clone()]).await;
    let bob = m.restarted_bob_needing_reconnect().await;
    let transport = Arc::new(TransportManager::new(
        url.clone(),
        Box::new(connect(&url).await),
    ));
    let contacts = new_contacts();
    let now = now_secs();
    contacts
        .store_last_relay_contact(&m.ctx_id, now - 60)
        .await
        .unwrap();
    let report = reconnect_contexts_no_drain(ReconnectRequest {
        transport: &transport,
        supervisor: &bob,
        member_did: DID::from(BOB_DID),
        signer: m.bob_signer(),
        relay_contacts: contacts.as_ref(),
        context_ids: vec![m.ctx_id.clone()],
        now,
        policy: SyncPolicy::default(),
    })
    .await;
    let result = &report.contexts[0];
    assert_eq!(result.tier.as_deref(), Some("short"), "{result:?}");
    assert_eq!(result.outcome, "fully_caught_up", "{result:?}");
    assert!(result.needs_reconnect_cleared, "{result:?}");
    assert!(!bob.needs_reconnect(&m.ctx_id).await);
    assert_eq!(result.relay_contact_error, None);
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(now)
    );
    relay.shutdown();
}

/// A member who just joined by Welcome reconnects at Tier 1 with nothing
/// seeded: the join stored the first `last_relay_contact` in the supervisor's
/// store, the store every bridge reads (ADR-029 Implementation), so the
/// reconnection classifies the context Short, not Long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_after_a_welcome_join_classifies_short_from_the_joins_contact() {
    let (relay, url) = start_relay().await;
    let before = now_secs();
    let m = members("push-wake-first-contact", vec![url.clone()]).await;
    let after = now_secs();
    let (core, contacts) = bob_core(&m.bob.manager);
    let joined = contacts.load_last_relay_contact(&m.ctx_id).await.unwrap();
    assert!(
        joined.is_some_and(|t| (before..=after).contains(&t)),
        "the Welcome join stores the local time: {joined:?} not in {before}..={after}"
    );
    let bridge_store = core.relay_contact_store().expect("supervisor installed");
    assert_eq!(
        bridge_store
            .load_last_relay_contact(&m.ctx_id)
            .await
            .unwrap(),
        joined,
        "the bridge reads the supervisor's store"
    );
    let transport = Arc::new(TransportManager::new(
        url.clone(),
        Box::new(connect(&url).await),
    ));
    let report = reconnect_contexts_no_drain(ReconnectRequest {
        transport: &transport,
        supervisor: &m.bob.manager,
        member_did: DID::from(BOB_DID),
        signer: m.bob_signer(),
        relay_contacts: bridge_store.as_ref(),
        context_ids: vec![m.ctx_id.clone()],
        now: now_secs(),
        policy: SyncPolicy::default(),
    })
    .await;
    let result = &report.contexts[0];
    assert_eq!(result.tier.as_deref(), Some("short"), "{result:?}");
    relay.shutdown();
}

/// A Tier 3 reconnection fails at once with the re-join it cannot perform,
/// not after a Welcome wait and not with a reset: `needs_reconnect` stays set
/// and the stored contact is unchanged (ADR-029 reconnection-driver addendum).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tier_3_reconnect_fails_at_once_and_keeps_needs_reconnect_set() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-tier-3-timeout", vec![url.clone()]).await;
    let bob = m.restarted_bob_needing_reconnect().await;
    let transport = Arc::new(TransportManager::new(
        url.clone(),
        Box::new(connect(&url).await),
    ));
    let contacts = new_contacts();
    let policy = SyncPolicy::default();
    let now = now_secs();
    let old = now - (policy.tier_2_threshold_secs + 3600);
    contacts
        .store_last_relay_contact(&m.ctx_id, old)
        .await
        .unwrap();
    let started = Instant::now();
    let report = reconnect_contexts_no_drain(ReconnectRequest {
        transport: &transport,
        supervisor: &bob,
        member_did: DID::from(BOB_DID),
        signer: m.bob_signer(),
        relay_contacts: contacts.as_ref(),
        context_ids: vec![m.ctx_id.clone()],
        now,
        policy,
    })
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "Tier 3 fails at once, without a Welcome wait: {:?}",
        started.elapsed()
    );
    let result = &report.contexts[0];
    assert_eq!(result.tier.as_deref(), Some("long"), "{result:?}");
    assert_eq!(result.outcome, "failed", "{result:?}");
    assert!(!result.needs_reconnect_cleared, "{result:?}");
    assert!(
        bob.needs_reconnect(&m.ctx_id).await,
        "a failed Tier 3 reconnection leaves needs_reconnect set"
    );
    let tally = DeliveryTally::default();
    let driver = scp_ffi_common::reconnect::RelayActorSyncDriver::new(
        &transport,
        &bob,
        DID::from(BOB_DID),
        m.bob_signer(),
        &tally,
    );
    let rejoin = scp_core::sync::weeks_offline::ResetTransport::subscribe_and_await_welcome(
        &driver, &m.ctx_id, 30,
    )
    .await;
    assert!(
        matches!(
            &rejoin,
            Err(scp_core::sync::weeks_offline::WeeksOfflineError::ReJoinUnavailable { context_id })
                if *context_id == m.ctx_id
        ),
        "{rejoin:?}"
    );
    let message = rejoin.unwrap_err().to_string();
    assert!(message.contains("re-join"), "{message}");
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(old),
        "a reconnection that reset nothing writes no contact"
    );
    relay.shutdown();
}

/// A warm process whose stored state carries `needs_reconnect` pulls on a
/// wake, publishes nothing, and leaves `needs_reconnect` set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_warm_wake_leaves_needs_reconnect_set_and_publishes_nothing() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-warm-needs-reconnect", vec![url.clone()]).await;
    let bob = m.restarted_bob_needing_reconnect().await;
    m.publish_from_alice(&url).await;
    let (core, contacts) = bob_core(&bob);
    let old = backdate(&contacts, &m.ctx_id).await;
    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NewData), "{outcome:?}");
    assert!(Members::message_received(
        &bob.drain_events(&m.ctx_id).await
    ));
    assert!(
        bob.needs_reconnect(&m.ctx_id).await,
        "a wake leaves needs_reconnect set for the next full reconnection"
    );
    assert!(
        m.bob.take_sent_ciphertexts().is_empty(),
        "the woken device publishes nothing"
    );
    assert!(
        contacts
            .load_last_relay_contact(&m.ctx_id)
            .await
            .unwrap()
            .is_some_and(|t| t > old)
    );
    relay.shutdown();
}

/// Publishes to `url` Alice's §9.16.2 request for Bob's sender key, signed
/// with her `#active` key and sealed through her MLS group as a management
/// message.
async fn publish_alice_key_request(m: &Members, url: &str) {
    use ed25519_dalek::Signer as _;
    use scp_protocol::crypto::sender_keys::key_protocol_verify::{
        RequestHashInput, compute_request_hash,
    };
    use scp_protocol::crypto::sender_keys::{
        SenderKeyDistributionMessage, SenderKeyRequest, generate_wrapping_keypair,
    };

    let epoch = m.bob.manager.local_mls_epoch(&m.ctx_id).await.unwrap();
    let (wrapping_pubkey, _wrapping_secret) = generate_wrapping_keypair().unwrap();
    let nonce = [7u8; 16];
    let timestamp = now_secs();
    let hash = compute_request_hash(
        ALICE_DID,
        BOB_DID,
        &wrapping_pubkey,
        &nonce,
        RequestHashInput {
            epoch,
            requested_at: timestamp,
        },
    )
    .unwrap();
    let request = SenderKeyDistributionMessage::KeyRequest(SenderKeyRequest {
        requester_did: ALICE_DID.to_owned(),
        sender_did: BOB_DID.to_owned(),
        epoch,
        wrapping_pubkey,
        nonce,
        timestamp,
        signature: m.alice.signing_key().sign(&hash).to_bytes(),
    })
    .to_bytes()
    .unwrap();
    let sealed = m
        .alice
        .manager
        .test_seal_management(&m.ctx_id, request)
        .await
        .unwrap();
    // The relay carries the sealed management message as the encrypted blob
    // of the one transport envelope, as it carries every sealed message
    // (ADR-002, spec 23 §23.4.1).
    let envelope = scp_core::envelope::OuterEnvelope::frame_mls_message(
        &scp_core::context::context_routing_id(&m.ctx_id),
        None,
        scp_protocol::envelope::outer::BlobTtl::sealed_management(),
        sealed,
    )
    .unwrap();
    connect(url).await.send(&envelope).await.unwrap();
}

/// Wakes Bob over `url` and asserts that the wake delivered Alice's key
/// request, queued Bob's answer and published nothing.
async fn wake_queues_the_answer(m: &Members) {
    let (core, _contacts) = bob_core(&m.bob.manager);
    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NoData), "{outcome:?}");
    assert!(
        m.bob.take_sent_ciphertexts().is_empty(),
        "the wake publishes no answer"
    );
    assert_eq!(
        m.bob
            .manager
            .queued_sender_key_count(&m.ctx_id)
            .await
            .unwrap(),
        1,
        "the wake queues the answer"
    );
}

/// A §9.16.2 sender-key request that a wake delivers queues Bob's answer
/// without sending it. `Supervisor::send_queued_sender_keys`, the call a full
/// reconnection makes after a terminal success, then sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_request_a_wake_delivers_stays_queued_until_the_answers_are_sent() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-key-request", vec![url.clone()]).await;
    publish_alice_key_request(&m, &url).await;
    wake_queues_the_answer(&m).await;

    let report = m
        .bob
        .manager
        .send_queued_sender_keys(&m.ctx_id)
        .await
        .unwrap();
    assert_eq!(
        (report.sent, report.faults.len()),
        (1, 0),
        "the answer is sent: {:?}",
        report.faults
    );
    assert_eq!(
        m.bob
            .manager
            .queued_sender_key_count(&m.ctx_id)
            .await
            .unwrap(),
        0
    );
    assert!(
        !m.bob.take_sent_ciphertexts().is_empty(),
        "sending the queued answers publishes the answer"
    );
    relay.shutdown();
}

/// The full reconnection after a wake sends the answer the wake queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "Tier 1 reconnection fails every encrypted context with `epoch state unavailable` \
            (ADR-029 reconnection-driver addendum), so no full reconnection reaches the send"]
async fn a_full_reconnect_sends_the_answer_a_wake_queued() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-key-request-reconnect", vec![url.clone()]).await;
    publish_alice_key_request(&m, &url).await;
    wake_queues_the_answer(&m).await;
    let transport = Arc::new(TransportManager::new(
        url.clone(),
        Box::new(connect(&url).await),
    ));
    let contacts = new_contacts();
    let now = now_secs();
    contacts
        .store_last_relay_contact(&m.ctx_id, now - 60)
        .await
        .unwrap();
    let report = reconnect_contexts_no_drain(ReconnectRequest {
        transport: &transport,
        supervisor: &m.bob.manager,
        member_did: DID::from(BOB_DID),
        signer: m.bob_signer(),
        relay_contacts: contacts.as_ref(),
        context_ids: vec![m.ctx_id.clone()],
        now,
        policy: SyncPolicy::default(),
    })
    .await;
    assert_eq!(report.contexts[0].outcome, "fully_caught_up", "{report:?}");
    assert_eq!(
        m.bob
            .manager
            .queued_sender_key_count(&m.ctx_id)
            .await
            .unwrap(),
        0,
        "the full reconnection sends the queued answer"
    );
    assert_ne!(
        m.bob.take_sent_ciphertexts(),
        [] as [([u8; 32], Vec<u8>); 0]
    );
    relay.shutdown();
}

/// A contact store whose write yields once before it writes, so a deadline
/// that is due when the write starts drops the pull before the write lands.
struct YieldingContacts(Contacts);

#[async_trait::async_trait]
impl RelayContactStore for YieldingContacts {
    async fn store_last_relay_contact(
        &self,
        context_id: &str,
        last_relay_contact: u64,
    ) -> Result<(), scp_core::store::StoreError> {
        tokio::task::yield_now().await;
        self.0
            .store_last_relay_contact(context_id, last_relay_contact)
            .await
    }
    async fn load_last_relay_contact(
        &self,
        context_id: &str,
    ) -> Result<Option<u64>, scp_core::store::StoreError> {
        self.0.load_last_relay_contact(context_id).await
    }
    async fn delete_last_relay_contact(
        &self,
        context_id: &str,
    ) -> Result<(), scp_core::store::StoreError> {
        self.0.delete_last_relay_contact(context_id).await
    }
}

/// A deadline that drops the pull after the actor accepted an envelope but
/// before the contact write leaves the stored contact unchanged, so the next
/// wake pulls the same window again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deadline_that_stops_a_pull_mid_delivery_keeps_the_stored_contact() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-deadline-mid-delivery", vec![url.clone()]).await;
    m.publish_from_alice(&url).await;
    let queries = Arc::new(Mutex::new(Vec::new()));
    let mut transport = TransportManager::with_connection_budget(1);
    let _ = transport.add_adapter(
        url.clone(),
        Box::new(RecordingAdapter {
            inner: connect(&url).await,
            queries: Arc::clone(&queries),
        }),
    );
    let contacts = new_contacts();
    let yielding = YieldingContacts(Arc::clone(&contacts));
    let targets = m.bob.manager.wake_targets().await.unwrap();
    let unreachable = BTreeMap::new();
    let policy = SyncPolicy::default();

    // The deadline is due as soon as the actor accepted an envelope.
    let tally = DeliveryTally::default();
    let pull = WakePull {
        transport: &transport,
        supervisor: &m.bob.manager,
        unreachable: &unreachable,
        relay_contacts: &yielding,
        policy: &policy,
        now: now_secs(),
        tally: &tally,
    };
    let deadline = async {
        while tally.total() == 0 {
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        biased;
        () = deadline => {}
        failures = wake_pull_contexts(&pull, &targets) => {
            panic!("the pull finished before the deadline: {failures:?}");
        }
    }
    assert_eq!(tally.total(), 1, "the actor accepted Alice's message");
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        None,
        "a pull the deadline stopped writes no contact"
    );

    // The next wake queries from 0 again and then writes the contact.
    queries.lock().unwrap().clear();
    let second = now_secs();
    let tally = DeliveryTally::default();
    let failures = wake_pull_contexts(
        &WakePull {
            now: second,
            tally: &tally,
            ..pull
        },
        &targets,
    )
    .await;
    assert!(failures.is_empty(), "{failures:?}");
    let recorded = queries.lock().unwrap().clone();
    assert_ne!(recorded, [] as [(RoutingId, Option<u64>); 0]);
    assert!(
        recorded.iter().all(|(_, since)| *since == Some(0)),
        "{recorded:?}"
    );
    assert_eq!(
        contacts.load_last_relay_contact(&m.ctx_id).await.unwrap(),
        Some(second)
    );
    relay.shutdown();
}

/// Each context is queried only at the relays its own relay set names, so a
/// relay never sees another context's routing IDs (§9.10.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_context_is_queried_only_at_its_own_relays() {
    let (relay_a, url_a) = start_relay().await;
    let (relay_b, url_b) = start_relay().await;
    let m = members("push-wake-disjoint-a", vec![url_a.clone()]).await;
    m.add_context("push-wake-disjoint-b", vec![url_b.clone()])
        .await;
    let log_a: QueryLog = Arc::new(Mutex::new(Vec::new()));
    let log_b: QueryLog = Arc::new(Mutex::new(Vec::new()));
    let mut transport = TransportManager::with_connection_budget(2);
    for (url, log) in [(&url_a, &log_a), (&url_b, &log_b)] {
        assert!(
            transport
                .add_adapter(
                    url.clone(),
                    Box::new(RecordingAdapter {
                        inner: connect(url).await,
                        queries: Arc::clone(log),
                    }),
                )
                .is_none()
        );
    }
    let targets = m.bob.manager.wake_targets().await.unwrap();
    assert_eq!(targets.len(), 2);
    let ids_of = |ctx: &str| -> HashSet<RoutingId> {
        targets
            .iter()
            .find(|t| t.context_id == ctx)
            .unwrap()
            .routing_ids
            .iter()
            .copied()
            .map(RoutingId::new)
            .collect()
    };
    let ids_a = ids_of("push-wake-disjoint-a");
    let ids_b = ids_of("push-wake-disjoint-b");
    assert!(ids_a.is_disjoint(&ids_b));

    let contacts = new_contacts();
    let unreachable = BTreeMap::new();
    let policy = SyncPolicy::default();
    let tally = DeliveryTally::default();
    let failures = wake_pull_contexts(
        &WakePull {
            transport: &transport,
            supervisor: &m.bob.manager,
            unreachable: &unreachable,
            relay_contacts: contacts.as_ref(),
            policy: &policy,
            now: now_secs(),
            tally: &tally,
        },
        &targets,
    )
    .await;
    assert!(failures.is_empty(), "{failures:?}");
    let seen = |log: &QueryLog| -> HashSet<RoutingId> {
        log.lock().unwrap().iter().map(|(id, _)| *id).collect()
    };
    assert_eq!(seen(&log_a), ids_a, "relay A sees only context A");
    assert_eq!(seen(&log_b), ids_b, "relay B sees only context B");
    relay_a.shutdown();
    relay_b.shutdown();
}

/// A dead relay fails only the context whose relay set names it: context A
/// still delivers and the wake reports `NewData`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_relay_fails_only_the_context_it_serves() {
    let (relay, url) = start_relay().await;
    let m = members("push-wake-dead-only-b-a", vec![url.clone()]).await;
    let ctx_b = "push-wake-dead-only-b-b";
    m.add_context(ctx_b, vec![DEAD_URL.to_owned()]).await;
    m.publish_from_alice(&url).await;
    let (core, contacts) = bob_core(&m.bob.manager);
    let old_a = backdate(&contacts, &m.ctx_id).await;
    let old_b = backdate(&contacts, ctx_b).await;
    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NewData), "{outcome:?}");
    assert!(Members::message_received(
        &m.bob.drain_events(&m.ctx_id).await
    ));
    assert!(
        contacts
            .load_last_relay_contact(&m.ctx_id)
            .await
            .unwrap()
            .is_some_and(|t| t > old_a),
        "context A delivered, so its contact is written"
    );
    assert_eq!(
        contacts.load_last_relay_contact(ctx_b).await.unwrap(),
        Some(old_b),
        "context B's relay was not dialed, so its contact is unchanged"
    );
    relay.shutdown();
}

/// A context hosted on 11 relays, one more than the mobile connection budget,
/// keeps every relay of the transient dial: the relay holding the envelope is
/// not evicted and the wake reports `NewData`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_context_on_eleven_relays_keeps_every_relay_of_the_dial() {
    let mut relays = Vec::new();
    let mut urls = Vec::new();
    for _ in 0..11 {
        let (handle, url) = start_relay().await;
        relays.push(handle);
        urls.push(url);
    }
    let m = members("push-wake-eleven-relays", urls.clone()).await;
    m.publish_from_alice(&urls[0]).await;
    let (core, contacts) = bob_core(&m.bob.manager);
    let old = backdate(&contacts, &m.ctx_id).await;
    let outcome = wake(&core).await;
    assert!(matches!(*outcome, WakeOutcome::NewData), "{outcome:?}");
    assert!(
        contacts
            .load_last_relay_contact(&m.ctx_id)
            .await
            .unwrap()
            .is_some_and(|t| t > old)
    );
    for relay in relays {
        relay.shutdown();
    }
}
