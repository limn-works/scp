//! Receive-side and reset tests for a membership Commit (spec 07 §7.3.1.1;
//! spec 09 §9.10.4.1; ADR-066 decisions 7 and 11; story PUSH-030).
//!
//! Alice and Bob are a real two-party MLS pair (`stand_up_two_party`), each in
//! a `ClassSCell` with production `ActorDeps` over a snapshot store. Carol
//! holds only `KeyPackage`s: Alice adds her leaf and Bob merges that Commit, so
//! Bob's tree holds Carol's leaf. Each received Commit goes through the
//! production `MessagingCommand::DeliverIncoming` handler, and each reset
//! through the production `execute_reset_member`.
//!
//! - A processed Remove Commit changes only the rotation trigger and the
//!   removed DID's registry record (07 §7.3.1.1 step 3: membership and role
//!   change only from verified leaves, story SCP-330).
//! - A reset is one Commit and one epoch, refused before any MLS mutation
//!   when its `KeyPackage` is missing or names another DID (07 §7.3.1.1 step
//!   1.6; ADR-066 decision 11).
//! - A non-committer that processes a reset records no rotation trigger (09
//!   §9.10.4.1 "Membership-change criterion": one leaf of the DID before and
//!   after is no change).
//! - A member that processes its own removal discards its query-only list and
//!   records no trigger.

#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use openmls::prelude::tls_codec::Serialize as _;
use scp_clock::SystemClock;
use scp_did::DID;
use scp_protocol::context::builder::{ContextCreationError, ReceiveFloor};
use scp_protocol::context::params::{ContextParams, PseudonymRotationPolicy};
use scp_protocol::context::roles::Capability;
use scp_protocol::context::{ContextError, ContextState};
use scp_protocol::crypto::sender_keys::{MAX_EPOCH_ADVANCE, SenderKey};

use scp_runtime_core::context::ContextHandle;
use scp_runtime_core::context::actor::class_s::ClassSCell;
use scp_runtime_core::context::actor::deps::ActorDeps;
use scp_runtime_core::context::actor::pseudonym_rotation::PseudonymRotationState;
use scp_runtime_core::context::actor::state::PerContextState;
use scp_runtime_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use scp_runtime_core::context::persistence::ContextPersistence;
use scp_runtime_core::context::shared::governance::CommitMeta;
use scp_runtime_core::context::state::{ContextSnapshot, context_id_to_bytes};
use scp_runtime_core::context::supervisor::supervisor::Supervisor;
use scp_runtime_governance::testing_access::execute_reset_member;

const ALICE: &str = "did:dht:z6MkAliceProcessedCommitAliceProcessedCo1";
const BOB: &str = "did:dht:z6MkBobProcessedCommitBobProcessedCommitB1";
const CAROL: &str = "did:dht:z6MkCarolProcessedCommitCarolProcessedC1";
const DAVE: &str = "did:dht:z6MkDaveProcessedCommitDaveProcessedCom1";

type PersistErr = Box<dyn std::error::Error + Send + Sync>;

/// The last snapshot persisted per context.
#[derive(Default)]
struct Store(DashMap<String, ContextSnapshot>);

impl Store {
    fn snapshot(&self, ctx: &str) -> Option<ContextSnapshot> {
        self.0.get(ctx).map(|s| s.value().clone())
    }
}

struct SharedStore(Arc<Store>);

#[async_trait::async_trait]
impl ContextPersistence for SharedStore {
    async fn persist_context(&self, id: &str, s: &ContextSnapshot) -> Result<(), PersistErr> {
        self.0.0.insert(id.to_owned(), s.clone());
        Ok(())
    }
    async fn load_context(&self, id: &str) -> Result<Option<ContextSnapshot>, PersistErr> {
        Ok(self.0.snapshot(id))
    }
    async fn delete_context(&self, id: &str) -> Result<(), PersistErr> {
        self.0.0.remove(id);
        Ok(())
    }
    async fn list_persisted_contexts(&self) -> Result<Vec<String>, PersistErr> {
        Ok(self.0.0.iter().map(|e| e.key().clone()).collect())
    }
}

/// Every `send_message` payload, keyed by send order.
#[derive(Default)]
struct Sent {
    next: AtomicU64,
    payloads: DashMap<u64, Vec<u8>>,
}

impl Sent {
    fn push(&self, payload: Vec<u8>) {
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        self.payloads.insert(n, payload);
    }

    fn take(&self) -> Vec<Vec<u8>> {
        let mut keys: Vec<u64> = self.payloads.iter().map(|e| *e.key()).collect();
        keys.sort_unstable();
        keys.into_iter()
            .filter_map(|k| self.payloads.remove(&k).map(|(_, v)| v))
            .collect()
    }
}

struct RecordingTransport(Arc<Sent>);

#[async_trait::async_trait]
impl ContextTransportProvider for RecordingTransport {
    fn is_connected(&self) -> bool {
        true
    }
    async fn publish_context(
        &self,
        _id: &[u8; 32],
        _params: &ContextParams,
    ) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn delete_published(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn send_message(
        &self,
        _id: &[u8; 32],
        payload: &[u8],
        _ttl: scp_protocol::envelope::outer::BlobTtl,
    ) -> Result<(), ContextError> {
        self.0.push(payload.to_vec());
        Ok(())
    }
}

struct OkEventLog;

#[async_trait::async_trait]
impl ContextEventLogProvider for OkEventLog {
    fn event_log_entries(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError> {
        Ok(None)
    }

    fn event_log_numbering(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
        // This log is never pruned, so no prune renumbered it.
        Ok(scp_event_log::LogNumbering::Original)
    }

    async fn init_event_log(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn append_event(
        &self,
        _id: &[u8; 32],
        _event: scp_event_log::EventType,
        _actor: &str,
        _payload: scp_event_log::EventPayload,
        _timestamp_secs: u64,
    ) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn destroy_event_log(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
}

/// Every appended leaf as `(event type, payload bytes)`. `std::sync::RwLock`
/// is the one shared lock the runtime's clippy `disallowed-types` list admits.
type Leaves = Arc<std::sync::RwLock<Vec<(scp_event_log::EventType, Vec<u8>)>>>;

/// An event log that records every appended leaf, so a test can decode the
/// payload a production emit site wrote.
struct RecordingEventLog(Leaves);

#[async_trait::async_trait]
impl ContextEventLogProvider for RecordingEventLog {
    fn event_log_entries(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError> {
        Ok(None)
    }

    fn event_log_numbering(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
        // This log is never pruned, so no prune renumbered it.
        Ok(scp_event_log::LogNumbering::Original)
    }

    async fn init_event_log(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
    async fn append_event(
        &self,
        _id: &[u8; 32],
        event: scp_event_log::EventType,
        _actor: &str,
        payload: scp_event_log::EventPayload,
        _timestamp_secs: u64,
    ) -> Result<(), ContextCreationError> {
        self.0
            .write()
            .expect("recorded leaves lock")
            .push((event, payload.data));
        Ok(())
    }
    async fn destroy_event_log(&self, _id: &[u8; 32]) -> Result<(), ContextCreationError> {
        Ok(())
    }
}

/// One member: its cell, production deps, snapshot store and sent payloads.
struct Member {
    cell: ClassSCell,
    deps: ActorDeps,
    /// The supervisor; held so the deps' weak handle to it stays live.
    sup: Arc<Supervisor>,
    store: Arc<Store>,
    sent: Arc<Sent>,
}

async fn member_deps(
    did: &str,
    crypto: Arc<scp_runtime_core::crypto::mls::provider::NodeMlsFactory>,
) -> (ActorDeps, Arc<Supervisor>, Arc<Store>, Arc<Sent>) {
    let store = Arc::new(Store::default());
    let sent = Arc::new(Sent::default());
    let mls_storage: Arc<
        dyn scp_runtime_types::crypto::mls::storage_adapter::OpenMlsStorageAdapter,
    > = Arc::new(
        scp_runtime_types::crypto::mls::storage_adapter::SpawnBlockingStorageAdapter::new(
            Arc::new(scp_platform::in_memory::InMemoryStorage::new()),
        ),
    );
    let supervisor = Supervisor::with_providers(
        crypto,
        Box::new(RecordingTransport(Arc::clone(&sent))),
        Box::new(OkEventLog),
        scp_runtime_core::crypto::mls::two_party_test_support::pair_resolver_for_test(ALICE, BOB),
        Some(Box::new(SharedStore(Arc::clone(&store)))),
        None,
        None,
        None,
        mls_storage,
        crate::test_support::test_domain_handlers(),
    );
    supervisor.register_local_did(DID::from(did)).await;
    let deps = supervisor
        .build_actor_deps_loaded(&DID::from(did))
        .await
        .expect("build actor deps");
    (deps, supervisor, store, sent)
}

/// The membership-only rotation policy.
const fn membership_policy() -> PseudonymRotationPolicy {
    PseudonymRotationPolicy {
        interval_secs: None,
        on_membership_change: true,
    }
}

/// Makes `state` active under the membership-only policy, with a genesis
/// ceiling holding `messages:read` and `messages:write`, and `members` as
/// members whose `member` role gives `messages:write`.
fn activate(state: &mut PerContextState, members: &[&str]) {
    let mut params = state.handle.params().clone();
    params.pseudonym_rotation = Some(membership_policy());
    params.ceiling = vec![Capability::MessagesRead, Capability::MessagesWrite];
    // The fixture's admin creates the context, so genesis names an admin.
    state.role_state = scp_protocol::context::roles::ContextRoleState::from_genesis(
        state.handle.context_id(),
        state.role_state.admin().to_owned(),
        &params,
        &scp_clock::SystemClock,
    )
    .expect("genesis role state");
    state.handle = ContextHandle::new(
        state.handle.context_id().to_owned(),
        scp_protocol::context::GenesisParams::encode(&params).expect("genesis c"),
    );
    state
        .handle
        .transition_to(&ContextState::Active)
        .expect("activate the context");
    for did in members {
        seed_member(state, did);
    }
}

fn seed_member(state: &mut PerContextState, did: &str) {
    state
        .membership
        .add_member(DID::from(did), "member".to_owned(), Vec::new());
    state.members.insert(DID::from(did));
    state.role_state.insert_member_for_test((*did).to_owned());
    state
        .role_state
        .system_assign_role(did, "member", &scp_clock::SystemClock)
        .unwrap();
}

/// A fresh TLS-serialized `KeyPackage` for `did`.
fn key_package(did: &str) -> Vec<u8> {
    let credential =
        scp_mls::ScpCredential::new(did.to_owned(), None, scp_did::SigningKeyId::Active)
            .expect("credential");
    let (bundle, _signer, _provider) = scp_mls::group::generate_key_package_with_context_params(
        &credential,
        &scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
            .expect("an MLKEM1024-P384 key pair generates")
            .0,
        &SystemClock,
    )
    .expect("key package");
    bundle
        .key_package()
        .tls_serialize_detached()
        .expect("serialize key package")
}

fn epoch(state: &PerContextState) -> u64 {
    state
        .mode
        .crypto_for_test()
        .and_then(|c| c.mls_group.as_ref())
        .expect("an encrypted group")
        .epoch()
        .expect("epoch")
}

/// Whether `state`'s tree holds a leaf whose credential names `did`.
fn holds_leaf(state: &PerContextState, did: &str) -> bool {
    state
        .mode
        .crypto_for_test()
        .and_then(|c| c.mls_group.as_ref())
        .expect("an encrypted group")
        .members()
        .expect("members")
        .iter()
        .any(|m| {
            openmls::prelude::BasicCredential::try_from(m.credential.clone())
                .ok()
                .and_then(|b| scp_mls::credential::ScpCredential::from_bytes(b.identity()).ok())
                .is_some_and(|c| c.did == did)
        })
}

/// Delivers `blob` through the production `DeliverIncoming` handler.
async fn deliver(
    member: &mut Member,
    ctx: &str,
    blob: Vec<u8>,
) -> Result<scp_runtime_core::context::actor::commands::DeliverOutcome, ContextError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let _outcome = crate::handler::dispatch(
        &mut member.cell,
        &member.deps,
        scp_runtime_core::context::actor::commands::MessagingCommand::DeliverIncoming {
            context_id: ctx.to_owned(),
            envelope_bytes: blob,
            mode: scp_runtime_core::context::actor::commands::DeliveryMode::Live,
            reply: tx,
        },
    )
    .await;
    rx.await.expect("deliver reply")
}

/// Whether `bytes` decode as an MLS message carrying a Commit.
fn is_commit(bytes: &[u8]) -> bool {
    use openmls::prelude::{ContentType, MlsMessageBodyIn};
    let Ok(message) = scp_mls::wire::parse_mls_message_in(bytes) else {
        return false;
    };
    match message.extract() {
        MlsMessageBodyIn::PublicMessage(m) => m.content_type() == ContentType::Commit,
        MlsMessageBodyIn::PrivateMessage(m) => m.content_type() == ContentType::Commit,
        _ => false,
    }
}

/// Alice and Bob, each active with Alice, Bob and Carol as members, and
/// Carol's leaf in both trees: Alice added it, and Bob merged that Commit on
/// the raw receive path before his cell was built, so nothing persisted it and
/// Bob's rotation state starts with nothing pending.
async fn trio(ctx: &str) -> (Member, Member) {
    let scp_runtime_core::crypto::mls::two_party_test_support::TwoPartyPair {
        alice_provider,
        mut alice_state,
        bob_provider,
        mut bob_state,
        ctx_bytes,
        ..
    } = scp_runtime_core::crypto::mls::two_party_test_support::stand_up_two_party(
        ctx,
        ALICE,
        BOB,
        crate::test_support::test_domain_handlers(),
    );
    let (alice_deps, alice_sup, alice_store, alice_sent) = member_deps(ALICE, alice_provider).await;
    let (bob_deps, bob_sup, bob_store, bob_sent) = member_deps(BOB, bob_provider).await;

    let add = alice_state
        .add_member_for_test(CAROL, Some(&key_package(CAROL)), &SystemClock)
        .expect("Alice adds Carol")
        .commit_bytes;
    let dispatched = crate::helpers::decrypt_and_dispatch(
        &bob_deps,
        bob_state.mode.crypto_mut(),
        ctx,
        &ctx_bytes,
        &add,
        &std::collections::HashSet::new(),
    )
    .await
    .expect("Bob merges the add");
    assert!(matches!(
        dispatched,
        scp_runtime_core::context::shared::messaging::Dispatched::Commit { .. }
    ));

    activate(&mut alice_state, &[ALICE, BOB, CAROL]);
    activate(&mut bob_state, &[ALICE, BOB, CAROL]);
    assert!(holds_leaf(&alice_state, CAROL) && holds_leaf(&bob_state, CAROL));
    (
        Member {
            cell: ClassSCell::new_for_test(alice_state),
            deps: alice_deps,
            sup: alice_sup,
            store: alice_store,
            sent: alice_sent,
        },
        Member {
            cell: ClassSCell::new_for_test(bob_state),
            deps: bob_deps,
            sup: bob_sup,
            store: bob_store,
            sent: bob_sent,
        },
    )
}

async fn reset_carol(
    alice: &mut Member,
    ctx: &str,
    key_package: Option<&[u8]>,
) -> Result<scp_protocol::context::builder::AddMemberOutput, ContextError> {
    execute_reset_member(
        &mut alice.cell,
        &alice.deps,
        ctx,
        &DID::from(CAROL),
        "test reset",
        key_package,
        CommitMeta {
            pid: [0x30; 32],
            actor_did: ALICE,
            timestamp_secs: 1_700_000_000,
        },
    )
    .await
}

/// Seeds everything Bob can hold for Carol: a role assignment, an access key,
/// a read-exclusion entry, a registry record, a sequence-tracker entry at 4,
/// a sender key, a sender-epoch floor at 1 and a receive floor at (1, 4).
async fn seed_bob_for_carol(bob: &mut Member, ctx: &str, sender_key_ctx: &str) {
    let ctx_bytes = context_id_to_bytes(ctx);
    let carol_key = scp_protocol::crypto::access_keys::generate_access_key(ctx, CAROL);
    bob.cell
        .commit_class_s_keep(&bob.deps, ctx, |mut v| {
            let s = v.rest_mut();
            s.role_state.insert_member_for_test(CAROL.to_owned());
            s.role_state
                .system_assign_role(CAROL, "member", &scp_clock::SystemClock)
                .expect("an encrypted context defines the built-in member role");
            s.access_mut()
                .access_key_store
                .set(ctx, CAROL, carol_key.clone());
            s.access_mut().read_exclusion_list.insert(DID::from(CAROL));
            s.routing
                .peer_registry_mut()
                .expect("encrypted ⇒ registry")
                .insert(
                    DID::from(CAROL),
                    scp_protocol::context::pseudonym::PseudonymRecord {
                        routing_id: [0xC0; 32],
                        epoch: Some(0),
                    },
                );
            s.sequence_tracker.advance(ctx, CAROL, 4, 1_700_000_000);
            s.mode
                .crypto_mut()
                .expect("encrypted")
                .sender_key_store
                .set_unchecked(sender_key_ctx, CAROL, SenderKey::from_bytes([0xC5; 32]));
            Ok(())
        })
        .await
        .expect("seed Bob's state for Carol");
    bob.sup
        .check_and_advance_sender_epoch_for_test(&ctx_bytes, CAROL, 1, MAX_EPOCH_ADVANCE)
        .expect("seed Carol's sender-epoch floor");
    bob.sup
        .check_and_advance_recv_sequence_for_test(
            &ctx_bytes,
            CAROL,
            ReceiveFloor {
                epoch: 1,
                sequence: 4,
            },
            MAX_EPOCH_ADVANCE,
        )
        .expect("seed Carol's receive floor");
}

/// Spec 07 §7.3.1.1 step 3 and "Fail closed": Bob processes a Remove Commit
/// Alice committed for Carol. His persisted snapshot keeps Carol's membership,
/// role, capability, access key and read exclusion, and his sender key,
/// sequence tracker and anti-replay floors for Carol are unchanged; the same
/// snapshot holds the rotation trigger and no registry record for Carol.
#[tokio::test]
async fn a_received_remove_commit_changes_only_the_trigger_and_the_registry_record() {
    let ctx = "processed-remove-commit-tears-down-nothing";
    let ctx_bytes = context_id_to_bytes(ctx);
    let sender_key_ctx = hex::encode(scp_protocol::context::context_id_bytes(ctx));
    let (mut alice, mut bob) = trio(ctx).await;

    seed_bob_for_carol(&mut bob, ctx, &sender_key_ctx).await;
    let seeded = bob.store.snapshot(ctx).expect("the seed persisted");
    assert!(
        !seeded
            .pseudonym_rotation
            .membership_change_pending_for_test()
    );

    let remove = alice
        .cell
        .commit_class_s_keep(&alice.deps, ctx, |mut v| {
            v.rest_mut().remove_member(ALICE, CAROL, &SystemClock)
        })
        .await
        .expect("Alice removes Carol's leaf")
        .commit_bytes;
    let epoch_before = epoch(&bob.cell);
    deliver(&mut bob, ctx, remove)
        .await
        .expect("Bob processes the Remove Commit");
    assert_eq!(epoch(&bob.cell), epoch_before + 1, "Bob merged the Commit");
    assert!(!holds_leaf(&bob.cell, CAROL), "Carol's leaf is gone");

    let after = bob.store.snapshot(ctx).expect("the Commit persisted");
    assert!(
        after
            .pseudonym_rotation
            .membership_change_pending_for_test(),
        "the processed Commit records the rotation trigger"
    );
    assert!(
        !after
            .routing
            .peer_registry()
            .expect("encrypted ⇒ registry")
            .contains_key(&DID::from(CAROL)),
        "the processed Commit deletes Carol's registry record"
    );
    assert!(after.membership.contains(CAROL), "membership kept");
    assert!(after.role_state.members.contains(CAROL), "role member kept");
    let after_roles = after
        .rebuild_role_state()
        .expect("the persisted role state restores");
    assert_eq!(
        after_roles.assignment(CAROL).map(|a| a.role_name.as_str()),
        Some("member"),
        "role assignment kept"
    );
    assert!(
        after_roles.member_has_capability(CAROL, &Capability::MessagesWrite),
        "capability kept"
    );
    assert!(
        after.access_key_store.get(ctx, CAROL).is_some(),
        "access key kept"
    );
    assert!(
        after.read_exclusion_list.contains(&DID::from(CAROL)),
        "read exclusion kept"
    );

    // The sender key, sequence tracker and floors are not in the snapshot's
    // plain fields; they are read where they live.
    let crypto = bob.cell.mode.crypto_for_test().expect("encrypted");
    assert_eq!(
        crypto
            .sender_key_store
            .get(&sender_key_ctx, CAROL)
            .map(|k| *k.as_bytes()),
        Some([0xC5; 32]),
        "sender key kept"
    );
    assert_eq!(
        bob.cell.sequence_tracker.last_seen_sequence(ctx, CAROL),
        Some(4),
        "sequence tracker kept"
    );
    assert!(
        bob.sup
            .export_sender_key_epochs_for_test(&ctx_bytes)
            .contains(&(CAROL.to_owned(), 1)),
        "sender-epoch floor kept"
    );
    assert!(
        bob.sup
            .export_recv_sequence_floors_for_test(&ctx_bytes)
            .contains(&(
                CAROL.to_owned(),
                ReceiveFloor {
                    epoch: 1,
                    sequence: 4
                }
            )),
        "receive floor kept"
    );
}

/// Spec 07 §7.3.1.1 step 1.6 and ADR-066 decision 11: a reset is one Commit
/// that removes Carol's leaf and adds her fresh one. Alice's group advances by
/// exactly one epoch, the reset persists, and exactly one of her sends is an
/// MLS Commit: the one the reset returned.
#[tokio::test]
async fn a_reset_is_one_commit_and_one_epoch() {
    let ctx = "reset-is-one-commit";
    let (mut alice, _bob) = trio(ctx).await;
    let epoch_before = epoch(&alice.cell);
    let _ = alice.sent.take();

    let output = reset_carol(&mut alice, ctx, Some(&key_package(CAROL)))
        .await
        .expect("the reset commits");

    assert_eq!(epoch(&alice.cell), epoch_before + 1, "one epoch");
    assert!(holds_leaf(&alice.cell, CAROL), "Carol holds her fresh leaf");
    assert!(
        !output.welcome_bytes.is_empty(),
        "a Welcome for the fresh leaf"
    );
    let sent = alice.sent.take();
    let commits: Vec<&Vec<u8>> = sent.iter().filter(|s| is_commit(s)).collect();
    assert_eq!(commits.len(), 1, "exactly one Commit is broadcast");
    assert_eq!(commits[0], &output.commit_bytes);
    assert!(
        alice.store.snapshot(ctx).is_some(),
        "the reset persisted once its Commit merged"
    );
}

/// Spec 07 §7.3.1.1 step 1.6: a `ResetMember` for Carol derives exactly one
/// `MemberReset` leaf, `[Carol, nil, nil, ""]`; an admin-initiated reset has
/// no requested epoch, no counter, and no requester's reason (the action's own
/// reason travels in the `GovernanceActionExecuted` leaf's `action_bytes`).
#[tokio::test]
async fn a_reset_appends_one_member_reset_leaf_naming_the_reset_member() {
    let ctx = "reset-appends-member-reset-leaf";
    let (mut alice, _bob) = trio(ctx).await;
    let leaves: Leaves = Arc::new(std::sync::RwLock::new(Vec::new()));
    alice.deps.event_log = Arc::new(RecordingEventLog(Arc::clone(&leaves)));

    reset_carol(&mut alice, ctx, Some(&key_package(CAROL)))
        .await
        .expect("the reset commits");

    let leaves = leaves.read().expect("recorded leaves lock").clone();
    let resets: Vec<&Vec<u8>> = leaves
        .iter()
        .filter(|(t, _)| *t == scp_event_log::EventType::MemberReset)
        .map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(resets.len(), 1, "exactly one MemberReset leaf");
    let payload: scp_event_log::payload::MemberResetPayload =
        scp_event_log::payload::decode_payload(&scp_event_log::EventPayload {
            data: resets[0].clone(),
        })
        .expect("the leaf decodes as MemberResetPayload");
    assert_eq!(
        payload,
        scp_event_log::payload::MemberResetPayload {
            subject_did: CAROL.to_owned(),
            last_known_epoch: None,
            reset_counter: None,
            reason: String::new(),
        }
    );
}

/// ADR-066 decision 7: a reset without a `KeyPackage`, or with one that names
/// another DID, is refused with `InvalidKeyPackage` before any MLS mutation.
/// The epoch and the cell's mutation epoch are unchanged, nothing is
/// persisted, and nothing is sent.
#[tokio::test]
async fn a_reset_without_the_targets_key_package_changes_nothing() {
    let ctx = "reset-refused-without-key-package";
    let (mut alice, _bob) = trio(ctx).await;
    let epoch_before = epoch(&alice.cell);
    let mutation_before = alice.cell.mutation_epoch();
    assert!(alice.store.snapshot(ctx).is_none(), "nothing persisted yet");
    let _ = alice.sent.take();

    let dave = key_package(DAVE);
    for key_package in [None, Some(dave.as_slice())] {
        let refused = reset_carol(&mut alice, ctx, key_package).await;
        assert!(
            matches!(refused, Err(ContextError::InvalidKeyPackage(_))),
            "{refused:?}"
        );
        assert_eq!(epoch(&alice.cell), epoch_before, "the epoch is unchanged");
        assert_eq!(alice.cell.mutation_epoch(), mutation_before);
        assert!(alice.store.snapshot(ctx).is_none(), "nothing persisted");
        assert!(alice.sent.take().is_empty(), "nothing broadcast");
    }
}

/// Spec 09 §9.10.4.1 "Membership-change criterion": Bob processes Alice's
/// real reset Commit for Carol. Carol holds one leaf before and after, so Bob
/// records no rotation trigger: his persisted rotation state is the one he
/// held before the Commit, with nothing due.
#[tokio::test]
async fn a_non_committer_records_no_rotation_for_a_reset() {
    let ctx = "reset-records-no-rotation";
    let (mut alice, mut bob) = trio(ctx).await;
    let rotation_before: PseudonymRotationState = bob.cell.class_s().pseudonym_rotation.clone();
    assert!(!rotation_before.membership_change_pending_for_test());

    let output = reset_carol(&mut alice, ctx, Some(&key_package(CAROL)))
        .await
        .expect("the reset commits");
    let epoch_before = epoch(&bob.cell);
    deliver(&mut bob, ctx, output.commit_bytes)
        .await
        .expect("Bob processes the reset Commit");

    assert_eq!(epoch(&bob.cell), epoch_before + 1, "Bob merged the Commit");
    assert!(holds_leaf(&bob.cell, CAROL));
    // Nothing persisted Bob's state before this Commit, so this snapshot is
    // the one the processed Commit wrote.
    let persisted = bob.store.snapshot(ctx).expect("the Commit persisted");
    assert_eq!(
        persisted.pseudonym_rotation, rotation_before,
        "the persisted trigger is unchanged"
    );
    assert!(
        !persisted
            .pseudonym_rotation
            .rotation_due(Some(&membership_policy()), 0),
        "no rotation is due, so the rotation arm signals none"
    );
}

/// Spec 09 §9.10.4.1 "Record lifetime": Bob processes the real Commit Alice
/// committed to remove him. He discards his query-only list and his pending
/// announcement, and records no rotation trigger, persisted with the Commit.
#[tokio::test]
async fn the_removed_member_discards_its_rotation_state_and_records_no_rotation() {
    let ctx = "processed-own-removal";
    let (mut alice, mut bob) = trio(ctx).await;
    bob.cell
        .commit_class_s_keep(&bob.deps, ctx, |mut v| {
            v.rest_mut()
                .class_s_mut()
                .pseudonym_rotation
                .record_rotation(0, [0xB9; 32], Some(&membership_policy()), 1_700_000_000)
                .expect("record Bob's rotation");
            Ok(())
        })
        .await
        .expect("seed Bob's rotation");
    let seeded = bob.store.snapshot(ctx).expect("the seed persisted");
    assert_ne!(
        seeded.pseudonym_rotation.query_only,
        [] as [scp_runtime_core::context::actor::pseudonym_rotation::QueryOnlyRoutingId; 0]
    );
    assert!(seeded.pseudonym_rotation.announce_pending());

    let remove = alice
        .cell
        .commit_class_s_keep(&alice.deps, ctx, |mut v| {
            v.rest_mut().remove_member(ALICE, BOB, &SystemClock)
        })
        .await
        .expect("Alice removes Bob's leaf")
        .commit_bytes;
    deliver(&mut bob, ctx, remove)
        .await
        .expect("Bob processes his own removal");

    let persisted = bob.store.snapshot(ctx).expect("the Commit persisted");
    assert!(
        persisted.pseudonym_rotation.query_only.is_empty(),
        "the query-only list is discarded"
    );
    assert!(
        !persisted.pseudonym_rotation.announce_pending(),
        "the pending announcement is discarded"
    );
    assert!(
        !persisted
            .pseudonym_rotation
            .membership_change_pending_for_test(),
        "a member's own removal records no rotation"
    );
}

/// A genesis field's name and the change of it a hostile proposal makes.
type GenesisChange = (
    &'static str,
    fn(&mut scp_protocol::context::ActorContextExtension),
);

/// Spec 05 §5.13.3 rule 11, genesis half: Alice commits a `GroupContextExtensions`
/// proposal whose `0xFF02` is `change` applied to the committed extension, or
/// that omits `0xFF02` when `change` is `None`, through the test-only hostile
/// builder (SCP's committer API builds no such proposal). Bob refuses it with
/// `GenesisExtensionChanged` naming the changed field, or with
/// `ContextExtensionRemoved` when `change` is `None`, as
/// [`assert_bob_refuses_hostile_commit`] checks.
async fn assert_bob_refuses_genesis_change(ctx: &str, change: Option<GenesisChange>) {
    let field = change.map(|(field, _)| field);
    Box::pin(assert_bob_refuses_hostile_commit(
        ctx,
        |committed, alice_group, block| {
            let data = change.map(|(_, change)| {
                let mut proposed = committed.clone();
                change(&mut proposed);
                assert_ne!(&proposed, committed, "the proposal changes the extension");
                proposed.to_canonical_bytes().expect("JCS")
            });
            scp_mls::group::hostile_group_context_extensions_commit(alice_group, data, block)
        },
        |refused| {
            field.map_or_else(
                || matches!(refused, ContextError::ContextExtensionRemoved),
                |field| {
                    matches!(
                        refused,
                        ContextError::GenesisExtensionChanged(
                            scp_protocol::context::ScpContextBindingError::GenesisFieldChanged {
                                field: changed
                            }
                        ) if *changed == field
                    )
                },
            )
        },
    ))
    .await;
}

/// Spec 05 §5.13.3 rule 11: Alice builds a Commit with `build` from the
/// committed `0xFF02` extension through a test-only hostile builder. Bob,
/// delivering it through the production `DeliverIncoming` handler, refuses
/// it with an error `refusal` accepts, and keeps his epoch, his event log,
/// his governance state and his group context's extension.
async fn assert_bob_refuses_hostile_commit(
    ctx: &str,
    build: impl FnOnce(
        &scp_protocol::context::ActorContextExtension,
        &mut scp_mls::ScpMlsGroup,
        &scp_mls::GovernanceLeafBlockInput<'_>,
    ) -> Result<Vec<u8>, scp_mls::MlsError>,
    refusal: impl Fn(&ContextError) -> bool,
) {
    let scp_runtime_core::crypto::mls::two_party_test_support::TwoPartyPair {
        mut alice_state,
        bob_provider,
        mut bob_state,
        ..
    } = scp_runtime_core::crypto::mls::two_party_test_support::stand_up_two_party(
        ctx,
        ALICE,
        BOB,
        crate::test_support::test_domain_handlers(),
    );
    let (mut bob_deps, bob_sup, bob_store, bob_sent) = member_deps(BOB, bob_provider).await;
    let leaves: Leaves = Arc::new(std::sync::RwLock::new(Vec::new()));
    bob_deps.event_log = Arc::new(RecordingEventLog(Arc::clone(&leaves)));
    activate(&mut bob_state, &[ALICE, BOB]);
    let committed = bob_state
        .group_context_extension_for_test()
        .expect("the extension reads")
        .expect("the pair's group carries 0xFF02");
    let alice_group = alice_state
        .mode
        .crypto_mut()
        .and_then(|c| c.mls_group.as_mut())
        .expect("Alice's group");
    let commit = build(
        &committed,
        alice_group,
        &scp_mls::GovernanceLeafBlockInput::empty(ctx),
    )
    .expect("the hostile committer builds the Commit");

    let mut bob = Member {
        cell: ClassSCell::new_for_test(bob_state),
        deps: bob_deps,
        sup: bob_sup,
        store: bob_store,
        sent: bob_sent,
    };
    let epoch_before = epoch(&bob.cell);
    let roles_before = bob.cell.role_state.clone();
    let params_before = bob.cell.handle.params().clone();

    let refused = deliver(&mut bob, ctx, commit).await;
    assert!(
        refused.as_ref().err().is_some_and(&refusal),
        "expected the rule 11 refusal, got {refused:?}"
    );
    assert_eq!(epoch(&bob.cell), epoch_before, "Bob's epoch is unchanged");
    assert!(
        leaves.read().expect("recorded leaves lock").is_empty(),
        "Bob's event log is unchanged"
    );
    assert_eq!(
        bob.cell.role_state, roles_before,
        "roles, ceiling and admin unchanged"
    );
    assert_eq!(
        *bob.cell.handle.params(),
        params_before,
        "the governance policy and parameters are unchanged"
    );
    assert!(bob.store.snapshot(ctx).is_none(), "nothing persisted");
    assert_eq!(
        bob.cell
            .group_context_extension_for_test()
            .expect("the extension reads"),
        Some(committed),
        "Bob's group context keeps the committed extension"
    );
}

/// Rule 11: a Commit whose `GroupContextExtensions` proposal carries a
/// `0xFF02` that does not decode reaches the SDK as
/// `CommitContextExtensionUndecodable`, not as `CryptoFailed` text.
#[tokio::test]
async fn a_member_refuses_a_commit_whose_context_extension_does_not_decode() {
    Box::pin(assert_bob_refuses_hostile_commit(
        "r11-undecodable",
        |_, alice_group, block| {
            scp_mls::group::hostile_group_context_extensions_commit(
                alice_group,
                Some(b"not canonical json".to_vec()),
                block,
            )
        },
        |refused| {
            matches!(
                refused,
                ContextError::CommitContextExtensionUndecodable(
                    scp_protocol::context::ScpContextBindingError::DeserializationFailed(_)
                )
            )
        },
    ))
    .await;
}

/// Rule 11's `RequiredCapabilities` sentence: a Commit whose
/// `GroupContextExtensions` proposal keeps `0xFF02` and adds `0xFF03`, a type
/// every leaf supports, to `RequiredCapabilities` reaches the SDK as
/// `GroupContextExtensionsRefused(RequiredCapabilitiesChanged)`.
#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_required_capabilities() {
    use openmls::prelude::{Extension, ExtensionType, RequiredCapabilitiesExtension};
    Box::pin(assert_bob_refuses_hostile_commit(
        "r11-required-capabilities",
        |_, alice_group, block| {
            let mut extensions = alice_group.inner()?.extensions().clone();
            let required = extensions
                .required_capabilities()
                .expect("the founding group requires capabilities")
                .clone();
            let mut types = required.extension_types().to_vec();
            types.push(ExtensionType::Unknown(
                scp_mls::SCP_KEYPACKAGE_ATTESTATION_EXTENSION_TYPE,
            ));
            extensions
                .add_or_replace(Extension::RequiredCapabilities(
                    RequiredCapabilitiesExtension::new(
                        &types,
                        required.proposal_types(),
                        required.credential_types(),
                    ),
                ))
                .expect("replace RequiredCapabilities");
            scp_mls::group::hostile_extensions_commit(alice_group, extensions, block)
        },
        |refused| {
            matches!(
                refused,
                ContextError::GroupContextExtensionsRefused(
                    scp_protocol::context::GroupContextRefusal::RequiredCapabilitiesChanged
                )
            )
        },
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_ttl_secs() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-ttl-secs",
        Some(("ttl_secs", |e| e.ttl_secs = Some(7200))),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_promotion_policy_from_0_to_1() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-promotion-policy",
        Some(("promotion_policy", |e| e.promotion_policy = 1)),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_creation_timestamp_secs() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-creation-timestamp",
        Some(("creation_timestamp_secs", |e| {
            e.creation_timestamp_secs += 1;
        })),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_creator_did() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-creator-did",
        Some(("creator_did", |e| e.creator_did = DID::from(DAVE))),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_context_id() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-context-id",
        Some(("context_id", |e| {
            e.context_id = "another-context".to_owned();
        })),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_ceiling_policy_from_0_to_1() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-ceiling-policy",
        Some(("ceiling_policy", |e| e.ceiling_policy = 1)),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_context_mode_from_0_to_1() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-context-mode",
        Some(("context_mode", |e| e.context_mode = 1)),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_adds_a_parent_context_id() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-parent-ids",
        Some(("parent_context_ids", |e| {
            e.parent_context_ids.push("parent-context".to_owned());
        })),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_changes_parent_governance_hash() {
    Box::pin(assert_bob_refuses_genesis_change(
        "r11-parent-governance-hash",
        Some(("parent_governance_hash", |e| {
            e.parent_governance_hash = Some([0x5a; 32]);
        })),
    ))
    .await;
}

#[tokio::test]
async fn a_member_refuses_a_commit_that_omits_the_context_extension() {
    Box::pin(assert_bob_refuses_genesis_change("r11-omitted", None)).await;
}
