//! Shared two-party joined-pair bootstrap for actor-level crypto unit tests.
//!
//! [`stand_up_two_party`] stands up Alice (creator) and Bob (joiner) over the
//! REAL end-to-end join path — Bob reserves a `KeyPackage` from his own
//! `KeyPackageStoreActor`, Alice adds that KP on her OWNED actor state and emits
//! a Welcome, and Bob confirms the join at the PROVIDER level (the real fused
//! `ConfirmConsume` join → the joined `ScpMlsGroup`). It deliberately does NOT
//! drive the full [`Supervisor::spawn_actor_from_welcome`] entrypoint — this
//! fixture births the pair directly onto actor-owned state so consumers receive
//! ready-to-seal [`PerContextState`]s, not providers to move.
//!
//! ADR-049 #2148 (birth-into-actor) slice 2: the pair is born DIRECTLY onto
//! actor-owned [`PerContextState`] via the owned-return MLS constructors
//! ([`NodeMlsFactory::create_mls_group_with_context`] /
//! [`NodeMlsFactory::install_joined_group`]) plus the production
//! [`PerContextState::seed_encrypted_crypto_from_owned`] seed primitive — never
//! through a provider-resident insert + `take_crypto_state` round-trip. The
//! returned providers never own the per-context crypto. Each party's
//! DHKEM(P-256) identity wrapping key, held in custody, is returned beside its
//! state: Bob's is the one his supervisor loaded for his identity, which his
//! `KeyPackage` publishes in `0xFF01`.
//!
//! Alice creates the honest SCP context group (`0xFF02`) on her owned state and
//! adds Bob's reserved KP through the actor-native
//! [`PerContextState::add_member`]; Bob is driven through a real joiner
//! `Supervisor`. After the join, Bob PULLS Alice's sender key via the §9.16.2
//! request/response protocol answered through the ACTOR-native
//! [`ContextCryptoState::handle_sender_key_request`] (which emits the wrapped
//! `SenderKeyDistributionMessage::KeyResponse` envelope), so Bob can decrypt
//! Alice's application sends — the exact behaviour the H9 receive-ceiling
//! fixtures and the app-data / agent-binding pipeline fixtures depend on.
//!
//! The helper is SYNC (its callers are sync `#[test]` functions) and drives the
//! async join on an internal current-thread runtime. It returns a
//! [`TwoPartyPair`]: each [`PerContextState`] already OWNS its per-context
//! crypto (seeded from the owned constructor), beside each party's provider and
//! identity wrapping key.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// `spawn_actor_from_welcome` returns a deliberately large state-building future;
// this helper awaits it directly inside `block_on`, so allow the large-future
// lint module-wide rather than box the single call site.
#![allow(clippy::large_futures)]

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use scp_clock::Clock as _;
use scp_did::DID;
use scp_platform::KeyCustody;
use scp_platform::in_memory::InMemoryStorage;
use scp_platform::testing::InMemoryKeyCustody;
use scp_protocol::context::governance::KeyResolver;
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::{ActorContextExtension, ContextMode, ContextParams};
use scp_protocol::crypto::sender_keys::SenderKeyDistributionMessage;
use zeroize::Zeroizing;

use crate::context::actor::{ContextCryptoState, ContextModeState, PerContextState};
use crate::context::domains::DomainHandlers;
use crate::crypto::wrapping::{IdentityWrappingKey, test_wrapping_key};

use super::provider::NodeMlsFactory;
use crate::context::builder::{
    ContextEventLogProvider, ContextTransportProvider, NotConfiguredTransportProvider,
};
use crate::context::providers::event_log::MerkleEventLogProvider;
use crate::context::supervisor::Supervisor;
use crate::context::supervisor::key_package_actor::KeyPackageCommand;
use scp_runtime_types::crypto::mls::storage_adapter::{
    OpenMlsStorageAdapter, SpawnBlockingStorageAdapter,
};

/// Alice's (creator) fixed bundle-signing key. The bootstrap resolver maps
/// `alice_did` to its verifying key so the joiner can verify the creator-signed
/// invitation bundle.
// `pub` (crate-internal via the `pub(crate)` module ceiling) so the seam-level
// e2e tests can sign Alice's inner application envelope with the SAME key the
// pair resolver maps `alice_did` to.
#[must_use]
pub fn alice_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0xA1; 32])
}

/// Test-only reach into [`bob_signing_key`] for tests outside this crate.
/// Compiled only under `testing`, so no production or bridge build
/// reaches it (ADR-070 §4).
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn bob_signing_key_for_test() -> SigningKey {
    bob_signing_key()
}

/// Bob's (joiner) fixed #active key. Bob's custody imports THIS seed and the
/// resolver maps `bob_did` to its verifying key, so a bundle sealed to the
/// resolved #active opens with the identical private key.
// `pub(crate)` (crate-internal — seam-level e2e tests sign Bob's inner envelopes /
// sender-key requests with the SAME key the pair resolver maps `bob_did` to). The
// explicit `pub(crate)` keeps this test helper out of the source-text
// `check-cross-layer` gate with no PR-body exemption; `redundant_pub_crate` is a
// false positive because the enclosing `two_party_test_support` module is already
// `pub(crate)` yet the helper is reached crate-wide.
#[allow(clippy::redundant_pub_crate)]
#[must_use]
pub(crate) fn bob_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0xB0; 32])
}

/// Test-only reach into [`pair_resolver`] for tests outside this crate.
/// Compiled only under `testing`, so no production or bridge build
/// reaches it (ADR-070 §4).
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn pair_resolver_for_test(alice_did: &str, bob_did: &str) -> KeyResolver {
    pair_resolver(alice_did, bob_did)
}

/// The shared test resolver over `alice_did` / `bob_did`.
///
/// `#active` resolves to their fixed keys, `#agent` to other keys, all else
/// `None`. The joiner verifies the creator (`alice`) signature; the seal
/// addresses the invitee (`bob`) #active key. Seam-level e2e tests hand it to a
/// production `ActorDeps` as a real DID→key resolver (e.g. to verify a §9.16.2
/// sender-key request signature).
#[must_use]
pub(crate) fn pair_resolver(alice_did: &str, bob_did: &str) -> KeyResolver {
    scp_runtime_types::crypto::mls::test_support::role_resolver(&[
        (DID::from(alice_did), alice_signing_key()),
        (DID::from(bob_did), bob_signing_key()),
    ])
}

/// The joiner's legible context parameters (encrypted, single-admin) — the same
/// ceiling the creator commits into the group's `0xFF02` extension and the
/// joiner enforces on install.
fn joiner_params() -> ContextParams {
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
        ..ContextParams::for_test()
    }
}

/// Builds the creator-committed `scp_context_params` (`0xFF02`) extension for a
/// ROOT context from `params`, committing `creator_did` (rule 8) exactly the way
/// the creator write path does — so a matching-`params` join verifies.
fn honest_ext(
    context_id: &str,
    creator_did: &str,
    params: &ContextParams,
) -> ActorContextExtension {
    ActorContextExtension::for_root(scp_protocol::context::ScpContextGenesis {
        context_id: context_id.to_owned(),
        creator_did: DID::from(creator_did),
        creation_timestamp_secs: 1_700_000_000,
        mode: params.mode,
        ttl: params.ttl,
        promotion_policy: params.promotion_policy,
        governance: &params.governance,
        ceiling_policy: params.ceiling_policy,
        ceiling: &CapabilityCeiling::new(params.ceiling.iter().cloned()),
        key_positions: &scp_protocol::context::key_positions::KeyPositions::default(),
    })
    .expect("honest context extension serializes")
}

fn fresh_mls_storage() -> Arc<dyn OpenMlsStorageAdapter> {
    Arc::new(SpawnBlockingStorageAdapter::new(Arc::new(
        InMemoryStorage::new(),
    )))
}

/// Builds Bob's real joiner `Supervisor` (real MLS crypto, not-configured
/// transport, in-memory event log + MLS storage, the `pair_resolver`). Returns
/// the supervisor and a clone of Bob's crypto provider.
// `pub` (not `pub(crate)`) inside this `pub(crate)` test-only module: the module
// gate already caps the effective visibility to the crate, and
// `clippy::redundant_pub_crate` (nursery) rejects a redundant `pub(crate)`.
pub fn bob_supervisor(
    bob_did: &str,
    resolver: KeyResolver,
    domains: DomainHandlers,
) -> (Arc<Supervisor>, Arc<NodeMlsFactory>) {
    let crypto = Arc::new(NodeMlsFactory::new(
        bob_did.to_owned(),
        Arc::new(scp_clock::SystemClock),
    ));
    let transport: Box<dyn ContextTransportProvider> = Box::new(NotConfiguredTransportProvider);
    let event_log: Box<dyn ContextEventLogProvider> = Box::new(MerkleEventLogProvider::new());
    let sup = Supervisor::with_providers(
        Arc::clone(&crypto),
        transport,
        event_log,
        resolver,
        None,
        None,
        None,
        None,
        fresh_mls_storage(),
        domains,
    );
    (sup, crypto)
}

/// Borrows the Encrypted-mode [`ContextCryptoState`] out of an actor
/// [`PerContextState`] (panics on Broadcast) — the seam the actor-native
/// answer half [`ContextCryptoState::handle_sender_key_request`] runs on.
fn encrypted_crypto_mut(state: &mut PerContextState) -> &mut ContextCryptoState {
    match &mut state.mode {
        ContextModeState::Encrypted(crypto) => crypto,
        ContextModeState::Broadcast(_) => panic!("expected encrypted mode"),
    }
}

/// Result of [`stand_up_two_party`]: a fully-joined Alice(creator)/Bob(joiner) pair.
///
/// Each party's per-context crypto is born onto its OWN actor-owned
/// [`PerContextState`]; the pair also carries the shared 32-byte context id.
pub struct TwoPartyPair {
    /// Alice's provider.
    pub alice_provider: Arc<NodeMlsFactory>,
    /// Alice's identity wrapping key, published in her own leaf's `0xFF01`.
    pub alice_wrapping: Arc<IdentityWrappingKey>,
    /// Alice's actor state (OWNS her group + sender key).
    pub alice_state: PerContextState,
    /// Bob's provider.
    pub bob_provider: Arc<NodeMlsFactory>,
    /// Bob's identity wrapping key, as his supervisor loaded it; his
    /// `KeyPackage` published its public key in `0xFF01`.
    pub bob_wrapping: Arc<IdentityWrappingKey>,
    /// Bob's actor state (OWNS his group + Alice's pulled sender key at epoch 1).
    pub bob_state: PerContextState,
    /// The shared context id, `context_id_bytes(ctx_str)`.
    pub ctx_bytes: [u8; 32],
}

/// Stands up a two-party joined pair (Alice creator, Bob joiner).
///
/// The pair joins over the REAL reserve → creator-add → `ConfirmConsume` join
/// path, born DIRECTLY onto actor-owned [`PerContextState`] via the owned-return
/// constructors + the production `seed_encrypted_crypto_from_owned` primitive.
/// Bob then PULLs Alice's sender key via the §9.16.2 request/response protocol
/// answered through the ACTOR-native
/// [`ContextCryptoState::handle_sender_key_request`] (Bob's installed sender-key
/// for Alice becomes epoch 1).
///
/// Returns a [`TwoPartyPair`] where each [`PerContextState`] OWNS the per-context crypto for the
/// group keyed by `context_id_bytes(ctx_str)`.
///
/// # Panics
///
/// Panics if any step of the join fails — this is a test-only fixture, so a
/// setup failure is a test failure.
// One cohesive bootstrap flow (reserve → owned-birth alice → actor add_member →
// confirm-join → owned-birth bob → §9.16.2 pull) driven end to end; splitting it
// would obscure the linear join narrative, so allow the length.
#[must_use]
pub fn stand_up_two_party(
    ctx_str: &str,
    alice_did: &str,
    bob_did: &str,
    domains: DomainHandlers,
) -> TwoPartyPair {
    // The fixture blocks on its own runtime. An async caller's thread is
    // already driving a runtime and cannot block on a nested one, so the
    // fixture then runs on a thread of its own.
    if tokio::runtime::Handle::try_current().is_ok() {
        return std::thread::scope(|scope| {
            scope
                .spawn(|| stand_up_two_party_blocking(ctx_str, alice_did, bob_did, domains))
                .join()
                .expect("two-party fixture thread")
        });
    }
    stand_up_two_party_blocking(ctx_str, alice_did, bob_did, domains)
}

#[allow(clippy::too_many_lines)]
fn stand_up_two_party_blocking(
    ctx_str: &str,
    alice_did: &str,
    bob_did: &str,
    domains: DomainHandlers,
) -> TwoPartyPair {
    let ctx_bytes = scp_protocol::context::context_id_bytes(ctx_str);

    tokio::runtime::Builder::new_current_thread() // ci-allow: block-on: test-only two-party fixture drives async MLS provider calls from sync #[test] callers; not a production async bridge
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            let clock = scp_clock::SystemClock;
            let bob = DID::from(bob_did);

            // Bob's joiner supervisor + a clone of his provider. The joined
            // crypto is born onto Bob's actor state below, never installed into
            // the provider.
            let (bob_sup, bob_crypto) =
                bob_supervisor(bob_did, pair_resolver(alice_did, bob_did), domains);

            // Reserving first loads (here: creates and stores) Bob's identity
            // wrapping key, then spawns his KeyPackage store; the pooled KP
            // publishes its public key in `0xFF01`. Alice's sender-key
            // distribution is sealed to that key, so Bob opens it with the same
            // key read back from his supervisor. The KP also declares `0xFF02`
            // (`scp_context_params`) unconditionally.
            let (reservation_id, kp_public_bytes) = bob_sup
                .reserve_key_package(
                    bob.clone(),
                    &crate::context::actor::CommandSigner::local_ed25519(bob_signing_key()),
                )
                .await
                .expect("bob reserves a real KeyPackage from his own store");
            let bob_wrapping = bob_sup
                .load_wrapping_key(&bob)
                .await
                .expect("bob's wrapping key is loaded");

            // Alice (bare creator provider) BIRTHS the honest SCP context group
            // (committing her DID + params into `0xFF02`) DIRECTLY onto owned
            // actor state via `create_mls_group_with_context` + the
            // production seed primitive — no provider-resident insert. The owned
            // constructor mints her sender key (epoch 1).
            let params = joiner_params();
            let alice_crypto = Arc::new(NodeMlsFactory::new(
                alice_did.to_owned(),
                Arc::new(scp_clock::SystemClock),
            ));
            let alice_wrapping = test_wrapping_key(&Arc::new(InMemoryKeyCustody::new()))
                .await
                .expect("alice's wrapping key is created in custody");
            let alice_owned = alice_crypto
                .create_mls_group_with_context(
                    &honest_ext(ctx_str, alice_did, &params),
                    alice_wrapping.public(),
                )
                .expect("alice births the owned SCP context group (0xFF02)");
            let mut alice_state = PerContextState::new_for_test_encrypted(
                ctx_bytes,
                0,
                DID::from(alice_did.to_owned()),
            );
            alice_state.seed_encrypted_crypto_from_owned(alice_owned);

            // Alice adds Bob's reserved KP through the ACTOR-native `add_member`
            // on her OWNED group — producing the real Welcome and advancing her
            // local tree to include Bob (so the §9.16.2 H1 membership gate below
            // sees Bob as a current member).
            let add_output = alice_state
                .add_member(bob_did, Some(&kp_public_bytes), &clock)
                .expect("alice adds bob's reserved key package on her owned group");

            // Bob's #active custody holds the SAME seed the resolver returns for
            // `bob_did` — used below to sign Bob's §9.16.2 sender-key pull request.
            let bob_custody = InMemoryKeyCustody::new();
            let bob_handle = bob_custody
                .import_ed25519_signing_key(&Zeroizing::new(bob_signing_key().to_bytes()))
                .await
                .expect("import bob's #active seed into custody");

            // Bob confirms the join at the PROVIDER level (the real fused
            // `ConfirmConsume` join → the joined `ScpMlsGroup`), then BIRTHS the
            // joined crypto DIRECTLY onto owned actor state via
            // `install_joined_group` + the production seed primitive — no
            // provider-resident insert, no `take_crypto_state` round-trip. The
            // owned constructor mints Bob's own sender key (epoch 1) locally
            // (§9.16.1 — the Welcome carries no sender key).
            let bob_deps = bob_sup
                .build_actor_deps_loaded(&bob)
                .await
                .expect("build bob's actor deps");
            let joined_group = bob_deps
                .key_package_store
                .send(|reply| KeyPackageCommand::ConfirmConsume {
                    reservation_id,
                    welcome_bytes: add_output.welcome_bytes,
                    reply,
                })
                .await
                .expect("bob confirms the join and receives the joined MLS group");
            let bob_owned = bob_crypto.install_joined_group(joined_group);
            let mut bob_state = PerContextState::new_for_test_encrypted(
                ctx_bytes,
                0,
                DID::from(bob_did.to_owned()),
            );
            bob_state.seed_encrypted_crypto_from_owned(bob_owned);

            // Bob PULLS Alice's sender key via the §9.16.2 request/response
            // protocol, answered through the ACTOR-native
            // `ContextCryptoState::handle_sender_key_request` on Alice's seeded
            // state (H1 membership gate reads Alice's MLS group tree). The answer
            // is the wrapped `SenderKeyDistributionMessage::KeyResponse` envelope
            // (the actor wire shape), which Bob decodes, opens via his ephemeral
            // wrapping key in custody, and installs on his actor state through the
            // actor-native `set_sender_key_unchecked` seam.
            let request = scp_runtime_types::crypto::sender_keys::key_protocol::request_sender_key(
                &bob_custody,
                &bob_handle,
                bob_did,
                alice_did,
                0, // bob's initial sender-key epoch (not validated by the responder)
                &clock,
            )
            .await
            .expect("bob builds a signed sender-key request for alice's key");
            let blocked = std::collections::HashSet::new();
            let response_bytes = encrypted_crypto_mut(&mut alice_state)
                .handle_sender_key_request(
                    &ctx_bytes,
                    alice_did,
                    clock.now_secs(),
                    &request.request_message,
                    bob_signing_key().verifying_key().as_bytes(),
                    &blocked,
                )
                .expect("alice accepts bob's sender-key request (H1 membership gate)")
                .expect("alice returns a response for a non-blocked member");
            // Decode the WRAPPED `SenderKeyDistributionMessage::KeyResponse`
            // envelope the actor answer half emits (`to_bytes`), then extract the
            // inner `SenderKeyResponse` to open via Bob's ephemeral wrapping key.
            let response = match SenderKeyDistributionMessage::from_bytes(&response_bytes)
                .expect("decode alice's SenderKeyDistributionMessage envelope")
            {
                SenderKeyDistributionMessage::KeyResponse(response) => response,
                other => panic!("expected a KeyResponse envelope, got {other:?}"),
            };
            let ctx_id_hex = hex::encode(ctx_bytes);
            let alice_key =
                scp_runtime_types::crypto::sender_keys::key_protocol::open_sender_key_response(
                    &bob_custody,
                    &request.wrapping_key_handle,
                    &ctx_id_hex,
                    alice_did,
                    &response,
                )
                .await
                .expect("bob opens alice's HPKE-sealed sender key");
            bob_state.set_sender_key_unchecked(alice_did, alice_key);

            // Drop the joiner supervisor; each party's crypto lives on its owned
            // actor state, independent of the supervisor and runtime.
            drop(bob_sup);

            TwoPartyPair {
                alice_provider: alice_crypto,
                alice_wrapping,
                alice_state,
                bob_provider: bob_crypto,
                bob_wrapping,
                bob_state,
                ctx_bytes,
            }
        })
}
