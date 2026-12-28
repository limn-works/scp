//! Tests moved out of `scp-runtime-core` `context::supervisor::spawn_from_welcome_tests` (ADR-070 §6.2): they build a
//! `Supervisor`, which needs the domain handlers only `scp-runtime` assembles.
//!
//! Tests for [`Supervisor::spawn_actor_from_welcome`] (ADR-049 Phase 2J,
//! spawn-from-Welcome; Deferred Work #1).
//!
//! These exercise the REAL end-to-end join path — the joiner reserves a
//! `KeyPackage` from its own `KeyPackageStoreActor`, a creator adds that KP and
//! emits a Welcome, and the joiner spawns a per-context actor from that Welcome
//! through the fused `ConfirmConsume` → `install_joined_group` →
//! persist-before-ack → spawn ladder. The pre-2J gap (a Welcome-joined node
//! could DECRYPT but had no actor-backed send `ContextHandle`, so any send
//! failed closed with "context not found in node's handles") is closed here:
//! after `spawn_actor_from_welcome` the joiner is a registered, send-capable
//! participant (`member_count` returns `Some`, not the unregistered `None`),
//! its installed MLS group processes creator traffic AND encrypts joiner
//! traffic the creator decrypts, and the initial keyed snapshot is persisted
//! fail-closed BEFORE the actor is reachable (a persist failure leaves NO live
//! half-keyed actor — Decision 1/8/9).

#![allow(clippy::doc_markdown, clippy::too_long_first_doc_paragraph)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// `spawn_actor_from_welcome` returns a deliberately large state-building future
// (~16 KB — the Welcome-derived `PerContextState`); production callers `Box::pin`
// it at the `SupervisorHandle` seam. These tests await it directly, so allow the
// large-future lint module-wide rather than box every call site.
#![allow(clippy::large_futures)]
// The reshaped join tests are linear integration fixtures (reserve → creator-add →
// sign → HPKE-seal → open → spawn → assert); several run past 100 lines and read
// clearer unsplit than fragmented across per-step helpers, so allow the
// line-count lint module-wide (these are test fixtures, not production handlers).
#![allow(clippy::too_many_lines)]
// The `FailingPersistence` double is stateless; the `RecordingPersistence` double
// (durable first-writer-wins test) backs its in-memory store with a lock-free
// `DashMap`/`DashSet` (matching the `CapturingPersistence` pattern), so it needs
// no `Mutex` and holds no guard across an `.await`.

use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey};
use scp_did::{DID, SigningKeyId};
use scp_platform::in_memory::InMemoryStorage;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::{KeyCustody, KeyType};
use scp_protocol::context::governance::GovernanceModelConfig;
use scp_protocol::context::governance::KeyResolver;
use scp_protocol::context::roles::{Capability, CapabilityCeiling};
use scp_protocol::context::{
    ActorContextExtension, ActorInvitationBundle, CeilingPolicy, ContextMode, ContextParams,
    InvitationKeyMaterial,
};
use scp_protocol::crypto::envelope_seal::hpke_seal_invitation;
use scp_protocol::crypto::hpke::p256::P256Point;

use scp_runtime_core::context::actor::CommandSigner;
use scp_runtime_core::context::builder::{
    ContextEventLogProvider, ContextTransportProvider, NotConfiguredTransportProvider,
};
use scp_runtime_core::context::persistence::ContextPersistence;
use scp_runtime_core::context::providers::event_log::MerkleEventLogProvider;
use scp_runtime_core::context::state::context_id_to_bytes;
use scp_runtime_core::context::supervisor::key_package_actor::{KeyPackageCommand, ReservationId};
use scp_runtime_core::context::supervisor::{
    InviteMemberOutcome, MessageSigner, Supervisor, WelcomeJoinRequest,
};
use scp_runtime_core::crypto::mls::provider::NodeMlsFactory;
use scp_runtime_types::context::invitation_helpers::{
    SnapshotRuntimeFacts, build_metadata_snapshot,
};
use scp_runtime_types::crypto::mls::storage_adapter::{
    OpenMlsStorageAdapter, SpawnBlockingStorageAdapter,
};

const ALICE_DID: &str = "did:dht:z6MkAliceSpawnFromWelcomeCreator";
const BOB_DID: &str = "did:dht:z6MkBobSpawnFromWelcomeJoiner";
/// Mallory (an in-group member / attacker) used by the BLACK-2J10-001-R
/// creator-substitution regression: she forges an invitation bundle naming
/// herself as `creator_did` and signs it with her OWN key.
const MALLORY_DID: &str = "did:dht:z6MkMalloryCreatorSubstitution";
/// The creation timestamp the hand-built `0xFF02` fixtures commit (spec 05
/// §5.13.3 "Creation timestamp"); earlier than every test clock, so the
/// §9.8.2 future bound never rejects it.
const FIXTURE_T0: u64 = 1_700_000_000;

/// Alice (creator) fixed signing key. `ALICE_DID` resolves to its verifying key
/// via [`pair_resolver`], so a joiner can verify the creator-signed invitation
/// bundle. Unrelated to the MLS group creator identity (which is the `ALICE_DID`
/// string) — this key only produces / is verified against the bundle signature.
fn alice_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0xA1; 32])
}

/// Bob (invitee) fixed signing key. `BOB_DID` resolves to its verifying key via
/// [`pair_resolver`], so the `0xFF03` attestation Bob's store signs with it
/// verifies at the inviter (§9.7.1).
fn bob_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0xB0; 32])
}

/// Mallory (attacker) fixed signing key. `MALLORY_DID` resolves to its verifying
/// key via [`trio_resolver`], so a bundle Mallory signs with THIS key and labels
/// `creator_did = MALLORY_DID` passes the bundle signature check — the §5.13.3
/// rule-8 creator binding against the group-committed genesis creator is what
/// rejects it.
fn mallory_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0xEE; 32])
}

/// The shared test resolver over `ALICE_DID` / `BOB_DID`: `#active` resolves
/// to their fixed keys, `#agent` to other keys, all else `None`. The joiner verifies the creator (`ALICE`) signature; the
/// inviter (`invite_member`) verifies the invitee (`BOB`) KeyPackage's `0xFF03`
/// attestation against Bob's #active key. One resolver serves both roles —
/// resolving the extra DID is inert on the joiner path (only
/// `bundle.creator_did` is ever resolved there).
fn pair_resolver() -> KeyResolver {
    scp_runtime_types::crypto::mls::test_support::role_resolver(&[
        (DID::from(ALICE_DID), alice_signing_key()),
        (DID::from(BOB_DID), bob_signing_key()),
    ])
}

/// `owner`'s wrapping key public point in `sup`, as an HPKE recipient.
async fn wrapping_point(sup: &Arc<Supervisor>, owner: &DID) -> P256Point {
    let key = sup
        .load_wrapping_key_for_test(owner)
        .await
        .expect("the owner's wrapping key loads");
    P256Point::try_from(*key.public()).expect("a wrapping key is a valid P-256 point")
}

/// Builds a signed [`ActorInvitationBundle`] (creator = `signer`) carrying `params`,
/// `context_id`, and `welcome_bytes`, with a structural snapshot copied verbatim
/// from `params` (so `verify_structural_consistency` passes). The signature is
/// over the §5.12.3.1 signing hash produced with `signer` — pass the creator key
/// for a valid bundle, or an ATTACKER key to drive a signature-verify rejection.
/// Callers may hand-tamper the returned bundle (e.g. flip a `signature` byte or
/// diverge a `metadata_snapshot.structural` field) before sealing it.
/// The relays every test bundle names as hosting its context (§5.12.3.1
/// `relay_urls`). The creator signs these spellings as written. Entries 0 and 2
/// spell one relay two ways, entry 1 is a non-canonical spelling, and entry 3
/// has no §9.18.2 canonical form, so every Welcome join test also proves that
/// such a URL fails no join.
const BUNDLE_RELAY_URLS: [&str; 4] = [
    "wss://relay-b.example/scp/v1",
    "WSS://Relay-A.Example:443/scp/v1/",
    "wss://relay-b.example:443/scp/v1/",
    "https://Relay-C.Example/scp/",
];

fn signed_bundle(
    signer: &SigningKey,
    creator_did: &DID,
    context_id: &str,
    params: &ContextParams,
    welcome_bytes: Vec<u8>,
) -> ActorInvitationBundle {
    let facts = SnapshotRuntimeFacts {
        member_count: Some(1),
        creator_did: Some(creator_did.clone()),
        ..SnapshotRuntimeFacts::default()
    };
    let mut bundle = ActorInvitationBundle {
        context_id: context_id.to_owned(),
        creator_did: creator_did.clone(),
        relay_urls: BUNDLE_RELAY_URLS.map(str::to_owned).to_vec(),
        welcome_message: welcome_bytes,
        key_material: InvitationKeyMaterial {
            context_metadata_key: *params.context_metadata_key.as_bytes(),
            sender_key_seed: None,
        },
        context_params: scp_protocol::context::GenesisParams::encode(params).expect("genesis c"),
        governed: scp_protocol::context::GovernedParams::of(params),
        metadata_snapshot: build_metadata_snapshot(params, facts),
        signature: vec![],
    };
    let hash = bundle
        .invitation_bundle_signing_hash()
        .expect("signing hash");
    bundle.signature = signer.sign(&hash).to_bytes().to_vec();
    bundle
}

/// HPKE-seals a (possibly hand-tampered) `bundle` into a reshaped
/// [`WelcomeJoinRequest`]. `hint_ctx` / `hint_creator` are the HPKE `info`/`aad`
/// binding hints AND the request's untrusted `context_id` / `creator_did`
/// (normally == the bundle's values, so the open succeeds and the downstream
/// signature / binding check is what rejects). `local_pseudonym` is passed
/// through (use `None` to drive the BLACK-2J-04 precheck).
fn seal_bundle(
    bundle: &ActorInvitationBundle,
    recipient: &P256Point,
    hint_ctx: &str,
    hint_creator: &DID,
    reservation_id: ReservationId,
    local_pseudonym: Option<[u8; 32]>,
) -> WelcomeJoinRequest {
    let wire = bundle.to_wire_bytes().expect("bundle serializes");
    let (ct, enc) =
        hpke_seal_invitation(&wire, recipient, hint_ctx, hint_creator.as_ref()).expect("HPKE seal");
    WelcomeJoinRequest {
        context_id: hint_ctx.to_owned(),
        creator_did: hint_creator.clone(),
        sealed_bundle_enc: enc.as_bytes().to_vec(),
        sealed_bundle_ct: ct,
        reservation_id,
        local_pseudonym,
    }
}

/// The common case: build a validly-signed bundle and seal it into a request
/// with a real pseudonym. `bundle_*` go INTO the signed bundle; `hint_*` are the
/// request's untrusted binding hints (normally == the bundle values). Where a
/// test drives a mismatch, pass the divergent value as `bundle_context_id` /
/// `bundle_params` and keep the hints equal to the bundle so the open succeeds
/// and the downstream §5.13.3 check is what rejects.
#[allow(clippy::too_many_arguments)]
fn seal_join_request(
    signer: &SigningKey,
    bundle_creator_did: &DID,
    bundle_context_id: &str,
    bundle_params: &ContextParams,
    welcome_bytes: Vec<u8>,
    recipient: &P256Point,
    hint_ctx: &str,
    hint_creator: &DID,
    reservation_id: ReservationId,
) -> WelcomeJoinRequest {
    let bundle = signed_bundle(
        signer,
        bundle_creator_did,
        bundle_context_id,
        bundle_params,
        welcome_bytes,
    );
    seal_bundle(
        &bundle,
        recipient,
        hint_ctx,
        hint_creator,
        reservation_id,
        some_pseudonym(),
    )
}

/// A 64-hex canonical context id (ADR-056 decodes it to its 32-byte digest).
fn ctx_hex(seed: u8) -> String {
    let byte = format!("{seed:02x}");
    byte.repeat(32)
}

/// A REAL §9.10.4 local pseudonym (a distinctive non-`[0u8; 32]` constant). The
/// spawn-from-Welcome entrypoint rejects `None` for the encrypted join surface
/// (BLACK-2J-04), so every valid join fixture must supply one. Returns the
/// `Option` shape the request field / create path take directly.
#[allow(clippy::unnecessary_wraps)]
const fn some_pseudonym() -> Option<[u8; 32]> {
    Some([0x5a; 32])
}

/// The joiner's legible context parameters (encrypted, single-admin).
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
        ..ContextParams::for_test_by(&DID::from(ALICE_DID))
    }
}

/// Builds the creator-committed `scp_context_params` (`0xFF02`) extension for a
/// ROOT context from `params`, byte-for-byte the way the creator write path
/// (`builder::create_context` → `create_mls_group_with_context`) does — so a
/// group created with this extension and a matching-`params` join verifies, and
/// a divergent join is refused (spec §5.13.3, FFI-02).
fn honest_ext(context_id: &str, params: &ContextParams) -> ActorContextExtension {
    // The honest creator committed into the group's `0xFF02` extension is
    // `ALICE_DID` (rule 8) — the same DID the honest bundle carries as
    // `creator_did`, so the join's creator binding passes.
    ActorContextExtension::for_root(scp_protocol::context::ScpContextGenesis {
        context_id: context_id.to_owned(),
        creator_did: DID::from(ALICE_DID),
        creation_timestamp_secs: FIXTURE_T0,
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

/// #2148 (ADR-049 birth-into-actor): produce Alice's real Welcome for Bob by
/// seeding her OWNED group onto a throwaway actor state and adding Bob's reserved
/// KeyPackage through the actor-native `add_member` seam (member addition mutates
/// the actor-owned MLS group — the provider holds no per-context state). Alice's
/// state is discarded; only the Welcome bytes matter.
fn alice_welcome_for_bob(
    ctx_bytes: &[u8; 32],
    owned: scp_runtime_core::crypto::mls::provider::OwnedMlsCryptoState,
    kp_bytes: &[u8],
) -> scp_protocol::context::builder::AddMemberOutput {
    let mut alice_state =
        scp_runtime_core::context::actor::state::PerContextState::new_for_test_encrypted(
            *ctx_bytes,
            0,
            DID::from(ALICE_DID),
        );
    alice_state.seed_encrypted_crypto_from_owned(owned);
    alice_state
        .add_member_for_test(BOB_DID, Some(kp_bytes), &scp_clock::SystemClock)
        .expect("alice adds bob's reserved key package on her owned group")
}

/// Resolves `ALICE_DID` / `BOB_DID` / `MALLORY_DID` to their fixed #active
/// verifying keys. Used by the creator-substitution regression so the joiner can
/// verify a bundle Mallory signs with her OWN key (labelled `creator_did =
/// MALLORY_DID`) — proving the rejection is the §5.13.3 rule-8 creator binding,
/// not a signature failure.
fn trio_resolver() -> KeyResolver {
    scp_runtime_types::crypto::mls::test_support::role_resolver(&[
        (DID::from(ALICE_DID), alice_signing_key()),
        (DID::from(BOB_DID), bob_signing_key()),
        (DID::from(MALLORY_DID), mallory_signing_key()),
    ])
}

fn fresh_mls_storage() -> Arc<dyn OpenMlsStorageAdapter> {
    Arc::new(SpawnBlockingStorageAdapter::new(Arc::new(
        InMemoryStorage::new(),
    )))
}

/// Builds Bob's real joiner `Supervisor` (real MLS crypto, not-configured
/// transport, in-memory event log + MLS storage). Returns the supervisor and a
/// clone of Bob's crypto provider (so a test can assert on the installed group).
///
/// `persistence` is threaded straight through: pass `None` for the happy path
/// (a `NoOpContextPersistence` default that always succeeds) or a failing
/// double for the crash-safety test.
fn bob_supervisor(
    persistence: Option<Box<dyn ContextPersistence>>,
) -> (Arc<Supervisor>, Arc<NodeMlsFactory>) {
    bob_supervisor_with_resolver(persistence, pair_resolver())
}

/// Builds Bob's joiner `Supervisor` over `mls_storage`, whose wrapping keys
/// live in `custody`. Two supervisors built over one storage and one custody
/// model a node restart.
fn bob_supervisor_over<C: KeyCustody + 'static>(
    persistence: Option<Box<dyn ContextPersistence>>,
    mls_storage: Arc<dyn OpenMlsStorageAdapter>,
    custody: &Arc<C>,
) -> Arc<Supervisor> {
    let crypto = Arc::new(NodeMlsFactory::new(
        BOB_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    Supervisor::with_providers_and_wrapping_custody(
        crypto,
        Box::new(NotConfiguredTransportProvider),
        Box::new(MerkleEventLogProvider::new()),
        pair_resolver(),
        persistence,
        None,
        None,
        None,
        mls_storage,
        scp_runtime_core::crypto::wrapping::single_custody_source(Arc::clone(custody)),
        scp_runtime::domain_handlers(),
    )
}

/// Builds Bob's joiner `Supervisor` with a caller-supplied [`KeyResolver`] — used
/// by the creator-substitution regression, which needs a resolver that also
/// resolves `MALLORY_DID` (see [`trio_resolver`]).
fn bob_supervisor_with_resolver(
    persistence: Option<Box<dyn ContextPersistence>>,
    resolver: KeyResolver,
) -> (Arc<Supervisor>, Arc<NodeMlsFactory>) {
    let crypto = Arc::new(NodeMlsFactory::new(
        BOB_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let transport: Box<dyn ContextTransportProvider> = Box::new(NotConfiguredTransportProvider);
    let event_log: Box<dyn ContextEventLogProvider> = Box::new(MerkleEventLogProvider::new());
    let sup = Supervisor::with_providers(
        Arc::clone(&crypto),
        transport,
        event_log,
        resolver,
        persistence,
        None,
        None,
        None,
        fresh_mls_storage(),
        scp_runtime::domain_handlers(),
    );
    (sup, crypto)
}

/// Builds Alice's creator `Supervisor` (real MLS crypto under `ALICE_DID`,
/// not-configured transport, in-memory event log + MLS storage, the
/// [`pair_resolver`] that resolves BOTH `ALICE`/`BOB` #active keys). Used by the
/// `invite_member` round-trip (Test M), which resolves the INVITEE (`BOB`)
/// #active to verify his KeyPackage attestation. Returns the supervisor and a clone of Alice's crypto
/// provider (so the test can drive the installed group).
fn alice_supervisor() -> (Arc<Supervisor>, Arc<NodeMlsFactory>) {
    let crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let transport: Box<dyn ContextTransportProvider> = Box::new(NotConfiguredTransportProvider);
    let event_log: Box<dyn ContextEventLogProvider> = Box::new(MerkleEventLogProvider::new());
    let sup = Supervisor::with_providers(
        Arc::clone(&crypto),
        transport,
        event_log,
        pair_resolver(),
        None,
        None,
        None,
        None,
        fresh_mls_storage(),
        scp_runtime::domain_handlers(),
    );
    (sup, crypto)
}

/// Reserves one `KeyPackage` from Bob's own `KeyPackageStoreActor` and returns the
/// `(reservation_id, public_kp_bytes)` pair. The reserve installs Bob's
/// `#active` signer, and an empty pool waits for the refill it starts.
async fn reserve_bob_kp(
    sup: &Arc<Supervisor>,
    bob: &DID,
) -> (
    scp_runtime_core::context::supervisor::key_package_actor::ReservationId,
    Vec<u8>,
) {
    sup.reserve_key_package(bob.clone(), &bob_signer())
        .await
        .expect("reserve a pooled KP for join")
}

/// Bob's `#active` signer, over the key [`pair_resolver`] maps `BOB_DID` to.
/// It signs the `0xFF03` attestation on every `KeyPackage` Bob's store mints.
fn bob_signer() -> CommandSigner {
    CommandSigner::local_ed25519(bob_signing_key())
}

/// The joiner-side outcome of the shared bootstrap: everything a test needs to
/// assert on the spawned joiner and its installed group.
///
/// Post-ADR-049 PR-7 (SCP-CRYPTOMOVE-001) the steady-state crypto lives on the
/// live actor, not the provider, so the tests assert reachable joiner state
/// (registration, membership, installed epoch, pull-answer) through `sup` — they
/// no longer take the bare provider crypto onto throwaway actor state. The full
/// send/decrypt round-trips are owned by the fullstack suite (see
/// `crates/scp-testing/tests/integration/welcome_delivery.rs`).
struct Joined {
    sup: Arc<Supervisor>,
    ctx_id: String,
    ctx_bytes: [u8; 32],
    /// The reservation the join named.
    reservation_id: scp_runtime_core::context::supervisor::key_package_actor::ReservationId,
    /// The joiner's MLS storage, which holds its wrapping key record.
    mls_storage: Arc<dyn OpenMlsStorageAdapter>,
    /// The wrapping custody a [`WrappingKeyLoss`] join installed.
    loss_custody: Option<Arc<scp_runtime_types::crypto::key_loss_custody::KeyLossCustody>>,
}

/// Runs the full reserve → creator-add → Welcome → `spawn_actor_from_welcome`
/// ladder, returning the spawn result plus the pieces needed to assert on it.
///
/// The FFI-02 axis is exposed by letting the CREATOR-committed parameters differ
/// from what Bob sends in his `WelcomeJoinRequest`:
///
/// - `committed`: `Some(params)` → Alice creates an **honest SCP context group**
///   whose `scp_context_params` (`0xFF02`) extension binds `params` under the
///   group's `context_id`; `None` → Alice creates a **wrapping-only** group with
///   NO `0xFF02` (a non-SCP group, for the rule-1 test).
/// - `request_params`: the params Bob puts in his request (what
///   `build_welcome_joiner_state` would build authority from). Differ from
///   `committed` to drive a binding mismatch.
/// - `request_ctx_id`: the `context_id` Bob claims (`None` → the group's real
///   `ctx_hex(seed)`). Differ to drive a context_id mismatch.
///
/// `Joined.ctx_id` / `ctx_bytes` are the REQUEST id (the slot Bob tried to
/// install under), so rollback assertions probe the right crypto slot.
async fn run_join_with(
    seed: u8,
    persistence: Option<Box<dyn ContextPersistence>>,
    committed: Option<ContextParams>,
    request_params: ContextParams,
    request_ctx_id: Option<String>,
) -> (
    Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
    Joined,
) {
    run_join_with_wrapping_key_loss(
        seed,
        persistence,
        committed.map_or(CreatorGroup::WrappingOnly, |p| {
            CreatorGroup::Honest(Box::new(p))
        }),
        request_params,
        request_ctx_id,
        None,
    )
    .await
}

/// The group Alice creates and adds Bob to in the join ladder.
enum CreatorGroup {
    /// A wrapping-only group with NO `0xFF02` extension (not an SCP context).
    WrappingOnly,
    /// An honest SCP context group whose `0xFF02` extension binds these params
    /// under the group's `context_id` ([`honest_ext`]).
    Honest(Box<ContextParams>),
    /// A group whose `0xFF02` `ExtensionData` is these raw bytes: an extension
    /// a conforming creator never writes.
    Raw(Vec<u8>),
}

/// When a join test makes Bob's wrapping custody lose his wrapping key.
#[derive(Clone, Copy)]
enum WrappingKeyLoss {
    /// The join's KEM agreement (`dh_agree`) reports key-not-found without
    /// agreeing.
    CannotAgree,
    /// The join's KEM agreement agrees, then custody destroys the key, so
    /// every later custody call on the handle is key-not-found.
    AfterAgree,
}

/// [`run_join_with`], with Bob's wrapping custody losing his wrapping key at
/// `loss`.
async fn run_join_with_wrapping_key_loss(
    seed: u8,
    persistence: Option<Box<dyn ContextPersistence>>,
    creator_group: CreatorGroup,
    request_params: ContextParams,
    request_ctx_id: Option<String>,
    loss: Option<WrappingKeyLoss>,
) -> (
    Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
    Joined,
) {
    let bob = DID::from(BOB_DID);
    let group_ctx_id = ctx_hex(seed);
    let group_ctx_bytes = context_id_to_bytes(&group_ctx_id);

    // `bob_crypto` (the joiner's provider) is emptied onto the live actor by the
    // spawn below, so the realigned tests assert reachable joiner state through
    // `sup`, not the provider — it is not retained in `Joined`.
    let loss_custody = loss.map(|loss| {
        Arc::new(
            scp_runtime_types::crypto::key_loss_custody::KeyLossCustody::new(match loss {
                WrappingKeyLoss::CannotAgree => {
                    scp_runtime_types::crypto::key_loss_custody::KeyLoss::OnDhAgree
                }
                WrappingKeyLoss::AfterAgree => {
                    scp_runtime_types::crypto::key_loss_custody::KeyLoss::AfterDhAgree
                }
            }),
        )
    });
    let mls_storage = fresh_mls_storage();
    let sup = if let Some(custody) = &loss_custody {
        bob_supervisor_over(persistence, Arc::clone(&mls_storage), custody)
    } else {
        let crypto = Arc::new(NodeMlsFactory::new(
            BOB_DID.to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        ));
        Supervisor::with_providers(
            crypto,
            Box::new(NotConfiguredTransportProvider),
            Box::new(MerkleEventLogProvider::new()),
            pair_resolver(),
            persistence,
            None,
            None,
            None,
            Arc::clone(&mls_storage),
            scp_runtime::domain_handlers(),
        )
    };

    // Bob reserves a real KP from his own store (private signer-state stays in
    // the actor; only the reservation id + public bytes come back). This also
    // publishes Bob's wrapping key so the KP declares `0xFF02`.
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;

    // Alice (bare creator provider) creates the group and adds Bob's reserved
    // KP, producing the real Welcome addressed to that KP's init key. The
    // group's `0xFF02` extension is the one `creator_group` names.
    let alice_crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let alice_wrapping = scp_protocol::crypto::sender_keys::generate_wrapping_keypair().0;
    let alice_owned = match creator_group {
        CreatorGroup::WrappingOnly => alice_crypto
            .create_bare_group_owned(alice_wrapping.as_bytes())
            .expect("alice creates a wrapping-only group (no 0xFF02)"),
        CreatorGroup::Honest(committed_params) => alice_crypto
            .create_mls_group_with_context(
                &honest_ext(&group_ctx_id, &committed_params),
                alice_wrapping.as_bytes(),
            )
            .expect("alice creates the SCP context group (0xFF02)"),
        CreatorGroup::Raw(raw) => alice_crypto
            .create_mls_group_with_raw_context_params(raw, alice_wrapping.as_bytes())
            .expect("alice creates a group over raw 0xFF02 bytes"),
    };
    let add_output = alice_welcome_for_bob(&group_ctx_bytes, alice_owned, &kp_public_bytes);

    let request_ctx_id = request_ctx_id.unwrap_or_else(|| group_ctx_id.clone());
    let request_ctx_bytes = context_id_to_bytes(&request_ctx_id);

    // Seal the creator-signed §5.12.3 bundle to the `0xFF01` of Bob's reserved
    // KeyPackage, his wrapping key (§9.16.1). The bundle carries
    // the (possibly divergent) `request_params` / `request_ctx_id`; the hints
    // equal them so the open succeeds and the §5.13.3 `0xFF02` cross-check against
    // the committed group is what accepts or rejects.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let req = seal_join_request(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &request_ctx_id,
        &request_params,
        add_output.welcome_bytes,
        &bob_recipient,
        &request_ctx_id,
        &DID::from(ALICE_DID),
        reservation_id.clone(),
    );
    let result = sup.spawn_actor_from_welcome(bob, req).await;
    (
        result,
        Joined {
            sup,
            ctx_id: request_ctx_id,
            ctx_bytes: request_ctx_bytes,
            reservation_id,
            mls_storage,
            loss_custody,
        },
    )
}

/// The honest happy-path join: Alice commits `joiner_params()` into the group's
/// `0xFF02` extension and Bob requests those SAME params under the group's real
/// id, so the FFI-02 binding check passes and the join proceeds through install
/// → persist → spawn.
async fn join_bob(
    seed: u8,
    persistence: Option<Box<dyn ContextPersistence>>,
) -> (
    Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
    Joined,
) {
    run_join_with(
        seed,
        persistence,
        Some(joiner_params()),
        joiner_params(),
        None,
    )
    .await
}

// ---------------------------------------------------------------------------
// Test A — joiner-spawn happy path (Deferred Work #1 landing signal).
// ---------------------------------------------------------------------------

/// A Welcome-joined node becomes a LIVE, send-capable participant: the spawn
/// registers a context actor whose mailbox serves queries (`member_count`
/// returns `Some`, the exact discriminator against the pre-2J unregistered
/// `None`), the joiner is a `member` and the creator the `admin`, and the joined
/// MLS group is installed in the provider.
///
/// # Event-log wiring (test-quality AC1)
///
/// The joiner's event-log provider is WIRED (the supervisor's shared
/// `MerkleEventLogProvider` is reachable for the spawned context, i.e.
/// `event_log_entries` answers `Ok`, not `Err(NotInitialized)`). The joiner
/// entrypoint appends NO local join event — `MemberJoined` is a creator-side
/// leaf — so the joiner-local log legitimately starts EMPTY and CONVERGES via
/// cross-member event-log leaf replication (the follow-on that Phase 2J
/// unblocks). This test therefore asserts the provider is wired AND that the
/// joiner-local log is absent/empty, not a joiner-local entry that the spec does
/// not have this entrypoint emit.
#[tokio::test]
async fn spawn_from_welcome_yields_a_live_send_capable_actor() {
    let (result, j) = join_bob(0x11, None).await;
    let handle = result.expect("spawn_actor_from_welcome succeeds on a valid Welcome");
    assert_eq!(handle.context_id(), j.ctx_id);

    // The live-actor discriminator: an UNREGISTERED context yields `None`
    // (the pre-2J joiner had no actor at all); a live registered actor answers
    // its membership through the mailbox. This is the working send-handle proof.
    assert_eq!(
        j.sup.member_count(&j.ctx_id).await,
        Some(2),
        "the joiner's actor is registered and serves its mailbox (send handle live)"
    );
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_some(),
        "a context actor handle is registered for the joiner"
    );

    let members = j.sup.member_dids(&j.ctx_id).await;
    assert!(
        members.contains(&ALICE_DID.to_owned()),
        "the creator is tracked as a member (admin)"
    );
    assert!(
        members.contains(&BOB_DID.to_owned()),
        "the joiner is tracked as a member"
    );

    // The joined MLS group is resident on the joiner's context ACTOR (ADR-049
    // PR-7: the welcome path takes the crypto off the provider and seeds the
    // live actor). `local_mls_epoch` returns `Some(epoch)` for an installed
    // encrypted group and `None` for an absent context, so its `is_some()` is
    // the presence discriminator.
    assert!(
        j.sup.local_mls_epoch(&j.ctx_id).await.is_some(),
        "the joined MLS group is installed on the joiner actor"
    );

    // Event-log provider WIRED (AC1) AND joiner-local log EMPTY: the spawned
    // context resolves against the supervisor's shared event-log provider (an
    // unwired supervisor answers `Err(NotInitialized)`, so `.expect` catches an
    // unwired provider), and the joiner appends NO local join leaf — the log is
    // absent/empty here and converges via cross-member event-log leaf
    // replication. `event_log_entries` returns `None` for an untouched context,
    // so `is_none_or(is_empty)` is the accurate "no local leaf" shape; a
    // regression that starts emitting a spurious local join event fails it.
    assert!(
        j.sup
            .event_log_entries(&j.ctx_bytes)
            .expect("event-log provider is wired")
            .is_none_or(|v| v.is_empty()),
        "joiner emits no local join leaf; the log converges via cross-member \
         event-log leaf replication"
    );
}

// ---------------------------------------------------------------------------
// Test A1b — the joiner does NOT install the genesis outlet declaration
// (GitHub #2250, on top of the genesis-seeding fix for GitHub #2020).
// ---------------------------------------------------------------------------

/// The registration header of a genesis outlet operated by the creator
/// (`ALICE_DID`). Creation refuses genesis outlets, but a joiner parses any
/// valid list a `c` carries (spec 05 §5.12.3.5), so a peer's bundle may
/// still name one.
fn genesis_outlet(outlet_id: &str) -> scp_protocol::context::outlets::OutletRegistrationHeader {
    use scp_protocol::context::outlets::{OutletKind, OutletRegistrationTerms, OutletSchema};
    OutletRegistrationTerms {
        outlet_id: outlet_id.to_owned(),
        kind: OutletKind::Action,
        reads_context: scp_protocol::context::outlets::ContextReadAreas::ALL,
        declared_capabilities: Vec::new(),
        name: outlet_id.to_owned(),
        description: "genesis outlet fixture".to_owned(),
        schema: OutletSchema {
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {"lhs": {"type": "number"}, "rhs": {"type": "number"}}
            }),
            output_schema: serde_json::json!({
                "type": "object",
                "properties": {"sum": {"type": "number"}, "carry": {"type": "boolean"}}
            }),
            aggregate_schema: None,
        },
        implementation_hash: [7u8; 32],
        test_vectors: vec![],
        message_catalog: Vec::new(),
        operator_did: ALICE_DID.into(),
        cost: None,
        registered_at: 0,
    }
    .header_for_test()
}

/// A Welcome-joiner's live outlet registry starts EMPTY, even when the
/// creator-signed `ContextParams.outlets` declares outlets (GitHub #2250).
///
/// `ContextParams` freezes at genesis: `execute_remove_outlet` deletes an outlet
/// from the live `governance.registered_outlets` and writes nothing back to
/// `params`, so `params.outlets` cannot express a removal. A joiner that seeded
/// its registry from `params.outlets` would therefore re-install every outlet
/// governance had already revoked, and registry membership authorizes — the
/// cross-context saga rejects a `PrepareB` whose outlet id is absent from
/// `registered_outlets`. The joiner instead starts empty and stays empty: the
/// creator's `OutletRegistered` / `OutletRemoved` leaves carry the grants and
/// the withdrawals, but no runtime path replays another member's log into
/// `registered_outlets`, so every registry read on this joiner fails closed
/// rather than granting revoked authority.
///
/// The registry is asserted on the joiner's persisted Class-S snapshot, which the
/// spawn writes fail-closed BEFORE registering the actor, so it is a faithful read
/// of the joiner's live `governance.registered_outlets`.
#[tokio::test]
async fn welcome_joiner_does_not_install_the_genesis_outlet_declaration() {
    let params = ContextParams {
        outlets: vec![genesis_outlet("alpha"), genesis_outlet("beta")],
        ..joiner_params()
    };
    let rec = RecordingPersistence::default();
    let (result, j) = run_join_with(
        0x2c,
        Some(Box::new(rec.clone())),
        Some(params.clone()),
        params.clone(),
        None,
    )
    .await;
    result.expect("welcome join succeeds with genesis outlets declared in params");

    let snapshot = rec
        .store
        .get(&j.ctx_id)
        .map(|e| e.value().clone())
        .expect("the joiner persisted a Class-S snapshot before spawning");
    assert!(
        snapshot.registered_outlets.is_empty(),
        "the joiner installs no outlet from the frozen genesis declaration, \
         which cannot express a removal governance already made — found {:?}",
        snapshot
            .registered_outlets
            .iter()
            .map(|o| o.outlet_id.as_str())
            .collect::<Vec<_>>()
    );

    // Non-vacuity: the declaration the joiner declined to install DID reach the
    // joiner, on the params it persisted. The empty registry is a decision about
    // `params.outlets`, not an empty input.
    assert_eq!(
        snapshot
            .context_params
            .params()
            .outlets
            .iter()
            .map(scp_protocol::context::outlets::OutletRegistrationHeader::outlet_id)
            .collect::<Vec<_>>(),
        vec!["alpha", "beta"],
        "the creator-signed genesis declaration reached the joiner's params"
    );

    // No joiner-local OutletRegistered leaf either: those leaves are
    // creator-authoritative and converge via replication.
    assert!(
        j.sup
            .event_log_entries(&j.ctx_bytes)
            .expect("event-log provider is wired")
            .is_none_or(|v| v
                .iter()
                .all(|e| e.event_type != scp_event_log::EventType::OutletRegistered)),
        "joiner emits no local OutletRegistered leaf; genesis leaves converge via replication"
    );
}

/// T21. A Welcome joiner holds the capability-requirements list its genesis
/// `c` carries: no Commit changes the list (spec 07 §7.3.4.4), so the
/// joiner's live list, persisted and read through admission, equals the
/// creator's.
#[tokio::test]
async fn welcome_joiner_holds_the_genesis_capability_requirements() {
    let genesis: scp_protocol::trust::CapabilityRequirements = vec![
        scp_protocol::trust::RawCapabilityRequirement {
            capability: "scp:capability:schema-validation/v1"
                .parse()
                .expect("capability URI"),
            verification_level: scp_protocol::trust::VerificationLevel::SelfAttested,
            trusted_verifiers: Vec::new(),
            retry_cap: None,
        }
        .try_into()
        .expect("valid requirement"),
    ]
    .try_into()
    .expect("valid list");
    let params = ContextParams {
        capability_requirements: genesis,
        ..joiner_params()
    };
    let rec = RecordingPersistence::default();
    let (result, j) = run_join_with(
        0x30,
        Some(Box::new(rec.clone())),
        Some(params.clone()),
        params.clone(),
        None,
    )
    .await;
    result.expect("welcome join succeeds");

    let snapshot = rec
        .store
        .get(&j.ctx_id)
        .map(|e| e.value().clone())
        .expect("the joiner persisted a snapshot before spawning");
    assert!(
        !params.capability_requirements.is_empty(),
        "non-vacuity: the genesis list is not the empty default"
    );
    assert_eq!(
        snapshot.context_params.params().capability_requirements,
        params.capability_requirements,
        "the genesis list reached the joiner's c"
    );
    let live = j
        .sup
        .capability_requirements_checked(&j.ctx_id)
        .await
        .expect("the joiner's admission read answers");
    assert_eq!(live, params.capability_requirements);
}

/// Runs a Welcome join of a bundle naming [`BUNDLE_RELAY_URLS`] and returns
/// the relay set of the persisted Class-S snapshot, which the spawn writes
/// from the joiner's live state (§5.12.3.1 `relay_urls`, PUSH-025). The join
/// succeeds only when the joiner verifies the signature over the URLs as the
/// creator signed them.
async fn welcome_joiner_relay_set(seed: u8) -> Vec<String> {
    let rec = RecordingPersistence::default();
    let (result, j) = run_join_with(
        seed,
        Some(Box::new(rec.clone())),
        Some(joiner_params()),
        joiner_params(),
        None,
    )
    .await;
    result.expect("welcome join succeeds whatever the relay URLs");
    rec.store
        .get(&j.ctx_id)
        .map(|e| e.value().relay_urls.clone())
        .expect("the joiner persisted a Class-S snapshot before spawning")
}

/// A Welcome joiner stores two spellings of one relay as one entry, the
/// §9.18.2 canonical relay URL, at the first spelling's position.
#[tokio::test]
async fn welcome_joiner_stores_two_spellings_of_a_relay_as_one_canonical_entry() {
    let stored = welcome_joiner_relay_set(0x2d).await;
    assert_eq!(
        stored[..2],
        [
            "wss://relay-b.example/scp/v1".to_owned(),
            "wss://relay-a.example/scp/v1".to_owned(),
        ],
        "the joiner stores each relay once, in canonical form, in first-seen order"
    );
    assert_eq!(
        stored.len(),
        3,
        "the two relay-b spellings collapse: {stored:?}"
    );
}

/// A Welcome joiner stores a relay URL with no §9.18.2 canonical form exactly
/// as the bundle wrote it, and the join succeeds.
#[tokio::test]
async fn welcome_joiner_stores_a_relay_url_without_canonical_form_as_written() {
    let stored = welcome_joiner_relay_set(0x2e).await;
    assert_eq!(
        stored.last().map(String::as_str),
        Some("https://Relay-C.Example/scp/"),
        "the joiner stores the https URL as written: {stored:?}"
    );
}

/// Sends a creator-signed Welcome whose params are `refused` and asserts that
/// Precheck C refuses it before the KeyPackage consume: `CreationFailed`
/// naming `field`, no actor registered, no snapshot persisted. Non-vacuity:
/// the SAME reservation and Welcome, retried with `joiner_params()`, succeed
/// and persist, so the KeyPackage was never burned and the one field
/// `refused` changes decided the refusal.
async fn assert_welcome_refuses_before_the_kp_consume(
    seed: u8,
    refused: ContextParams,
    field: &str,
) {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(seed);

    let rec = RecordingPersistence::default();
    let (sup, _bob_crypto) = bob_supervisor(Some(Box::new(rec.clone())));
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);

    let bob_recipient = wrapping_point(&sup, &bob).await;
    let make_req = |params: &ContextParams| {
        let bundle = signed_bundle(
            &alice_signing_key(),
            &DID::from(ALICE_DID),
            &ctx_id,
            params,
            welcome.clone(),
        );
        seal_bundle(
            &bundle,
            &bob_recipient,
            &ctx_id,
            &DID::from(ALICE_DID),
            reservation_id.clone(),
            some_pseudonym(),
        )
    };

    let err = sup
        .spawn_actor_from_welcome(bob.clone(), make_req(&refused))
        .await
        .expect_err("params that fail a params check must be refused on the joiner");
    assert!(
        matches!(&err, scp_protocol::context::ContextError::CreationFailed(m) if m.contains(field)),
        "expected CreationFailed naming {field}, got {err:?}"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a refused {field}"
    );
    assert!(
        rec.store.get(&ctx_id).is_none(),
        "the joiner must persist no snapshot for a refused {field}"
    );

    sup.spawn_actor_from_welcome(bob, make_req(&joiner_params()))
        .await
        .expect("the valid-params retry succeeds — the KeyPackage was never burned");
    assert!(
        rec.store.get(&ctx_id).is_some(),
        "the valid-params retry persists the joiner's snapshot"
    );
}

/// Precheck C refuses inviter params with an empty ceiling before the
/// consume.
#[tokio::test]
async fn welcome_rejects_an_empty_ceiling_before_the_kp_consume() {
    assert_welcome_refuses_before_the_kp_consume(
        0x31,
        scp_runtime_core::context::params_validation::failing::empty_ceiling(joiner_params()),
        "ceiling is empty",
    )
    .await;
}

/// Precheck C refuses inviter params whose pricing formula reads an
/// unpopulated metric before the consume.
#[tokio::test]
async fn welcome_rejects_an_unavailable_pricing_metric_before_the_kp_consume() {
    assert_welcome_refuses_before_the_kp_consume(
        0x33,
        scp_runtime_core::context::params_validation::failing::unavailable_pricing_metric(
            joiner_params(),
        ),
        "economic_policy",
    )
    .await;
}

/// Precheck C refuses inviter params whose custom role grants a capability
/// outside the ceiling before the consume: the joiner runs the genesis role
/// check creation runs, so the KeyPackage stays unconsumed and the retry with
/// valid params succeeds on the same reservation.
#[tokio::test]
async fn welcome_rejects_a_custom_role_outside_the_ceiling_before_the_kp_consume() {
    assert_welcome_refuses_before_the_kp_consume(
        0x35,
        scp_runtime_core::context::params_validation::failing::role_outside_ceiling(
            joiner_params(),
        ),
        "roles invalid",
    )
    .await;
}

/// Precheck C refuses inviter params for a Broadcast context without `Full`
/// memory before the consume.
#[tokio::test]
async fn welcome_rejects_an_ephemeral_broadcast_before_the_kp_consume() {
    assert_welcome_refuses_before_the_kp_consume(
        0x34,
        scp_runtime_core::context::params_validation::failing::ephemeral_broadcast(joiner_params()),
        "memory_scope",
    )
    .await;
}

// ---------------------------------------------------------------------------
// Test A2 — the joiner seeds its ABSOLUTE MLS epoch from the joined group.
// ---------------------------------------------------------------------------

/// The joiner's `EpochState.mls_epoch` is the REAL absolute epoch of the group
/// it joined — NOT a `0` placeholder. In the fixture the creator builds the
/// group at epoch 0, then adds the joiner via a Commit that advances it to
/// epoch 1; the Welcome is FOR epoch 1, so the joiner must come up at epoch 1.
/// A wrong seed (the old `0`, or any other value) would stamp the wrong epoch
/// into checkpoints (§9.9.3), recovery envelopes, and governance events.
///
/// Non-vacuity: `local_mls_epoch` returns `Some(state.epoch.mls_epoch)`, so the
/// `Some(1)` assertion fails under both the pre-fix `mls_epoch: 0` seed and any
/// mutated constant (`999`) — it pins the read-the-joined-group-epoch behavior.
#[tokio::test]
async fn spawn_from_welcome_seeds_the_real_joined_group_epoch() {
    let (result, j) = join_bob(0x55, None).await;
    result.expect("spawn_actor_from_welcome succeeds");

    assert_eq!(
        j.sup.local_mls_epoch(&j.ctx_id).await,
        Some(1),
        "the joiner comes up at the joined group's real absolute epoch (1), not a \
         0 placeholder"
    );
}

// ---------------------------------------------------------------------------
// Test B — bidirectional MLS round-trip through the entrypoint-installed group.
// ---------------------------------------------------------------------------

/// A Welcome-joined node comes up as a LIVE, send-capable participant whose
/// joined group is installed at the correct absolute epoch — the unit-reachable
/// landing state for BOTH traffic directions. Pre-2J the joiner had no send
/// handle at all; here its actor is registered (`member_count` is `Some(2)`, the
/// discriminator against the unregistered `None`), a send-gated `ContextHandle`
/// exists, and the joined MLS group is installed at epoch 1 (the creator builds
/// the group at epoch 0 and the add-Commit advances it to 1, so the Welcome is
/// FOR epoch 1).
///
/// # Bidirectional round-trip relocated to fullstack (ADR-049 PR-7, SCP-CRYPTOMOVE-001)
///
/// This test used to drive the bidirectional payload round-trip via
/// `NodeMlsFactory::mls_encrypt_management` / `open` DIRECTLY on the provider.
/// PR-7 moved the seal/open crypto off the provider and onto the live actor, so
/// the bare-provider `take_into_actor` seam would double-take an
/// already-actor-resident context and panic — the round-trip is no longer
/// expressible at the unit level. The full both-directions payload proof now
/// lives at the fullstack integration test
/// `welcome_joiner_round_trips_application_traffic_in_both_directions`
/// (`crates/scp-testing/tests/integration/welcome_delivery.rs`), over the real
/// actor mailbox + transport. This unit retains the unit-reachable, non-vacuous
/// landing invariants (registered + installed at the joined epoch); the
/// send-gate behavioral pin lives in
/// [`spawn_from_welcome_joiner_is_active_and_send_capable`].
#[tokio::test]
async fn spawn_from_welcome_group_round_trips_both_directions() {
    let (result, j) = join_bob(0x22, None).await;
    result.expect("spawn_actor_from_welcome succeeds");

    // Live-actor discriminator: `Some(2)` (vs the unregistered `None`) — the
    // joiner's send handle is live and its mailbox serves membership queries.
    assert_eq!(
        j.sup.member_count(&j.ctx_id).await,
        Some(2),
        "the joiner's actor is registered and serves its mailbox (send handle live)"
    );
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_some(),
        "a context actor handle is registered for the joiner"
    );

    // The joined MLS group is installed at the joined group's REAL absolute epoch
    // (1), not a `0` placeholder — the receive-capable seed for both directions.
    // `local_mls_epoch` returns `Some(state.epoch.mls_epoch)`, so `Some(1)`
    // discriminates against an absent group (`None`) AND a wrong seed.
    assert_eq!(
        j.sup.local_mls_epoch(&j.ctx_id).await,
        Some(1),
        "the joined MLS group is installed at the joined absolute epoch (1)"
    );
}

// ---------------------------------------------------------------------------
// Test C — key-injection crash-safety (Decision 1/8/9), non-vacuous.
// ---------------------------------------------------------------------------

/// A failing persistence double: `persist_context` always errors, every other
/// method is a benign success. Models a crash/storage-fault at the fail-closed
/// snapshot write BETWEEN key-injection and durable persist.
struct FailingPersistence;

#[async_trait::async_trait]
impl ContextPersistence for FailingPersistence {
    async fn persist_context(
        &self,
        _context_id: &str,
        _snapshot: &scp_runtime_core::context::state::ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Err("induced persist failure at the fail-closed snapshot write".into())
    }
    async fn load_context(
        &self,
        _context_id: &str,
    ) -> Result<
        Option<scp_runtime_core::context::state::ContextSnapshot>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok(None)
    }
    async fn delete_context(
        &self,
        _context_id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
    async fn list_persisted_contexts(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Vec::new())
    }
}

/// When the fail-closed initial-snapshot persist fails, the spawn returns
/// `Err(PersistenceFailed)` and leaves NO live half-keyed actor: the just-
/// installed group is torn back out of the provider and no actor handle is
/// registered. A respawn therefore finds a fully-keyed snapshot OR none — never
/// a half-keyed actor that can decrypt but has no durable key state.
///
/// # Non-vacuity (mutation argument)
///
/// The persist here happens BEFORE the spawn is acked and the group is rolled
/// back on failure. If the entrypoint were mutated to persist best-effort
/// (swallow the error) or to persist AFTER `spawn_actor_with_state`, then on
/// this induced failure the group would REMAIN installed (`with_context` would
/// be `Ok`) and the actor WOULD be registered (`member_count` would be `Some`).
/// Both assertions below would then fail — so the test is non-vacuous with
/// respect to the persist-before-ack + fail-closed-rollback ordering.
#[tokio::test]
async fn persist_failure_leaves_no_half_keyed_actor() {
    let (result, j) = join_bob(0x33, Some(Box::new(FailingPersistence))).await;

    let err = result.expect_err("a fail-closed persist failure rejects the spawn");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::PersistenceFailed(_)
        ),
        "expected PersistenceFailed, got {err:?}"
    );

    // The installed group was rolled back — no half-keyed crypto is resident.
    // (An absent context exports an EMPTY snapshot; an installed one is
    // non-empty — see the happy-path test.)
    assert!(
        j.sup.local_mls_epoch(&j.ctx_id).await.is_none(),
        "the just-installed group must be torn back out on a persist failure"
    );

    // No live actor is registered — the context is unreachable, not half-keyed.
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "no actor handle may be registered after a fail-closed rejection"
    );
    assert_eq!(
        j.sup.member_count(&j.ctx_id).await,
        None,
        "an unregistered context answers the unregistered default, not a live count"
    );
}

// ---------------------------------------------------------------------------
// Test D — single-use holds across the entrypoint (two-anchor backstop).
// ---------------------------------------------------------------------------

/// A second spawn reusing the SAME reservation (its `KeyPackage` already durably
/// consumed by the first successful join) is rejected by the reservation-journal
/// anchor — the fused `ConfirmConsume` finds no live reservation and replies a
/// typed error. Single-use is preserved: the first live actor is untouched and a
/// replayed Welcome can NOT stand up a second context.
///
/// The replay targets a DIFFERENT context id from the first join, so the
/// up-front actor-registry precheck (Fix 1a) does NOT short-circuit it — the
/// replay reaches the `ConfirmConsume` reservation-journal anchor, which is the
/// single-use property this test exercises. (The same-id replay is covered by
/// the collision precheck test; here we prove the journal anchor holds even for
/// a fresh context id.)
#[tokio::test]
async fn second_spawn_reusing_a_consumed_reservation_is_rejected() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0x44);
    let ctx_bytes = context_id_to_bytes(&ctx_id);
    // A distinct id for the replay so it clears the up-front registry precheck
    // and actually hits the reservation-journal anchor.
    let replay_ctx_id = ctx_hex(0x4a);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;

    let alice_crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let alice_owned = alice_crypto
        .create_mls_group_with_context(
            &honest_ext(&ctx_id, &joiner_params()),
            scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
                .0
                .as_bytes(),
        )
        .unwrap();
    let add_output = alice_welcome_for_bob(&ctx_bytes, alice_owned, &kp_public_bytes);
    let welcome = add_output.welcome_bytes;

    // Both spawns present Bob's SAME wrapping custody (the replay opens an
    // identically-sealed bundle); the single-use anchor tested is the reservation
    // journal, not the opening key.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let make_req = |context_id: &str, welcome_bytes: Vec<u8>| {
        seal_join_request(
            &alice_signing_key(),
            &DID::from(ALICE_DID),
            context_id,
            &joiner_params(),
            welcome_bytes,
            &bob_recipient,
            context_id,
            &DID::from(ALICE_DID),
            reservation_id.clone(),
        )
    };

    // First join succeeds and consumes the reservation's single-use KP.
    sup.spawn_actor_from_welcome(bob.clone(), make_req(&ctx_id, welcome.clone()))
        .await
        .expect("first spawn-from-Welcome succeeds");
    assert_eq!(sup.member_count(&ctx_id).await, Some(2));

    // Second spawn (fresh context id) reusing the SAME (now-consumed) reservation
    // is rejected at the fused ConfirmConsume — the reservation journal no longer
    // holds it.
    let replay = sup
        .spawn_actor_from_welcome(bob, make_req(&replay_ctx_id, welcome))
        .await
        .expect_err("a consumed reservation must not spawn a second actor");
    assert!(
        matches!(replay, scp_protocol::context::ContextError::InvalidState(_)),
        "expected InvalidState for a consumed reservation, got {replay:?}"
    );
    assert!(
        sup.lookup_for_test(&replay_ctx_id).is_none(),
        "the replay to a fresh context id must not stand up an actor"
    );

    // The first live actor and its group are untouched by the rejected replay.
    assert_eq!(
        sup.member_count(&ctx_id).await,
        Some(2),
        "the first join's live actor survives the rejected replay"
    );
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_some(),
        "the first join's installed group is intact"
    );
}

// ---------------------------------------------------------------------------
// Shared setup for the reversible-precheck tests (Fix 1a / Fix 6).
// ---------------------------------------------------------------------------

/// Alice (a bare creator provider) creates an HONEST SCP context group under
/// `context_id` — committing the `joiner_params()` `scp_context_params`
/// (`0xFF02`) extension — and adds Bob's RESERVED public KP, returning
/// `(alice_crypto, welcome_bytes)`. The committed extension binds `context_id`,
/// so a join under a DIFFERENT id (or with divergent params) is refused by the
/// FFI-02 binding check; every caller here joins under the SAME `context_id`.
fn alice_welcome_for(context_id: &str, kp_public_bytes: &[u8]) -> (Arc<NodeMlsFactory>, Vec<u8>) {
    let ctx_bytes = context_id_to_bytes(context_id);
    let alice_crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let alice_owned = alice_crypto
        .create_mls_group_with_context(
            &honest_ext(context_id, &joiner_params()),
            scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
                .0
                .as_bytes(),
        )
        .expect("alice creates the SCP context group (0xFF02)");
    let add_output = alice_welcome_for_bob(&ctx_bytes, alice_owned, kp_public_bytes);
    (alice_crypto, add_output.welcome_bytes)
}

// ---------------------------------------------------------------------------
// Test E — a missing local pseudonym is rejected BEFORE the KP consume (Fix 6).
// ---------------------------------------------------------------------------

/// spawn-from-Welcome always stands up an ENCRYPTED context, so a `None`
/// `local_pseudonym` must be rejected (no silent `[0u8; 32]` sentinel — a
/// linkable constant). The reject is a REVERSIBLE precheck: it fires BEFORE the
/// irreversible `ConfirmConsume`, so the single-use `KeyPackage` is NOT burned.
///
/// Non-vacuity: the SAME reservation + Welcome, retried with a REAL pseudonym,
/// then succeeds — proving the rejected attempt neither consumed the KP nor
/// stood up any context.
#[tokio::test]
async fn missing_pseudonym_is_rejected_before_the_kp_consume() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0x66);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);

    // A validly-signed bundle (so the open + creator-signature verify PASS and
    // control reaches Precheck B); only the request's `local_pseudonym` varies.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let bundle = signed_bundle(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        &joiner_params(),
        welcome,
    );
    let make_req = |pseudonym: Option<[u8; 32]>| {
        seal_bundle(
            &bundle,
            &bob_recipient,
            &ctx_id,
            &DID::from(ALICE_DID),
            reservation_id.clone(),
            pseudonym,
        )
    };

    // `None` is rejected up front (CreationFailed), no context stands up.
    let err = sup
        .spawn_actor_from_welcome(bob.clone(), make_req(None))
        .await
        .expect_err("a None pseudonym must be rejected on the encrypted join surface");
    assert!(
        matches!(err, scp_protocol::context::ContextError::CreationFailed(_)),
        "expected CreationFailed for a missing pseudonym, got {err:?}"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a pseudonym rejection"
    );
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no group may be installed after a pseudonym rejection"
    );

    // KP NOT burned: the same reservation + Welcome now succeed WITH a real
    // pseudonym — the reject happened before `ConfirmConsume`.
    sup.spawn_actor_from_welcome(bob, make_req(some_pseudonym()))
        .await
        .expect("the retry with a real pseudonym succeeds — the KP was never burned");
    assert_eq!(
        sup.member_count(&ctx_id).await,
        Some(2),
        "the retry stands up the live joiner actor"
    );
}

// ---------------------------------------------------------------------------
// Test F — a colliding context id is rejected UP FRONT, before the KP consume
// (Fix 1a — broadcast split-registry clobber). BLACK-2J-01.
// ---------------------------------------------------------------------------

/// A join whose `context_id` collides with an EXISTING broadcast context is
/// rejected by the up-front actor-registry check, BEFORE the irreversible
/// `ConfirmConsume`. This is the split-registry case the step-2
/// `install_joined_group` Vacant guard alone would MISS: a broadcast context's
/// crypto lives in `broadcast_keys`, so the `contexts` map slot the install
/// guard checks is VACANT — only the registry check catches the collision.
///
/// The test proves all three: (1) the join is rejected (`CreationFailed`), (2) the
/// broadcast context SURVIVES intact (still registered, its snapshot never
/// clobbered), and (3) the single-use `KeyPackage` is NOT burned (a join to a
/// fresh, non-colliding context id reusing the SAME reservation + Welcome then
/// succeeds).
#[tokio::test]
async fn colliding_broadcast_context_id_is_rejected_before_the_kp_consume() {
    let bob = DID::from(BOB_DID);
    let collide_id = ctx_hex(0x77);
    let _collide_bytes = context_id_to_bytes(&collide_id);

    let (sup, _bob_crypto) = bob_supervisor(None);

    // Bob pre-creates a BROADCAST context under `collide_id`: this registers an
    // actor (so `lookup` is `Some`) while the encrypted `contexts` crypto slot
    // stays VACANT (broadcast keys live in `broadcast_keys`).
    let broadcast_params = ContextParams {
        mode: ContextMode::Broadcast,
        // Broadcast contexts only support `MemoryScope::Full`.
        memory_scope: scp_protocol::context::params::MemoryScope::Full,
        ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
        ..ContextParams::for_test_by(&bob)
    };
    sup.create_context(
        collide_id.clone(),
        broadcast_params,
        bob.clone(),
        some_pseudonym(),
        Vec::new(),
    )
    .await
    .expect("bob creates the colliding broadcast context");
    assert!(
        sup.lookup_for_test(&collide_id).is_some(),
        "the broadcast context registered an actor"
    );
    assert!(
        sup.local_mls_epoch(&collide_id).await.is_none(),
        "the broadcast context's ENCRYPTED crypto slot is vacant (split registry) \
         — the install Vacant guard alone could not catch this collision"
    );

    // Bob reserves a KP; Alice builds a Welcome addressed to it for `collide_id`.
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&collide_id, &kp_public_bytes);

    // The colliding join is rejected UP FRONT — before the consume. The bundle
    // opens + verifies (valid alice signature) so control reaches Precheck A,
    // which is the live-registry collision guard under test.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let colliding_req = seal_join_request(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &collide_id,
        &joiner_params(),
        welcome.clone(),
        &bob_recipient,
        &collide_id,
        &DID::from(ALICE_DID),
        reservation_id.clone(),
    );
    let err = sup
        .spawn_actor_from_welcome(bob.clone(), colliding_req)
        .await
        .expect_err("a join colliding with a live context id must be rejected");
    assert!(
        matches!(err, scp_protocol::context::ContextError::CreationFailed(_)),
        "expected CreationFailed for a colliding context id, got {err:?}"
    );

    // The broadcast context SURVIVES intact — not clobbered.
    assert!(
        sup.lookup_for_test(&collide_id).is_some(),
        "the pre-existing broadcast context survives the rejected colliding join"
    );
    assert_eq!(
        sup.local_mls_epoch(&collide_id).await,
        None,
        "the survivor is still the broadcast context (broadcast reports no MLS epoch)"
    );

    // KP NOT burned: the SAME reservation now stands up a join to a FRESH,
    // non-colliding context id — proving the collision reject happened before
    // `ConfirmConsume` (a burned reservation would fail closed at the fused
    // consume, as Test D shows). The Welcome is rebuilt for `fresh_id` (Alice
    // re-adds the same reserved KP to a fresh honest group whose `0xFF02`
    // extension binds `fresh_id`): under FFI-02 the collide-bound Welcome cannot
    // be replayed under a different id — the binding check would refuse it — so
    // the retry uses a correctly-bound Welcome for the id it installs under.
    let fresh_id = ctx_hex(0x78);
    let (_fresh_alice, fresh_welcome) = alice_welcome_for(&fresh_id, &kp_public_bytes);
    let fresh_req = seal_join_request(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &fresh_id,
        &joiner_params(),
        fresh_welcome,
        &bob_recipient,
        &fresh_id,
        &DID::from(ALICE_DID),
        reservation_id,
    );
    sup.spawn_actor_from_welcome(bob, fresh_req)
        .await
        .expect("the fresh-id retry succeeds — the KP was never burned by the collision");
    assert_eq!(
        sup.member_count(&fresh_id).await,
        Some(2),
        "the fresh-id join stands up a live joiner actor"
    );
}

// ---------------------------------------------------------------------------
// Test G — the entrypoint-level crypto fail-closed predicate (Fix 4).
// ---------------------------------------------------------------------------

/// The spawn-from-Welcome entrypoint gates on
/// [`welcome_snapshot_crypto_is_durable`] AFTER the fail-closed persist: an
/// EMPTY or ERRORED crypto export (which `build_snapshot_for_persist` would turn
/// into a keyless `needs_reconnect` snapshot that persists SUCCESSFULLY) is
/// fatal for a JOINER, which cannot reconnect-derive.
///
/// The concrete `NodeMlsFactory` always returns a NON-EMPTY export for a
/// just-installed group, so the export-failure branch cannot be induced through
/// the full entrypoint with the real provider (install guarantees a live group).
/// This unit test therefore pins the fail-closed DECISION directly on the pure
/// predicate: an empty blob and an errored export both read as NOT durable
/// (→ the entrypoint rolls back + fails closed), while a populated blob reads as
/// durable (→ the spawn proceeds). Mutating the predicate to a constant `true`
/// (fail-open) fails the first two assertions.
#[test]
fn welcome_snapshot_crypto_durability_predicate_fails_closed_on_empty_or_error() {
    use scp_runtime_core::context::snapshot::welcome_snapshot_crypto_is_durable_for_test as welcome_snapshot_crypto_is_durable;

    // A populated crypto blob is durable — the spawn may proceed.
    assert!(
        welcome_snapshot_crypto_is_durable(&Ok(zeroize::Zeroizing::new(vec![0x01, 0x02, 0x03]))),
        "a non-empty crypto export is durable"
    );
    // An EMPTY blob is the keyless-snapshot signal — NOT durable, fail closed.
    assert!(
        !welcome_snapshot_crypto_is_durable(&Ok(zeroize::Zeroizing::default())),
        "an empty crypto export must fail closed (a joiner cannot reconnect-derive)"
    );
    // An ERRORED export is likewise not durable — fail closed.
    assert!(
        !welcome_snapshot_crypto_is_durable(&Err(
            scp_protocol::context::ContextError::CryptoFailed("induced export failure".to_owned())
        )),
        "an errored crypto export must fail closed"
    );
}

// ---------------------------------------------------------------------------
// Test H — the crypto-durability fail-closed branch, driven END-TO-END (Item B).
// ---------------------------------------------------------------------------

/// The entrypoint's crypto-durability gate (step 3b) fails the spawn CLOSED when
/// the joined group produces a non-durable crypto export — WITHOUT persisting a
/// keyless snapshot and WITHOUT standing up an actor. The real `NodeMlsFactory`
/// always exports a non-empty blob for a just-installed group, so this branch is
/// otherwise unreachable through the full entrypoint; a one-shot test seam
/// (`arm_export_failure_once`) forces the NEXT export to fail so the WIRING —
/// predicate on the live export → on non-durable, roll back (destroy) + `Err`,
/// never spawn — is exercised, not just the pure predicate (Test G).
///
/// The seam fires at the step-3b durability read (the first export call, BEFORE
/// the persist), so the rollback path runs with nothing persisted. Post-rollback
/// the seam has cleared and the destroyed group exports empty.
#[tokio::test]
async fn non_durable_crypto_export_fails_closed_without_standing_up_an_actor() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0x9a);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);

    // A valid bundle (open + signature + §5.13.3 all pass) so control reaches the
    // step-3b durability check, which is where the armed seam fires.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let req = seal_join_request(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        &joiner_params(),
        welcome,
        &bob_recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        reservation_id,
    );

    // Arm the one-shot seam: ADR-049 PR-7 relocated `export_crypto_state` onto the
    // seeded actor, so the step-3b durability check reads `state.export_crypto_state`.
    // The supervisor-resident seam forces THAT actor-export read to be treated as
    // non-durable (the former provider `arm_export_failure_once` no longer sits on
    // this path).
    sup.arm_welcome_export_failure_once();

    let err = sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect_err("a non-durable crypto export must fail the spawn closed");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::PersistenceFailed(_)
        ),
        "expected PersistenceFailed for a non-durable export, got {err:?}"
    );

    // Rollback fired: the just-installed group was destroyed. The one-shot seam
    // has cleared, so this export reads normally → empty for the now-absent group.
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "the installed group must be rolled back on a non-durable export"
    );
    // No actor registered — the keyless joiner never became reachable, and the
    // fail-closed branch ran BEFORE the persist (nothing durable to resurrect).
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a fail-closed non-durable export"
    );
    assert_eq!(
        sup.member_count(&ctx_id).await,
        None,
        "an unregistered context answers the unregistered default, not a live count"
    );
}

// ---------------------------------------------------------------------------
// Test I — durable first-writer-wins (BLACK-2J-06): a persisted-but-UNSPAWNED
// same-id snapshot rejects the join without clobbering it or burning the KP.
// ---------------------------------------------------------------------------

/// A recording persistence double: stores what it persists, returns it on load,
/// and records deletes. `Arc`-shared so a test can seed ONE supervisor's real
/// snapshot and then read it back through a SECOND, independent supervisor that
/// shares the store but has NO live actor for the id — the exact
/// persisted-but-unspawned window Precheck A (`lookup`, live registry only)
/// cannot see and durable Precheck D must catch.
#[derive(Clone, Default)]
struct RecordingPersistence {
    store: Arc<dashmap::DashMap<String, scp_runtime_core::context::state::ContextSnapshot>>,
    deletes: Arc<dashmap::DashSet<String>>,
}

#[async_trait::async_trait]
impl ContextPersistence for RecordingPersistence {
    async fn persist_context(
        &self,
        context_id: &str,
        snapshot: &scp_runtime_core::context::state::ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.store.insert(context_id.to_owned(), snapshot.clone());
        Ok(())
    }
    async fn load_context(
        &self,
        context_id: &str,
    ) -> Result<
        Option<scp_runtime_core::context::state::ContextSnapshot>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        Ok(self.store.get(context_id).map(|e| e.value().clone()))
    }
    async fn delete_context(
        &self,
        context_id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.deletes.insert(context_id.to_owned());
        self.store.remove(context_id);
        Ok(())
    }
    async fn list_persisted_contexts(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(self.store.iter().map(|e| e.key().clone()).collect())
    }
}

/// spawn-from-Welcome is the FIRST join for a NEW context, so an EXISTING durable
/// snapshot for the same id means either a griefing victim or the joiner's own
/// stale/prior context — which must be recovered via restore/reconnect, not
/// re-joined. The join is rejected by the durable first-writer-wins precheck
/// (Precheck D), which — unlike the live-registry Precheck A — sees a
/// persisted-but-unspawned snapshot. The victim snapshot is NOT clobbered or
/// deleted, and because the reject fires BEFORE `ConfirmConsume`, the single-use
/// `KeyPackage` is NOT burned (a retry after the snapshot is cleared succeeds).
#[tokio::test]
async fn durable_snapshot_collision_is_rejected_without_clobbering_or_burning_kp() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0x99);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let rec = RecordingPersistence::default();

    // --- Seed: a first supervisor persists a REAL snapshot for `ctx_id` via a
    //     successful join. It shares the recording store; the spawn persists the
    //     joiner's initial Class-S snapshot under `ctx_id`.
    let (seed_sup, _seed_crypto) = bob_supervisor(Some(Box::new(rec.clone())));
    let (seed_res, seed_kp) = reserve_bob_kp(&seed_sup, &bob).await;
    // Each supervisor holds its own wrapping key; a bundle is sealed to the
    // joining supervisor's.
    let seed_recipient = wrapping_point(&seed_sup, &bob).await;
    let (_seed_alice, seed_welcome) = alice_welcome_for(&ctx_id, &seed_kp);
    seed_sup
        .spawn_actor_from_welcome(
            bob.clone(),
            seal_join_request(
                &alice_signing_key(),
                &DID::from(ALICE_DID),
                &ctx_id,
                &joiner_params(),
                seed_welcome,
                &seed_recipient,
                &ctx_id,
                &DID::from(ALICE_DID),
                seed_res,
            ),
        )
        .await
        .expect("the seed join persists a real snapshot for ctx_id");
    let seeded = rec
        .store
        .get(&ctx_id)
        .map(|e| e.value().clone())
        .expect("the seed join persisted a snapshot for ctx_id");

    // --- Target: a SECOND, independent supervisor sharing the SAME store. It has
    //     NO live actor for `ctx_id`, so Precheck A `lookup` misses and only the
    //     durable Precheck D can catch the collision.
    let (target_sup, _target_crypto) = bob_supervisor(Some(Box::new(rec.clone())));
    assert!(
        target_sup.lookup_for_test(&ctx_id).is_none(),
        "the target supervisor has no live actor for the id (only durable state exists)"
    );

    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&target_sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);
    let bob_recipient = wrapping_point(&target_sup, &bob).await;
    let make_req = |reservation_id: ReservationId, welcome_bytes: Vec<u8>| {
        seal_join_request(
            &alice_signing_key(),
            &DID::from(ALICE_DID),
            &ctx_id,
            &joiner_params(),
            welcome_bytes,
            &bob_recipient,
            &ctx_id,
            &DID::from(ALICE_DID),
            reservation_id,
        )
    };

    let err = target_sup
        .spawn_actor_from_welcome(
            bob.clone(),
            make_req(reservation_id.clone(), welcome.clone()),
        )
        .await
        .expect_err("a durable same-id snapshot must reject the first-join");
    assert!(
        matches!(err, scp_protocol::context::ContextError::CreationFailed(_)),
        "expected CreationFailed for a durable-snapshot collision, got {err:?}"
    );

    // The victim snapshot is INTACT — neither clobbered nor deleted.
    assert!(
        !rec.deletes.contains(&ctx_id),
        "the victim durable snapshot must not be deleted by the rejected join"
    );
    let after = rec
        .store
        .get(&ctx_id)
        .map(|e| e.value().clone())
        .expect("the victim snapshot is still present after the reject");
    assert_eq!(
        after.context_id, seeded.context_id,
        "the victim snapshot's identity is unchanged"
    );
    assert_eq!(
        after.state, seeded.state,
        "the victim snapshot's lifecycle state is unchanged (not overwritten)"
    );
    // No actor stood up and no group was installed on the target.
    assert!(
        target_sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a durable-collision reject"
    );
    assert!(
        target_sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no group may be installed after a durable-collision reject"
    );

    // KP NOT burned: clear the durable snapshot (as a recover/reconnect would)
    // and retry the SAME reservation + Welcome to the SAME id — it now succeeds,
    // proving the durable-collision reject fired BEFORE `ConfirmConsume`.
    rec.store.remove(&ctx_id);
    rec.deletes.clear();
    target_sup
        .spawn_actor_from_welcome(bob, make_req(reservation_id, welcome))
        .await
        .expect("the retry after clearing the snapshot succeeds — the KP was never burned");
    assert_eq!(
        target_sup.member_count(&ctx_id).await,
        Some(2),
        "the retry stands up the live joiner actor"
    );
}

// ---------------------------------------------------------------------------
// Test J — a locked region that exceeds LIFECYCLE_TIMEOUT fails the join closed,
// rolls back, and RELEASES the global bootstrap lock (BLACK-2J-07 global-lock
// DoS). The step-1 `ConfirmConsume` send blocks on MLS processing of
// attacker-supplied `welcome_bytes` with no reply timeout; the entrypoint's
// `timeout(LIFECYCLE_TIMEOUT, ...)` wrap bounds that unbounded wait so a slow or
// crafted Welcome can no longer pin the single global `bootstrap_spawn_lock` and
// wedge every other bootstrap node-wide.
// ---------------------------------------------------------------------------

/// A join whose locked region (step-1 `ConfirmConsume`) never completes within
/// `LIFECYCLE_TIMEOUT` returns a typed `TransportTimeout`, rolls back (no group
/// installed, no snapshot persisted, no actor registered), and — critically —
/// RELEASES the global `bootstrap_spawn_lock`, so a subsequent bootstrap for a
/// DIFFERENT context id proceeds promptly instead of deadlocking.
///
/// The `ConfirmConsume` wait is bounded ONLY by the entrypoint's
/// `timeout(LIFECYCLE_TIMEOUT, ...)` (the `KeyPackageStoreHandle::send` reply
/// await itself has no timeout), so this is the exact path a slow/crafted
/// Welcome would take. A fake key-package store injected for Bob receives the
/// `ConfirmConsume` and holds its reply channel open while sleeping far past
/// `LIFECYCLE_TIMEOUT`; under `start_paused` the runtime auto-advances virtual
/// time to the earliest timer, so the entrypoint's timeout fires FIRST and the
/// elapse is deterministic and instant (no wall-clock wait).
///
/// Non-vacuity: without the `LIFECYCLE_TIMEOUT` wrap, `spawn_actor_from_welcome`
/// would await the never-answered reply forever while holding
/// `bootstrap_spawn_lock`; the first `.await` would hang (the join never returns)
/// and, even if it did, the follow-up `create_context` would deadlock acquiring
/// the still-held global lock. Both the `TransportTimeout` result and the prompt
/// follow-up create therefore pin the timeout-bound-and-release behavior.
#[tokio::test(start_paused = true)]
async fn slow_confirm_consume_times_out_rolls_back_and_releases_the_lock() {
    use std::time::Duration;

    use scp_runtime_core::context::supervisor::key_package_actor::KeyPackageStoreHandle;

    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0xa5);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let reserved = bob_recipient;

    // Inject a fake key-package store for Bob whose `ConfirmConsume` handler
    // holds the reply channel open and sleeps far past `LIFECYCLE_TIMEOUT`
    // without answering — modelling a slow/crafted Welcome whose MLS processing
    // does not return. `key_package_store_for` returns this pre-inserted handle
    // (get-or-spawn: it never spawns a real actor when one is already present),
    // so `build_actor_deps` threads it into `deps.key_package_store` and step 1
    // sends `ConfirmConsume` here.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<KeyPackageCommand>(8);
    let fake_actor = tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                // The open reads the reservation's `0xFF01` before the lock;
                // the fake answers with Bob's wrapping key, so the open passes.
                KeyPackageCommand::ReservedWrappingKey { reply, .. } => {
                    let _ = reply.send(Ok(reserved));
                }
                KeyPackageCommand::ConfirmConsume { reply, .. } => {
                    // Keep `reply` alive (so the caller's reply await stays
                    // pending, not an immediate channel-closed error) but never
                    // answer within the join's budget — the entrypoint timeout
                    // wins first.
                    tokio::time::sleep(Duration::from_hours(1)).await;
                    drop(reply);
                }
                _ => {}
            }
        }
    });
    sup.key_package_stores_for_test()
        .insert(bob.clone(), KeyPackageStoreHandle::from_sender_for_test(tx));

    // A well-formed request: the fake store ignores `reservation_id` /
    // `welcome_bytes`, so they need not name a real reserved KP. The reversible
    // prechecks (A live-registry miss, B pseudonym, C legible params, D durable
    // first-writer-wins) all PASS, so control reaches the timed region and blocks
    // in the step-1 `ConfirmConsume`.
    // A validly-signed bundle so the open + verify + reversible prechecks (A–D)
    // all PASS and control reaches the timed ConfirmConsume region (the fake store
    // ignores `reservation_id` / `welcome_message`, so both may be junk). No Alice
    // group is needed — §5.13.3 runs only AFTER ConfirmConsume returns, which it
    // never does here.
    let req = seal_join_request(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        &joiner_params(),
        vec![0u8; 4],
        &bob_recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        ReservationId::new_random(),
    );

    let err = sup
        .spawn_actor_from_welcome(bob.clone(), req)
        .await
        .expect_err("a ConfirmConsume exceeding LIFECYCLE_TIMEOUT must fail the join closed");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::TransportTimeout(_)
        ),
        "expected TransportTimeout on the LIFECYCLE_TIMEOUT elapse, got {err:?}"
    );

    // Rollback fired on the elapse: no MLS group is installed and no actor stood
    // up. (The consume never completed, so there was nothing installed yet; the
    // unconditional teardown on `Elapsed` is still safe — the idempotent
    // `destroy_mls_group` / `delete_context` no-op.)
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no MLS group may be installed after a timed-out join"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a timed-out join"
    );
    assert_eq!(
        sup.member_count(&ctx_id).await,
        None,
        "an unregistered context answers the unregistered default, not a live count"
    );

    // CRITICAL — the global `bootstrap_spawn_lock` was RELEASED: a subsequent
    // bootstrap for a DIFFERENT context id completes promptly. If the timed-out
    // join had pinned the lock, this create would deadlock acquiring it.
    // `create_context` builds a fresh group and never sends `ConfirmConsume`, so
    // it does not touch the still-sleeping fake store.
    let other_id = ctx_hex(0xa6);
    sup.create_context(
        other_id.clone(),
        ContextParams {
            governance: GovernanceModelConfig::SingleAdmin {
                admin_did: bob.clone(),
            },
            ..joiner_params()
        },
        bob.clone(),
        some_pseudonym(),
        Vec::new(),
    )
    .await
    .expect("a later bootstrap for a different id proceeds — the global lock was released");
    assert!(
        sup.lookup_for_test(&other_id).is_some(),
        "the follow-up create stood up its own live actor (the global lock was not pinned)"
    );
    assert!(
        sup.member_count(&other_id).await.is_some(),
        "the follow-up context's actor serves its mailbox — the lock is free"
    );

    fake_actor.abort();
}

// ---------------------------------------------------------------------------
// The PUBLIC bare-`DID` `Supervisor` joiner entrypoints (ADR-049 Phase 2J):
// `reserve_key_package` + `spawn_actor_from_welcome` are bridge-initiated
// node-level bootstraps (custody enforced at the FFI bridge layer, the same
// trust model as `create_context`), NOT actor-internal `OwnedIdentityDid`-gated
// methods. These exercise the reserve→spawn round trip and the store-binding
// fail-closed path through those public methods.
// ---------------------------------------------------------------------------

/// The two PUBLIC bare-`DID` `Supervisor` bootstrap entrypoints compose into a
/// working join: `reserve_key_package` reserves one of the joiner's own pooled
/// `KeyPackages`, the creator builds a Welcome addressed to it, and
/// `spawn_actor_from_welcome` fuses that Welcome into a live, send-capable actor.
/// The joiner comes up registered (`member_count` is `Some(2)`, the live-actor
/// discriminator) with its joined group installed at the joined absolute epoch
/// (1) — the unit-reachable landing state proving these PUBLIC entrypoints
/// compose into a live participant.
///
/// # Round-trip relocated to fullstack (ADR-049 PR-7, SCP-CRYPTOMOVE-001)
///
/// This test used to additionally drive a bob→alice payload round-trip via
/// `NodeMlsFactory::mls_encrypt_management` / `open` DIRECTLY on the provider.
/// PR-7 moved the seal/open crypto onto the live actor, so the bare-provider
/// `take_into_actor` seam double-takes an already-actor-resident context and
/// panics. The full round-trip over the real actor mailbox + transport lives at
/// the fullstack tests `welcome_joiner_application_data_round_trips_to_creator`
/// and `welcome_joiner_round_trips_application_traffic_in_both_directions`
/// (`crates/scp-testing/tests/integration/welcome_delivery.rs`).
#[tokio::test]
async fn reserve_then_spawn_via_supervisor_yields_a_live_send_capable_actor() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0xb1);

    // The joiner's own supervisor. `bob_crypto` is retained by the fixture but
    // unused here — the payload round-trip that drove it relocated to fullstack.
    let (sup, _bob_crypto) = bob_supervisor(None);

    // Reserve via the PUBLIC `Supervisor` entrypoint (get-or-spawn bob's store,
    // replenish barrier, list, reserve) — bare DID; in production the FFI bridge
    // enforces that the DID is locally custodied.
    let (reservation_id, kp_public_bytes) = sup
        .reserve_key_package(bob.clone(), &bob_signer())
        .await
        .expect("reserve_key_package yields a reservation for the identity");

    // Alice (bare creator provider) adds the reserved KP → the real Welcome.
    let (_alice_crypto, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);

    // Spawn via the PUBLIC `Supervisor` entrypoint — the reservation feeds
    // straight in through the creator-signed, sealed bundle.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let joined = sup
        .spawn_actor_from_welcome(
            bob.clone(),
            seal_join_request(
                &alice_signing_key(),
                &DID::from(ALICE_DID),
                &ctx_id,
                &joiner_params(),
                welcome,
                &bob_recipient,
                &ctx_id,
                &DID::from(ALICE_DID),
                reservation_id,
            ),
        )
        .await
        .expect("spawn_actor_from_welcome stands up the joiner actor");
    assert_eq!(joined.context_id(), ctx_id);

    // Live-actor discriminator: `Some(2)` (vs the unregistered `None`).
    assert_eq!(
        sup.member_count(&ctx_id).await,
        Some(2),
        "the reserve->spawn join stands up a registered, send-capable actor"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_some(),
        "a context actor handle is registered for the joiner"
    );

    // The joined MLS group is installed at the joined group's REAL absolute epoch
    // (1) — the unit-reachable proof the reserve→spawn public entrypoints stood up
    // a live, correctly-keyed context (`Some(1)` discriminates against an absent
    // group `None` and a wrong seed). The full send/decrypt round-trip lives at
    // fullstack (see the doc comment).
    assert_eq!(
        sup.local_mls_epoch(&ctx_id).await,
        Some(1),
        "the reserve->spawn join installs the joined group at the joined epoch (1)"
    );
}

/// The join binds to the identity whose `KeyPackageStoreActor` holds the
/// reservation. A reservation minted for BOB is consumed under CHARLIE — whose
/// OWN (fresh) store never held it — so the fused `ConfirmConsume` fails closed
/// with `InvalidState` and NO actor stands up. Non-vacuity: the SAME
/// reservation + Welcome, retried under BOB, then succeeds — proving Charlie's
/// rejected attempt neither burned the KP nor stood up the context.
#[tokio::test]
async fn spawn_under_a_different_did_is_rejected() {
    let bob = DID::from(BOB_DID);
    let charlie = DID::from("did:dht:z6MkCharlieNotTheJoinerSpawnFromWelcome");
    let ctx_id = ctx_hex(0xb2);

    let (sup, _bob_crypto) = bob_supervisor(None);

    // Bob reserves under HIS OWN DID; Alice builds the Welcome for that KP.
    let (reservation_id, kp_public_bytes) = sup
        .reserve_key_package(bob.clone(), &bob_signer())
        .await
        .expect("bob reserves a KP under his own DID");
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);

    // Both spawns open the SAME bundle sealed to Bob's wrapping key; the
    // identity binding under test is the reservation's per-identity KeyPackage
    // store (via `owning_did`), independent of the bundle-opening key.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let make_req = |reservation_id: ReservationId, welcome_bytes: Vec<u8>| {
        seal_join_request(
            &alice_signing_key(),
            &DID::from(ALICE_DID),
            &ctx_id,
            &joiner_params(),
            welcome_bytes,
            &bob_recipient,
            &ctx_id,
            &DID::from(ALICE_DID),
            reservation_id,
        )
    };

    // Spawn under CHARLIE: `spawn_actor_from_welcome` resolves Charlie's OWN
    // fresh KeyPackage store, which never held bob's reservation, so the fused
    // `ConfirmConsume` finds no live reservation and fails closed.
    let err = sup
        .spawn_actor_from_welcome(charlie, make_req(reservation_id.clone(), welcome.clone()))
        .await
        .expect_err("a reservation bound to bob must not consume under a different DID");
    assert!(
        matches!(err, scp_protocol::context::ContextError::InvalidState(_)),
        "expected InvalidState for an absent (cross-identity) reservation, got {err:?}"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may stand up under the wrong identity"
    );

    // Non-vacuity: bob's OWN DID now spawns the joiner with the same reservation
    // + Welcome — Charlie's rejected attempt burned nothing.
    sup.spawn_actor_from_welcome(bob, make_req(reservation_id, welcome))
        .await
        .expect("bob's own DID spawns the joiner — the reservation stayed bound to him");
    assert_eq!(
        sup.member_count(&ctx_id).await,
        Some(2),
        "bob's join stands up the live joiner actor after the cross-identity reject"
    );
}

// ---------------------------------------------------------------------------
// Test L — FFI-02 context-parameter binding: a join whose caller-supplied
// params/context_id DIVERGE from what the creator cryptographically committed
// into the group's `scp_context_params` (`0xFF02`) extension is REFUSED before
// any crypto is installed, any snapshot persisted, or any actor registered
// (spec §5.13.3). This is the load-bearing forgery guard: a malicious inviter
// cannot present benign params while the real group differs.
// ---------------------------------------------------------------------------

/// Asserts a spawn `result` was refused by the FFI-02 binding check (a
/// `ContextBindingRefused` naming the Welcome site) and that the rejection had NO side effects: no group installed in
/// the provider (empty crypto export for the request slot), no live actor
/// registered, and — via the shared `RecordingPersistence` — no snapshot
/// persisted. Mirrors the 2J rollback-assertion pattern (Test C / H).
async fn assert_binding_refused_no_side_effects(
    result: Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
    j: &Joined,
    rec: &RecordingPersistence,
) {
    let err = result.expect_err("a diverging context-parameter binding must be refused");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::ContextBindingRefused {
                site: "spawn-from-Welcome",
                ..
            }
        ),
        "expected the FFI-02 binding refusal at the Welcome site, got: {err:?}"
    );

    // No crypto installed under the slot Bob tried to install into (an absent
    // context exports an EMPTY blob; an installed one is non-empty).
    assert!(
        j.sup.local_mls_epoch(&j.ctx_id).await.is_none(),
        "no MLS group may be installed after a binding refusal"
    );
    // No actor registered / reachable.
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "no actor handle may be registered after a binding refusal"
    );
    assert_eq!(
        j.sup.member_count(&j.ctx_id).await,
        None,
        "an unregistered context answers the unregistered default, not a live count"
    );
    // No snapshot persisted — the refusal fires BEFORE the step-4 persist.
    assert!(
        rec.store.is_empty(),
        "no snapshot may be persisted after a binding refusal"
    );
}

/// The caller's `governance` diverges from the creator-committed governance
/// model: `GovernanceHashMismatch` → refused before install.
#[tokio::test]
async fn tamper_governance_mismatch_is_refused_before_install() {
    let rec = RecordingPersistence::default();
    let mut tampered = joiner_params();
    tampered.governance = GovernanceModelConfig::Threshold {
        threshold: 1,
        signers: vec![DID::from("did:dht:z6MkThresholdSignerForTamperTest")],
        voting_window_secs: 86_400,
    };
    let (result, j) = run_join_with(
        0xc1,
        Some(Box::new(rec.clone())),
        Some(joiner_params()),
        tampered,
        None,
    )
    .await;
    assert_binding_refused_no_side_effects(result, &j, &rec).await;
}

/// Sends a creator-signed Welcome whose bundle `c` names `bad` in place of
/// `good` as its `Threshold` signers, and asserts the join refuses it naming
/// `says` before the KeyPackage consume, with no actor and no snapshot.
///
/// No `GenesisParams` holds such a policy (`GenesisParams::from_wire` refuses
/// it under the signer rule of spec 05 §5.13.3), so the test writes the
/// honest bundle's wire form and replaces the signer list inside its `c`
/// bytes, as a hostile inviter would. Non-vacuity: the honest wire form
/// decodes.
async fn assert_join_refuses_signers(seed: u8, good: [&str; 2], bad: [&str; 2], says: &str) {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(seed);
    let params = ContextParams {
        governance: GovernanceModelConfig::Threshold {
            signers: good.map(DID::from).to_vec(),
            threshold: 1,
            voting_window_secs: 86_400,
        },
        ..joiner_params()
    };
    let rec = RecordingPersistence::default();
    let (sup, _bob_crypto) = bob_supervisor(Some(Box::new(rec.clone())));
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let bundle = signed_bundle(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        &params,
        welcome,
    );
    let c = bundle.context_params.c().to_vec();
    let honest = bundle.to_wire_bytes().expect("bundle serializes").to_vec();
    let quoted = |pair: [&str; 2]| format!(r#""{}","{}""#, pair[0], pair[1]);
    let bad_c = String::from_utf8(c.clone())
        .expect("c is UTF-8")
        .replace(&quoted(good), &quoted(bad));
    assert_eq!(bad_c.len(), c.len(), "the replacement keeps c's length");
    let at = honest
        .windows(c.len())
        .position(|w| w == c.as_slice())
        .expect("the wire form carries c");
    let mut hostile = honest.clone();
    hostile[at..at + c.len()].copy_from_slice(bad_c.as_bytes());
    let seal = |wire: &[u8]| {
        let (ct, enc) =
            hpke_seal_invitation(wire, &bob_recipient, &ctx_id, ALICE_DID).expect("HPKE seal");
        WelcomeJoinRequest {
            context_id: ctx_id.clone(),
            creator_did: DID::from(ALICE_DID),
            sealed_bundle_enc: enc.as_bytes().to_vec(),
            sealed_bundle_ct: ct,
            reservation_id: reservation_id.clone(),
            local_pseudonym: some_pseudonym(),
        }
    };

    let err = sup
        .spawn_actor_from_welcome(bob.clone(), seal(&hostile))
        .await
        .expect_err("the signer rule must refuse the join");
    assert!(err.to_string().contains(says), "{err:?}");
    assert!(sup.lookup_for_test(&ctx_id).is_none(), "no actor");
    assert!(rec.store.get(&ctx_id).is_none(), "no snapshot");
    assert!(
        ActorInvitationBundle::from_wire_bytes(&honest).is_ok(),
        "non-vacuity: the honest wire form decodes, so the replaced list decided the refusal"
    );
}

/// A Welcome join refuses a bundle whose `c` names a `Threshold` signer
/// twice.
#[tokio::test]
async fn welcome_join_rejects_bundle_with_repeated_signer() {
    let (low, high) = ("did:dht:z6MkSignerA", "did:dht:z6MkSignerB");
    assert_join_refuses_signers(0xb7, [low, high], [low, low], "more than once").await;
}

/// A Welcome join refuses a bundle whose `c` lists its `Threshold` signers
/// out of ascending order.
#[tokio::test]
async fn welcome_join_rejects_bundle_with_unsorted_signers() {
    let (low, high) = ("did:dht:z6MkSignerA", "did:dht:z6MkSignerB");
    assert_join_refuses_signers(0xb8, [low, high], [high, low], "ascending").await;
}

/// The caller's capability `ceiling` diverges from the committed one:
/// `CeilingHashMismatch` → refused before install.
#[tokio::test]
async fn tamper_ceiling_mismatch_is_refused_before_install() {
    let rec = RecordingPersistence::default();
    let mut tampered = joiner_params();
    // A strict subset of the committed ceiling — valid entries, different hash.
    tampered.ceiling = vec![Capability::MessagesRead];
    let (result, j) = run_join_with(
        0xc2,
        Some(Box::new(rec.clone())),
        Some(joiner_params()),
        tampered,
        None,
    )
    .await;
    assert_binding_refused_no_side_effects(result, &j, &rec).await;
}

/// The caller's `ceiling_policy` diverges (Immutable committed vs Governed
/// requested): `CeilingPolicyMismatch` → refused before install.
#[tokio::test]
async fn tamper_ceiling_policy_mismatch_is_refused_before_install() {
    let rec = RecordingPersistence::default();
    let mut tampered = joiner_params();
    tampered.ceiling_policy = CeilingPolicy::Governed;
    let (result, j) = run_join_with(
        0xc3,
        Some(Box::new(rec.clone())),
        Some(joiner_params()),
        tampered,
        None,
    )
    .await;
    assert_binding_refused_no_side_effects(result, &j, &rec).await;
}

/// The caller's `mode` diverges (Encrypted committed vs Broadcast requested):
/// `ModeMismatch` → refused before install. The tampered params carry `Full`
/// memory, so they pass Precheck C's §5.11 Broadcast memory-scope check and
/// reach the binding check.
#[tokio::test]
async fn tamper_mode_mismatch_is_refused_before_install() {
    let rec = RecordingPersistence::default();
    let mut tampered = joiner_params();
    tampered.mode = ContextMode::Broadcast;
    tampered.memory_scope = scp_protocol::context::MemoryScope::Full;
    let (result, j) = run_join_with(
        0xc4,
        Some(Box::new(rec.clone())),
        Some(joiner_params()),
        tampered,
        None,
    )
    .await;
    assert_binding_refused_no_side_effects(result, &j, &rec).await;
}

/// The caller's `context_id` diverges from the id the group's `0xFF02` extension
/// commits (a Welcome for context A replayed as context B): `ContextIdMismatch`
/// → refused before install. The install slot (the REQUEST id) stays empty.
#[tokio::test]
async fn tamper_context_id_mismatch_is_refused_before_install() {
    let rec = RecordingPersistence::default();
    let (result, j) = run_join_with(
        0xc5,
        Some(Box::new(rec.clone())),
        Some(joiner_params()),
        joiner_params(),
        Some(ctx_hex(0xc6)), // a DIFFERENT id than the group commits (0xc5)
    )
    .await;
    assert_binding_refused_no_side_effects(result, &j, &rec).await;
}

/// FFI-02 rule 1: a Welcome for a WRAPPING-ONLY group (no `0xFF02` extension —
/// not an SCP context) is refused on join, even when the caller's params are
/// otherwise well-formed. No crypto installed, no snapshot persisted, no actor.
#[tokio::test]
async fn join_group_without_scp_context_extension_is_refused() {
    let rec = RecordingPersistence::default();
    let (result, j) = run_join_with(
        0xc7,
        Some(Box::new(rec.clone())),
        None, // wrapping-only group: NO 0xFF02 extension
        joiner_params(),
        None,
    )
    .await;

    let err = result.expect_err("a group with no 0xFF02 extension is not an SCP context");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::ContextBindingRefused {
                site: "spawn-from-Welcome",
                reason: scp_protocol::context::ScpContextBindingError::ExtensionAbsent,
            }
        ),
        "expected the rule-1 refusal (no 0xFF02 extension), got: {err:?}"
    );
    assert!(
        j.sup.local_mls_epoch(&j.ctx_id).await.is_none(),
        "no MLS group may be installed after a rule-1 refusal"
    );
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "no actor handle may be registered after a rule-1 refusal"
    );
    assert!(
        rec.store.is_empty(),
        "no snapshot may be persisted after a rule-1 refusal"
    );
}

/// Runs the join ladder over a group whose `0xFF02` extension is `raw`, under
/// the group id `ctx_hex(seed)`, and asserts the join is refused with a
/// binding error `refusal` accepts, with no group installed, no actor
/// registered, and no snapshot persisted (spec 05 §5.13.3 rule 9).
async fn assert_join_refuses_creator_extension(
    seed: u8,
    raw: Vec<u8>,
    refusal: impl Fn(&scp_protocol::context::ScpContextBindingError) -> bool,
) {
    let rec = RecordingPersistence::default();
    let (result, j) = run_join_with_wrapping_key_loss(
        seed,
        Some(Box::new(rec.clone())),
        CreatorGroup::Raw(raw),
        joiner_params(),
        None,
        None,
    )
    .await;
    assert!(
        matches!(
            &result,
            Err(scp_protocol::context::ContextError::ContextBindingRefused { reason, .. })
                if refusal(reason)
        ),
        "expected the binding refusal, got {:?}",
        result.as_ref().err()
    );
    assert_binding_refused_no_side_effects(result, &j, &rec).await;
}

/// The committed extension of `ctx_hex(seed)` with `creation_timestamp_secs`
/// set to `t0`, in its RFC 8785 form (§5.13.3 "Serialization"), written with
/// `IntegerBound::Exact` because the extension's own writer refuses a value
/// above 2^53 − 1, which is what a test of that bound needs to present.
fn extension_bytes_with_t0(seed: u8, t0: u64) -> Vec<u8> {
    let ext = ActorContextExtension {
        creation_timestamp_secs: t0,
        ..honest_ext(&ctx_hex(seed), &joiner_params())
    };
    scp_protocol::jcs::to_vec(&ext, scp_protocol::jcs::IntegerBound::Exact)
        .expect("extension serializes")
}

/// §5.13.3 rule 1: an extension that omits `creation_timestamp_secs` is not a
/// valid `0xFF02` extension, so the joiner refuses the group before install.
#[tokio::test]
async fn join_refuses_an_extension_without_a_creation_timestamp() {
    let seed = 0xd1;
    let mut json = serde_json::to_value(honest_ext(&ctx_hex(seed), &joiner_params()))
        .expect("extension to JSON");
    json.as_object_mut()
        .expect("extension is a JSON object")
        .remove("creation_timestamp_secs")
        .expect("the honest extension carries the field");
    let raw = scp_protocol::jcs::to_vec(&json, scp_protocol::jcs::IntegerBound::Exact)
        .expect("JCS bytes");
    assert_join_refuses_creator_extension(seed, raw, |reason| {
        matches!(
            reason,
            scp_protocol::context::ScpContextBindingError::DeserializationFailed(msg)
                if msg.contains("creation_timestamp_secs")
        )
    })
    .await;
}

/// §5.13.3 "Serialization": a committed `creation_timestamp_secs` above
/// 2^53 − 1 is refused before install.
#[tokio::test]
async fn join_refuses_a_creation_timestamp_above_two_to_the_53_minus_one() {
    let seed = 0xd2;
    let over = scp_protocol::context::MAX_CREATION_TIMESTAMP_SECS + 1;
    assert_join_refuses_creator_extension(seed, extension_bytes_with_t0(seed, over), |reason| {
        *reason
            == scp_protocol::context::ScpContextBindingError::CreationTimestampOutOfRange {
                value: over,
            }
    })
    .await;
}

/// §5.13.3 rule 9: a committed `creation_timestamp_secs` later than the
/// joiner's clock plus the §9.8.2 future bound is refused before install,
/// because it would delay the joiner's TTL deadline past the consented TTL.
#[tokio::test]
async fn join_refuses_a_creation_timestamp_beyond_the_future_bound() {
    let seed = 0xd3;
    let future = scp_clock::Clock::now_secs(&scp_clock::SystemClock)
        + scp_protocol::context::CREATION_TIMESTAMP_FUTURE_BOUND_SECS
        + 3_600;
    assert_join_refuses_creator_extension(seed, extension_bytes_with_t0(seed, future), |reason| {
        matches!(
            reason,
            scp_protocol::context::ScpContextBindingError::CreationTimestampInFuture { value, .. }
                if *value == future
        )
    })
    .await;
}

// ---------------------------------------------------------------------------
// §5.13.3 "TTL and promotion policy", "Context mode", rules 1 and 10: the
// joiner reads `ttl_secs`, `promotion_policy` and `context_mode` from the
// committed `0xFF02` extension and refuses a bundle or group that disagrees.
// ---------------------------------------------------------------------------

/// `joiner_params()` with a TTL of `ttl_secs` (none for `None`) and
/// `promotion`.
fn ttl_params(
    ttl_secs: Option<u64>,
    promotion: scp_protocol::context::PromotionPolicy,
) -> ContextParams {
    ContextParams {
        ttl: ttl_secs.map(std::time::Duration::from_secs),
        promotion_policy: promotion,
        ..joiner_params()
    }
}

/// Runs the join ladder over a group that commits `committed` while the
/// creator-signed bundle's `c` carries `bundle`, and asserts the binding
/// check refuses it with `refusal` before install, leaving no actor
/// (so no governance engine, admin set or TTL timer), no group and no
/// snapshot.
async fn assert_join_refuses_bundle_params(
    seed: u8,
    committed: ContextParams,
    bundle: ContextParams,
    refusal: scp_protocol::context::ScpContextBindingError,
) {
    let rec = RecordingPersistence::default();
    let (result, j) = run_join_with(
        seed,
        Some(Box::new(rec.clone())),
        Some(committed),
        bundle,
        None,
    )
    .await;
    assert!(
        matches!(
            &result,
            Err(scp_protocol::context::ContextError::ContextBindingRefused { reason, .. })
                if *reason == refusal
        ),
        "expected the binding refusal {refusal:?}, got {:?}",
        result.as_ref().err()
    );
    assert_binding_refused_no_side_effects(result, &j, &rec).await;
}

/// Rule 10: a bundle whose `c` carries a TTL of 7,200 s, joining a group
/// that commits 3,600 s, is refused with `TtlMismatch`.
#[tokio::test]
async fn join_refuses_a_bundle_ttl_other_than_the_committed_ttl_secs() {
    use scp_protocol::context::PromotionPolicy;
    assert_join_refuses_bundle_params(
        0x80,
        ttl_params(Some(3_600), PromotionPolicy::NoPromotion),
        ttl_params(Some(7_200), PromotionPolicy::NoPromotion),
        scp_protocol::context::ScpContextBindingError::TtlMismatch {
            extension: Some(3_600),
            params: Some(7_200),
        },
    )
    .await;
}

/// Rule 10: a bundle whose `c` carries `Promotable`, joining a group that
/// commits `promotion_policy` 0, is refused with `PromotionPolicyMismatch`.
#[tokio::test]
async fn join_refuses_a_bundle_promotion_policy_other_than_the_committed_one() {
    use scp_protocol::context::PromotionPolicy;
    assert_join_refuses_bundle_params(
        0x81,
        ttl_params(Some(3_600), PromotionPolicy::NoPromotion),
        ttl_params(Some(3_600), PromotionPolicy::Promotable),
        scp_protocol::context::ScpContextBindingError::PromotionPolicyMismatch {
            extension: 0,
            params: 1,
        },
    )
    .await;
}

/// Rule 10: a bundle whose `c` carries a TTL, joining a group whose
/// `ttl_secs` is null, is refused with `TtlMismatch`.
#[tokio::test]
async fn join_refuses_a_bundle_ttl_when_the_committed_ttl_secs_is_null() {
    use scp_protocol::context::PromotionPolicy;
    assert_join_refuses_bundle_params(
        0x82,
        ttl_params(None, PromotionPolicy::NoPromotion),
        ttl_params(Some(3_600), PromotionPolicy::NoPromotion),
        scp_protocol::context::ScpContextBindingError::TtlMismatch {
            extension: None,
            params: Some(3_600),
        },
    )
    .await;
}

/// Bob's join of `ctx_hex(seed)`, whose group commits `committed`, through
/// the honest creator-signed bundle for `committed` after `edit` changes it
/// and Alice signs it again. Returns the join result, Bob's supervisor, his
/// store and the context id.
async fn join_with_edited_bundle(
    seed: u8,
    committed: &ContextParams,
    edit: impl FnOnce(&mut ActorInvitationBundle),
) -> (
    Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
    Arc<Supervisor>,
    RecordingPersistence,
    String,
) {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(seed);
    let rec = RecordingPersistence::default();
    let (sup, _bob_crypto) = bob_supervisor(Some(Box::new(rec.clone())));
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let alice_crypto = NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    );
    let alice_owned = alice_crypto
        .create_mls_group_with_context(
            &honest_ext(&ctx_id, committed),
            scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
                .0
                .as_bytes(),
        )
        .expect("alice creates the SCP context group (0xFF02)");
    let welcome =
        alice_welcome_for_bob(&context_id_to_bytes(&ctx_id), alice_owned, &kp_public_bytes)
            .welcome_bytes;
    let recipient = wrapping_point(&sup, &bob).await;
    let mut bundle = signed_bundle(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        committed,
        welcome,
    );
    edit(&mut bundle);
    let hash = bundle
        .invitation_bundle_signing_hash()
        .expect("signing hash");
    bundle.signature = alice_signing_key().sign(&hash).to_bytes().to_vec();
    let req = seal_bundle(
        &bundle,
        &recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        reservation_id,
        some_pseudonym(),
    );
    let result = sup.spawn_actor_from_welcome(bob, req).await;
    (result, sup, rec, ctx_id)
}

/// A TTL whose deadline from `FIXTURE_T0` lies years ahead, so the joined
/// context does not expire while a test reads it.
const FAR_TTL_SECS: u64 = 400_000_000;

/// Waits for `rec` to persist a TTL deadline for `ctx_id` (the actor's
/// coalesced Class-C persist writes it) and returns it.
async fn persisted_ttl_deadline(rec: &RecordingPersistence, ctx_id: &str) -> u64 {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(d) = rec
                .store
                .get(ctx_id)
                .and_then(|s| s.value().ttl_deadline_secs)
            {
                return d;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the joiner persists a TTL deadline")
}

/// §5.10 and rule 10: after a join whose bundle passes every bundle check,
/// the joiner's TTL deadline is the committed `creation_timestamp_secs` plus
/// `ttl_secs`, and its TTL and promotion policy are the committed ones. The
/// bundle's `metadata_snapshot` disagrees with the extension in
/// `context_age_secs`, which no bundle check reads and which names a
/// creation at the joiner's clock, 0 s ago, in place of the committed
/// `FIXTURE_T0`; the deadline does not move with it.
#[tokio::test]
async fn welcome_joiner_installs_ttl_and_promotion_from_the_extension() {
    use scp_protocol::context::PromotionPolicy;
    let committed = ttl_params(Some(FAR_TTL_SECS), PromotionPolicy::Promotable);
    let (result, sup, rec, ctx_id) = join_with_edited_bundle(0x83, &committed, |bundle| {
        bundle.metadata_snapshot.operational.context_age_secs = Some(0);
        bundle
            .verify_structural_consistency()
            .expect("the edited bundle passes the snapshot check");
    })
    .await;
    result.expect("a bundle matching the group joins");
    assert_eq!(
        persisted_ttl_deadline(&rec, &ctx_id).await,
        FIXTURE_T0 + FAR_TTL_SECS,
        "the TTL deadline is the committed T0 plus ttl_secs"
    );
    let installed = sup.context_params(&ctx_id).await.expect("bob's params");
    assert_eq!(
        installed.ttl,
        Some(std::time::Duration::from_secs(FAR_TTL_SECS))
    );
    assert_eq!(installed.promotion_policy, PromotionPolicy::Promotable);
}

/// §5.12.3.1 step 2: a bundle whose `metadata_snapshot` alone names a TTL of
/// 7,200 s and no promotion, while `c` and the group commit a far TTL and
/// `Promotable`, fails the snapshot check before the binding check runs, so
/// no actor and no snapshot is left. The test of an install that ignores a
/// snapshot value is `welcome_joiner_installs_ttl_and_promotion_from_the_extension`.
#[tokio::test]
async fn welcome_join_refuses_a_metadata_snapshot_whose_ttl_and_promotion_disagree_with_c() {
    use scp_protocol::context::PromotionPolicy;
    let committed = ttl_params(Some(FAR_TTL_SECS), PromotionPolicy::Promotable);
    let (result, sup, rec, ctx_id) = join_with_edited_bundle(0x84, &committed, |bundle| {
        bundle.metadata_snapshot.structural.ttl = Some(7_200);
        bundle.metadata_snapshot.structural.promotion_policy = PromotionPolicy::NoPromotion;
    })
    .await;
    let err = result.expect_err("a snapshot that disagrees with c is refused");
    assert!(err.to_string().contains("metadata inconsistent"), "{err:?}");
    assert!(sup.lookup_for_test(&ctx_id).is_none(), "no actor");
    assert!(rec.store.get(&ctx_id).is_none(), "no snapshot");
}

/// Rule 10: a bundle whose `c` matches the group but whose governed `ttl`
/// (with a snapshot that agrees with it) names 7,200 s against a committed
/// `ttl_secs` of 3,600 is refused with `TtlMismatch`, so the TTL deadline a
/// joiner installs is always `T0` plus `ttl_secs`.
#[tokio::test]
async fn welcome_join_refuses_a_governed_ttl_other_than_the_committed_ttl_secs() {
    use scp_protocol::context::PromotionPolicy;
    let committed = ttl_params(Some(3_600), PromotionPolicy::NoPromotion);
    let (result, sup, rec, ctx_id) = join_with_edited_bundle(0x85, &committed, |bundle| {
        let governed = ttl_params(Some(7_200), PromotionPolicy::NoPromotion);
        bundle.governed = scp_protocol::context::GovernedParams::of(&governed);
        bundle.metadata_snapshot = build_metadata_snapshot(
            &governed,
            SnapshotRuntimeFacts {
                member_count: Some(1),
                creator_did: Some(DID::from(ALICE_DID)),
                ..SnapshotRuntimeFacts::default()
            },
        );
    })
    .await;
    assert_welcome_governed_ttl_refused(
        &result,
        &sup,
        &rec,
        &ctx_id,
        &scp_protocol::context::ScpContextBindingError::TtlMismatch {
            extension: Some(3_600),
            params: Some(7_200),
        },
    );
}

/// Asserts a Welcome join `result` was refused by rule 10's governed `ttl`
/// check with `refusal`, leaving no actor and no snapshot.
fn assert_welcome_governed_ttl_refused(
    result: &Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
    sup: &Supervisor,
    rec: &RecordingPersistence,
    ctx_id: &str,
    refusal: &scp_protocol::context::ScpContextBindingError,
) {
    assert!(
        matches!(
            result,
            Err(scp_protocol::context::ContextError::ContextBindingRefused {
                site: "spawn-from-Welcome",
                reason,
            }) if reason == refusal
        ),
        "expected {refusal:?}, got {:?}",
        result.as_ref().err()
    );
    assert!(sup.lookup_for_test(ctx_id).is_none(), "no actor");
    assert!(rec.store.get(ctx_id).is_none(), "no snapshot");
}

/// Bob's join of a group that commits a TTL of 3,600 s under `policy`,
/// through a re-signed bundle whose governed `ttl` is absent and whose
/// snapshot agrees with it, so every bundle check passes.
async fn join_with_absent_governed_ttl(
    seed: u8,
    policy: scp_protocol::context::PromotionPolicy,
) -> (
    Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
    Arc<Supervisor>,
    RecordingPersistence,
    String,
) {
    let committed = ttl_params(Some(3_600), policy);
    join_with_edited_bundle(seed, &committed, |bundle| {
        let governed = ttl_params(None, policy);
        bundle.governed = scp_protocol::context::GovernedParams::of(&governed);
        bundle.metadata_snapshot = build_metadata_snapshot(
            &governed,
            SnapshotRuntimeFacts {
                member_count: Some(1),
                creator_did: Some(DID::from(ALICE_DID)),
                ..SnapshotRuntimeFacts::default()
            },
        );
    })
    .await
}

/// Rule 10: in a context whose `promotion_policy` is 0, a bundle whose
/// governed `ttl` is absent while the group commits `ttl_secs` 3,600 is
/// refused with `TtlMismatch`, so the joiner never runs without the
/// committed deadline.
#[tokio::test]
async fn welcome_join_refuses_an_absent_governed_ttl_under_no_promotion() {
    let (result, sup, rec, ctx_id) =
        join_with_absent_governed_ttl(0x8c, scp_protocol::context::PromotionPolicy::NoPromotion)
            .await;
    assert_welcome_governed_ttl_refused(
        &result,
        &sup,
        &rec,
        &ctx_id,
        &scp_protocol::context::ScpContextBindingError::TtlMismatch {
            extension: Some(3_600),
            params: None,
        },
    );
}

/// Rule 10 and rule 13: in a context whose `promotion_policy` is 1, a bundle
/// whose governed `ttl` is absent while the group commits `ttl_secs` 3,600
/// is refused with `PromotionUnverified`, because no member checks the
/// committed promotion record yet (RCTX-017).
#[tokio::test]
async fn welcome_join_refuses_an_absent_governed_ttl_under_promotable() {
    let (result, sup, rec, ctx_id) =
        join_with_absent_governed_ttl(0x8d, scp_protocol::context::PromotionPolicy::Promotable)
            .await;
    assert_welcome_governed_ttl_refused(
        &result,
        &sup,
        &rec,
        &ctx_id,
        &scp_protocol::context::ScpContextBindingError::PromotionUnverified { ttl_secs: 3_600 },
    );
}

/// The honest extension of `ctx_hex(seed)` as a JSON object, for a test to
/// change one member of before writing its RFC 8785 bytes.
fn honest_extension_json(seed: u8) -> serde_json::Map<String, serde_json::Value> {
    match serde_json::to_value(honest_ext(&ctx_hex(seed), &joiner_params()))
        .expect("extension to JSON")
    {
        serde_json::Value::Object(map) => map,
        other => panic!("the extension is a JSON object, got {other}"),
    }
}

/// The RFC 8785 bytes of `json`, written with `IntegerBound::Exact` so a
/// member above 2^53 − 1 can be presented.
fn jcs_bytes(json: serde_json::Map<String, serde_json::Value>) -> Vec<u8> {
    scp_protocol::jcs::to_vec(
        &serde_json::Value::Object(json),
        scp_protocol::jcs::IntegerBound::Exact,
    )
    .expect("JCS bytes")
}

/// Rule 1: a group whose extension omits `member` is refused before install,
/// naming the member.
async fn assert_join_refuses_extension_without(seed: u8, member: &str) {
    let mut json = honest_extension_json(seed);
    json.remove(member)
        .expect("the honest extension carries the member");
    assert_join_refuses_creator_extension(seed, jcs_bytes(json), |reason| {
        matches!(
            reason,
            scp_protocol::context::ScpContextBindingError::DeserializationFailed(msg)
                if msg.contains(member)
        )
    })
    .await;
}

/// Rule 1 and "Serialization": a group whose extension sets `member` to
/// `value` is refused before install with `refusal`.
async fn assert_join_refuses_extension_value(
    seed: u8,
    member: &str,
    value: serde_json::Value,
    refusal: scp_protocol::context::ScpContextBindingError,
) {
    let mut json = honest_extension_json(seed);
    assert!(json.insert(member.to_owned(), value).is_some());
    assert_join_refuses_creator_extension(seed, jcs_bytes(json), |reason| *reason == refusal).await;
}

#[tokio::test]
async fn join_refuses_an_extension_without_ttl_secs() {
    assert_join_refuses_extension_without(0x86, "ttl_secs").await;
}

#[tokio::test]
async fn join_refuses_an_extension_without_promotion_policy() {
    assert_join_refuses_extension_without(0x87, "promotion_policy").await;
}

#[tokio::test]
async fn join_refuses_a_promotion_policy_of_2() {
    assert_join_refuses_extension_value(
        0x88,
        "promotion_policy",
        serde_json::json!(2),
        scp_protocol::context::ScpContextBindingError::PromotionPolicyOutOfRange { value: 2 },
    )
    .await;
}

#[tokio::test]
async fn join_refuses_a_ttl_secs_above_two_to_the_53_minus_one() {
    let over = scp_protocol::context::MAX_TTL_SECS + 1;
    assert_join_refuses_extension_value(
        0x89,
        "ttl_secs",
        serde_json::json!(over),
        scp_protocol::context::ScpContextBindingError::TtlOutOfRange { value: over },
    )
    .await;
}

/// "Context mode": a group whose extension omits `context_mode` is refused.
#[tokio::test]
async fn join_refuses_an_extension_without_context_mode() {
    assert_join_refuses_extension_without(0x8a, "context_mode").await;
}

/// "Context mode": a group whose extension carries `context_mode` 2 is
/// refused.
#[tokio::test]
async fn join_refuses_a_context_mode_of_2() {
    assert_join_refuses_extension_value(
        0x8b,
        "context_mode",
        serde_json::json!(2),
        scp_protocol::context::ScpContextBindingError::ContextModeOutOfRange { value: 2 },
    )
    .await;
}

// ===========================================================================
// SIGNED §5.12.3 INVITATION-BUNDLE CRYPTO ACCEPTANCE (ADR-049 Phase 2J, FFI-02
// Option A). These pin the open → verify → structural → §5.13.3 ladder that
// spawn-from-Welcome runs BEFORE deriving any authority: authority comes ONLY
// from the creator-signed, HPKE-sealed bundle, never from caller-supplied loose
// params (BLACK-2J10-001 admin-hijack). Each rejection has NO side effects and,
// where the reject fires BEFORE the irreversible ConfirmConsume, does NOT burn
// the single-use KeyPackage.
//
// Coverage notes:
//   * "signed params disagree with the committed 0xFF02 group" is covered by the
//     `tamper_*_mismatch_is_refused_before_install` tests above — with the FFI-02
//     reshape those now carry the divergence INSIDE the creator-signed bundle
//     (`bundle.verify` + `verify_structural_consistency` pass; the kept §5.13.3
//     `0xFF02` cross-check against the committed group is what rejects).
//   * "wrong-signer rejected" is covered by
//     `non_creator_signed_bundle_is_rejected_before_kp_consume` below.
// ===========================================================================

/// BLACK-2J10-001 — a bundle signed by a NON-creator key is rejected at the
/// creator-signature verify (step 2), BEFORE the irreversible `ConfirmConsume`.
/// The bundle claims `creator_did = ALICE` and honest params, but is signed by an
/// ATTACKER key; the resolver resolves `ALICE -> alice_vk`, so `bundle.verify`
/// fails closed. The KeyPackage is NOT burned: the SAME reservation + Welcome,
/// retried with a validly creator-signed bundle, then succeeds (a burned KP would
/// fail closed at the fused consume, as Test D shows).
#[tokio::test]
async fn non_creator_signed_bundle_is_rejected_before_kp_consume() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0xd1);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);
    let bob_recipient = wrapping_point(&sup, &bob).await;

    // Signed by an ATTACKER key, NOT alice's — `bundle.verify(alice_vk)` fails.
    let attacker = SigningKey::from_bytes(&[0xEE; 32]);
    let forged = seal_join_request(
        &attacker,
        &DID::from(ALICE_DID),
        &ctx_id,
        &joiner_params(),
        welcome.clone(),
        &bob_recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        reservation_id.clone(),
    );
    let err = sup
        .spawn_actor_from_welcome(bob.clone(), forged)
        .await
        .expect_err("a bundle NOT signed by the creator's #active key must be rejected");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::CryptoFailed(msg) if msg.contains("signature invalid")
        ),
        "expected the creator-signature refusal, got: {err:?}"
    );
    // Reject fired before any state build — nothing installed, no actor.
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no group may be installed after a signature refusal"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a signature refusal"
    );

    // KP NOT burned: the SAME reservation + Welcome, now validly creator-signed,
    // succeeds — proving the signature reject fired BEFORE `ConfirmConsume`.
    let honest = seal_join_request(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        &joiner_params(),
        welcome,
        &bob_recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        reservation_id,
    );
    sup.spawn_actor_from_welcome(bob, honest)
        .await
        .expect("the retry with a creator-signed bundle succeeds — the KP was never burned");
    assert_eq!(
        sup.member_count(&ctx_id).await,
        Some(2),
        "the valid retry stands up the live joiner actor"
    );
}

/// A tampered HPKE ciphertext fails the AEAD open — the join is refused with
/// `CryptoFailed("... open failed ...")` and no crypto / actor is left resident.
/// The AEAD tag binds `enc || pkRm || info || aad || ct`, so a single flipped
/// ciphertext byte is fatal and indistinguishable from a wrong-key error.
#[tokio::test]
async fn tampered_ciphertext_fails_aead_open() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0xd2);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);
    let bob_recipient = wrapping_point(&sup, &bob).await;

    let mut req = seal_join_request(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        &joiner_params(),
        welcome,
        &bob_recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        reservation_id,
    );
    // Flip a ciphertext byte -> the AEAD tag no longer verifies.
    req.sealed_bundle_ct[0] ^= 0xFF;

    let err = sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect_err("a tampered ciphertext must fail the AEAD open");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::CryptoFailed(msg) if msg.contains("open failed")
        ),
        "expected the AEAD open-failure refusal, got: {err:?}"
    );
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no group may be installed after an open failure"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after an open failure"
    );
}

/// A corrupted creator signature (flipped BEFORE sealing, so the AEAD open still
/// succeeds) is rejected at `bundle.verify` — `CryptoFailed("... signature
/// invalid ...")`, no crypto / actor resident.
#[tokio::test]
async fn tampered_bundle_signature_is_rejected() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0xd3);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);
    let bob_recipient = wrapping_point(&sup, &bob).await;

    let mut bundle = signed_bundle(
        &alice_signing_key(),
        &DID::from(ALICE_DID),
        &ctx_id,
        &joiner_params(),
        welcome,
    );
    // Corrupt the signature; the ciphertext stays intact so the open succeeds and
    // the creator-signature verify is what rejects.
    bundle.signature[0] ^= 0xFF;
    let req = seal_bundle(
        &bundle,
        &bob_recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        reservation_id,
        some_pseudonym(),
    );

    let err = sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect_err("a corrupted bundle signature must be rejected");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::CryptoFailed(msg) if msg.contains("signature invalid")
        ),
        "expected the creator-signature refusal, got: {err:?}"
    );
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no group may be installed after a signature refusal"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a signature refusal"
    );
}

/// A bundle whose `metadata_snapshot.structural.governance` diverges from the
/// signed `context_params.governance` is a signed self-contradiction — rejected
/// by `verify_structural_consistency` (spec §5.12.3.1 step 2) with
/// `CryptoFailed("... metadata inconsistent ...")`, no crypto / actor resident.
/// The bundle is otherwise validly creator-signed, so this pins the structural
/// check specifically (not the signature).
#[tokio::test]
async fn structurally_inconsistent_bundle_is_rejected() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0xd4);
    let _ctx_bytes = context_id_to_bytes(&ctx_id);

    let (sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;
    let (_alice, welcome) = alice_welcome_for(&ctx_id, &kp_public_bytes);
    let bob_recipient = wrapping_point(&sup, &bob).await;

    // Hand-build a bundle whose structural governance diverges from the params
    // governance (bypassing `build_metadata_snapshot`, which copies structural
    // verbatim), then sign it VALIDLY.
    let params = joiner_params();
    let facts = SnapshotRuntimeFacts {
        member_count: Some(1),
        creator_did: Some(DID::from(ALICE_DID)),
        ..SnapshotRuntimeFacts::default()
    };
    let mut snapshot = build_metadata_snapshot(&params, facts);
    snapshot.structural.governance = scp_protocol::context::PublicGovernanceModel::Threshold {
        threshold: 1,
        signers: vec![DID::from("did:dht:z6MkStructuralInconsistencySigner")],
        voting_window_secs: 86_400,
    };
    let mut bundle = ActorInvitationBundle {
        context_id: ctx_id.clone(),
        creator_did: DID::from(ALICE_DID),
        relay_urls: vec![],
        welcome_message: welcome,
        key_material: InvitationKeyMaterial {
            context_metadata_key: *params.context_metadata_key.as_bytes(),
            sender_key_seed: None,
        },
        context_params: scp_protocol::context::GenesisParams::encode(&params).expect("genesis c"),
        governed: scp_protocol::context::GovernedParams::of(&params),
        metadata_snapshot: snapshot,
        signature: vec![],
    };
    let hash = bundle
        .invitation_bundle_signing_hash()
        .expect("signing hash");
    bundle.signature = alice_signing_key().sign(&hash).to_bytes().to_vec();
    let req = seal_bundle(
        &bundle,
        &bob_recipient,
        &ctx_id,
        &DID::from(ALICE_DID),
        reservation_id,
        some_pseudonym(),
    );

    let err = sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect_err("a structurally inconsistent bundle must be rejected");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::CryptoFailed(msg) if msg.contains("metadata inconsistent")
        ),
        "expected the structural-consistency refusal, got: {err:?}"
    );
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no group may be installed after a structural refusal"
    );
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no actor may be registered after a structural refusal"
    );
}

// ---------------------------------------------------------------------------
// Test M — the flagship end-to-end round trip: `Supervisor::invite_member`
// (creator side) → `spawn_actor_from_welcome` (joiner side). A real MLS
// add-member + a creator-signed, HPKE-sealed §5.12.3 bundle stands the invitee
// up as a live, bidirectionally-functional member.
// ---------------------------------------------------------------------------

/// Alice creates an encrypted context, `invite_member` (the flagship creator-side
/// path) runs the real in-actor governance MLS add and produces the signed,
/// sealed invitation for Bob's reserved KeyPackage, and Bob's
/// `spawn_actor_from_welcome` opens it (split custody), verifies the creator
/// signature, and stands up a live actor with the joined group installed at the
/// joined absolute epoch (1). Two DISTINCT non-vacuous invariants this test alone
/// pins: (i) the CREATOR's own `role_state` reflects Bob after the in-actor add
/// (`alice_sup.member_count == Some(2)` — the split-brain the old off-mailbox add
/// left behind is closed); (ii) the invited joiner comes up registered on its OWN
/// supervisor. Bob's KeyPackage carries his custody wrapping key as `0xFF01`,
/// attested by the #active key `pair_resolver` returns for `BOB_DID`, so the
/// invitation (sealed to that `0xFF01`) opens through his wrapping handle.
///
/// # Bidirectional round-trip relocated to fullstack (ADR-049 PR-7, SCP-CRYPTOMOVE-001)
///
/// This test used to additionally drive a bidirectional payload round-trip via
/// `NodeMlsFactory::mls_encrypt_management` / `open` DIRECTLY on the
/// providers. PR-7 moved the seal/open crypto onto the live actor, so the
/// bare-provider `take_into_actor` seam double-takes an already-actor-resident
/// context and panics. The full both-directions payload proof over the real actor
/// mailbox + transport lives at the fullstack test
/// `welcome_joiner_round_trips_application_traffic_in_both_directions`
/// (`crates/scp-testing/tests/integration/welcome_delivery.rs`).
#[tokio::test]
async fn invite_member_round_trip_stands_up_a_bidirectional_joiner() {
    let ctx_id = ctx_hex(0xd5);
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);

    // (a) Alice creates the encrypted context. `alice_crypto` is retained by the
    //     fixture but unused here — the payload round-trip relocated to fullstack.
    let (alice_sup, _alice_crypto) = alice_supervisor();
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the encrypted context");

    // (b) Bob reserves a KeyPackage from HIS OWN supervisor + store (declares
    //     0xFF02 via `reserve_bob_kp`'s wrapping-key publish). `bob_crypto` is
    //     retained by the fixture but unused — the round-trip relocated to fullstack.
    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;

    // (c) Alice invites Bob: the add is routed through the context actor's
    //     governance gate (SingleAdmin → auto-executes the real in-actor MLS
    //     add), then the returned Welcome is signed with alice's #active key
    //     and sealed into a §5.12.3 bundle to Bob's `0xFF01` wrapping key.
    let outcome = alice_sup
        .invite_member(
            ctx_id.clone(),
            alice.clone(),
            bob.clone(),
            kp_public_bytes,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(
                alice_signing_key().clone(),
            ),
        )
        .await
        .expect("alice seals an invitation for bob");
    // SingleAdmin creator invite must SEAL (governed contexts return `Err`, not a
    // deferral). The `Sealed` bundle is the SAME `SealedInvitation` wire type the
    // joiner consumes below — directly usable as the join input with no re-boxing
    // (the runtime `WelcomeJoinRequest` reads its `enc`/`ciphertext` straight off
    // the bundle). The enc is a 65-byte uncompressed DHKEM(P-256) point (§9.16.2).
    let InviteMemberOutcome::Sealed { bundle, .. } = outcome;
    assert_eq!(
        bundle.enc.len(),
        65,
        "the sealed enc is a 65-byte P-256 point"
    );
    assert_eq!(bundle.enc[0], 0x04, "the sealed enc is uncompressed SEC1");
    let enc = bundle.enc;
    let ciphertext = bundle.ciphertext;

    // (c') The creator's OWN role_state now reflects Bob (the split-brain the
    //      old off-mailbox add left behind is closed: the add ran in-actor).
    assert_eq!(
        alice_sup.member_count(&ctx_id).await,
        Some(2),
        "the in-actor governance add updates the CREATOR's membership/role_state"
    );

    // (d) Bob joins, opening through his supervisor's wrapping key: the
    //     `0xFF01` of his reserved KeyPackage, which `invite_member` sealed
    //     to after verifying the KeyPackage's `0xFF03` attestation.
    let _ = wrapping_point(&bob_sup, &bob).await;
    let req = WelcomeJoinRequest {
        context_id: ctx_id.clone(),
        creator_did: alice.clone(),
        sealed_bundle_enc: enc,
        sealed_bundle_ct: ciphertext,
        reservation_id,
        local_pseudonym: some_pseudonym(),
    };
    let handle = bob_sup
        .spawn_actor_from_welcome(bob.clone(), req)
        .await
        .expect("bob joins from alice's real invitation");
    assert_eq!(handle.context_id(), ctx_id);

    // (e) Bob is a live, registered member on HIS OWN supervisor, and his joined
    //     group is installed at the joined absolute epoch (1) — the invitation
    //     built the group at epoch 0 and the add-Commit advanced it to 1, so the
    //     Welcome is FOR epoch 1. `Some(1)` discriminates against an absent group
    //     (`None`) and a wrong seed.
    assert_eq!(
        bob_sup.member_count(&ctx_id).await,
        Some(2),
        "the invited joiner stands up a live, send-capable actor"
    );
    assert!(
        bob_sup.lookup_for_test(&ctx_id).is_some(),
        "a context actor handle is registered for the invited joiner"
    );
    assert_eq!(
        bob_sup.local_mls_epoch(&ctx_id).await,
        Some(1),
        "bob's joined MLS group is installed at the joined absolute epoch (1)"
    );
}

/// Alice invites Bob into her live context `ctx_id` through the production
/// `invite_member` path, and Bob joins from that invitation on his own
/// supervisor, which this returns.
async fn invite_bob_and_join(alice_sup: &Arc<Supervisor>, ctx_id: &str) -> Arc<Supervisor> {
    let (bob_sup, joined) = invite_bob(alice_sup, ctx_id).await;
    joined.expect("bob joins from alice's invitation");
    bob_sup
}

/// Alice invites Bob into `ctx_id` through `invite_member`; returns Bob's
/// supervisor and the result of his join from that invitation.
async fn invite_bob(
    alice_sup: &Arc<Supervisor>,
    ctx_id: &str,
) -> (
    Arc<Supervisor>,
    Result<scp_runtime_core::context::ContextHandle, scp_protocol::context::ContextError>,
) {
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);
    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;
    let InviteMemberOutcome::Sealed { bundle, .. } = alice_sup
        .invite_member(
            ctx_id.to_owned(),
            alice.clone(),
            bob.clone(),
            kp_public_bytes,
            &CommandSigner::local_ed25519(alice_signing_key().clone()),
        )
        .await
        .expect("alice seals an invitation for bob");
    let _ = wrapping_point(&bob_sup, &bob).await;
    let joined = bob_sup
        .spawn_actor_from_welcome(
            bob,
            WelcomeJoinRequest {
                context_id: ctx_id.to_owned(),
                creator_did: alice,
                sealed_bundle_enc: bundle.enc,
                sealed_bundle_ct: bundle.ciphertext,
                reservation_id,
                local_pseudonym: some_pseudonym(),
            },
        )
        .await;
    (bob_sup, joined)
}

/// A context promoted before the invite (spec 05 §5.10): the invitation
/// carries the governed values beside `c`, which never changes, so its
/// governed `ttl` is absent while the group commits `ttl_secs` 3,600. No
/// member checks the committed promotion record of rule 13 yet, so the
/// joiner refuses the join with `PromotionUnverified` (§5.13.3 rule 10) and
/// installs nothing; RCTX-017 makes it hold the promotion.
#[tokio::test]
async fn welcome_join_of_a_context_promoted_before_the_invite_is_refused() {
    use scp_protocol::context::governance::GovernanceAction;
    use scp_protocol::context::{MemoryScope, PromotionPolicy};

    let ctx_id = ctx_hex(0xd8);
    let alice = DID::from(ALICE_DID);
    let (alice_sup, _alice_crypto) = alice_supervisor();
    let params = ContextParams {
        ttl: Some(std::time::Duration::from_secs(3600)),
        memory_scope: MemoryScope::Ephemeral,
        promotion_policy: PromotionPolicy::Promotable,
        ..joiner_params()
    };
    alice_sup
        .create_context(
            ctx_id.clone(),
            params,
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates a context with a TTL");
    alice_sup
        .propose_governance_action(
            &ctx_id,
            &alice,
            GovernanceAction::PromoteContext
                .try_into()
                .expect("a plain action"),
            &CommandSigner::local_ed25519(alice_signing_key().clone()),
        )
        .await
        .expect("alice, the only member, promotes the context");
    let promoted = alice_sup
        .context_params(&ctx_id)
        .await
        .expect("alice's params");
    assert_eq!(promoted.ttl, None, "the promotion executed");
    assert_eq!(promoted.memory_scope, MemoryScope::Full);
    assert!(
        alice_sup
            .genesis_params(&ctx_id)
            .await
            .expect("alice's genesis")
            .params()
            .ttl
            .is_some(),
        "c keeps the genesis TTL"
    );

    let (bob_sup, joined) = invite_bob(&alice_sup, &ctx_id).await;
    assert!(
        matches!(
            &joined,
            Err(scp_protocol::context::ContextError::ContextBindingRefused {
                site: "spawn-from-Welcome",
                reason: scp_protocol::context::ScpContextBindingError::PromotionUnverified {
                    ttl_secs: 3_600
                },
            })
        ),
        "{:?}",
        joined.as_ref().err()
    );
    assert!(bob_sup.lookup_for_test(&ctx_id).is_none(), "no actor");
}

/// A pseudonym rotation policy governance replaced before the invite reaches
/// the joiner as replaced (spec 09 §9.10.4.1).
#[tokio::test]
async fn welcome_joiner_holds_a_rotation_policy_governance_replaced_before_the_invite() {
    use scp_protocol::context::PseudonymRotationPolicy;
    use scp_protocol::context::governance::GovernanceAction;

    let ctx_id = ctx_hex(0xd9);
    let alice = DID::from(ALICE_DID);
    let (alice_sup, _alice_crypto) = alice_supervisor();
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the context");
    let policy = PseudonymRotationPolicy {
        interval_secs: Some(3600),
        on_membership_change: true,
    };
    assert_ne!(joiner_params().pseudonym_rotation, Some(policy));
    alice_sup
        .propose_governance_action(
            &ctx_id,
            &alice,
            GovernanceAction::ModifyPseudonymRotationPolicy {
                new_policy: Some(policy),
            }
            .try_into()
            .expect("a plain action"),
            &CommandSigner::local_ed25519(alice_signing_key().clone()),
        )
        .await
        .expect("alice replaces the rotation policy");

    let bob_sup = invite_bob_and_join(&alice_sup, &ctx_id).await;
    let joined = bob_sup.context_params(&ctx_id).await.expect("bob's params");
    assert_eq!(joined.pseudonym_rotation, Some(policy));
}

/// A creator's requirement list given out of canonical order: the creator
/// reads the list `c` holds, in the canonical order of spec 05 §5.12.3.5
/// general rule 7, so the creator and a Welcome joiner answer the same list in
/// the same order, and neither answers the caller's order.
#[tokio::test]
async fn creator_and_welcome_joiner_answer_one_requirement_order_from_unsorted_input() {
    let requirement = |uri: &str| -> scp_protocol::trust::CapabilityRequirement {
        scp_protocol::trust::RawCapabilityRequirement {
            capability: uri.parse().expect("capability URI"),
            verification_level: scp_protocol::trust::VerificationLevel::SelfAttested,
            trusted_verifiers: Vec::new(),
            retry_cap: None,
        }
        .try_into()
        .expect("valid requirement")
    };
    let pair = vec![
        requirement("scp:capability:code-review/v1"),
        requirement("scp:capability:bias-resistance/v1"),
    ];
    let canonical = scp_protocol::context::GenesisParams::encode(&ContextParams {
        capability_requirements: pair.try_into().expect("valid list"),
        ..joiner_params()
    })
    .expect("genesis c")
    .params()
    .capability_requirements
    .clone();
    let mut unsorted: Vec<_> = canonical.as_slice().to_vec();
    unsorted.reverse();
    let unsorted: scp_protocol::trust::CapabilityRequirements =
        unsorted.try_into().expect("valid list");
    assert_ne!(
        unsorted, canonical,
        "non-vacuity: the input is out of canonical order"
    );

    let ctx_id = ctx_hex(0xda);
    let alice = DID::from(ALICE_DID);
    let (alice_sup, _alice_crypto) = alice_supervisor();
    alice_sup
        .create_context(
            ctx_id.clone(),
            ContextParams {
                capability_requirements: unsorted,
                ..joiner_params()
            },
            alice,
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the context");
    let bob_sup = invite_bob_and_join(&alice_sup, &ctx_id).await;
    let creator = alice_sup
        .capability_requirements_checked(&ctx_id)
        .await
        .expect("the creator's admission read answers");
    let joiner = bob_sup
        .capability_requirements_checked(&ctx_id)
        .await
        .expect("the joiner's admission read answers");
    assert_eq!(creator, canonical);
    assert_eq!(joiner, canonical);
}

/// `invite_member` seals the context's stored relay set (§5.12.3.1
/// `relay_urls`, PUSH-025) and takes no relay list from its caller, so the
/// joiner stores exactly the set the creator holds, in stored order.
#[tokio::test]
async fn invite_member_seals_the_creators_stored_relay_set() {
    let ctx_id = ctx_hex(0xd6);
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);
    let stored = vec![
        "wss://relay-a.example/scp/v1".to_owned(),
        "wss://relay-b.example/scp/v1".to_owned(),
    ];

    let (alice_sup, _alice_crypto) = alice_supervisor();
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            stored.clone(),
        )
        .await
        .expect("alice creates the encrypted context");
    assert_eq!(
        alice_sup.context_relay_urls(&ctx_id).await,
        Some(stored.clone())
    );

    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;

    let InviteMemberOutcome::Sealed { bundle, .. } = alice_sup
        .invite_member(
            ctx_id.clone(),
            alice.clone(),
            bob.clone(),
            kp_public_bytes,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(
                alice_signing_key().clone(),
            ),
        )
        .await
        .expect("alice seals an invitation for bob");
    let enc = bundle.enc;

    let _ = wrapping_point(&bob_sup, &bob).await;
    let req = WelcomeJoinRequest {
        context_id: ctx_id.clone(),
        creator_did: alice.clone(),
        sealed_bundle_enc: enc,
        sealed_bundle_ct: bundle.ciphertext,
        reservation_id,
        local_pseudonym: some_pseudonym(),
    };
    bob_sup
        .spawn_actor_from_welcome(bob.clone(), req)
        .await
        .expect("bob joins from alice's invitation");
    assert_eq!(
        bob_sup.context_relay_urls(&ctx_id).await,
        Some(stored),
        "the joiner stores the creator's relay set in stored order"
    );
}

// ---------------------------------------------------------------------------
// Test M2 — root fix: the governance AddMember broadcasts its epoch Commit.
// ---------------------------------------------------------------------------

/// A transport that watches for a non-empty `send_message` to ONE expected
/// routing id and flips an atomic flag when it sees one. Used to prove the
/// add-member Commit was broadcast to existing members. `send_message`
/// succeeds (so the Commit is delivered, not enqueued for retry); all other
/// operations are inert. An [`AtomicBool`](std::sync::atomic::AtomicBool)
/// avoids a `Mutex` on the sync transport hot path.
struct BroadcastWatchTransport {
    /// The routing id whose broadcast proves the fix (`context_routing_id`).
    expected_routing: [u8; 32],
    /// Set to `true` when a non-empty `send_message` to `expected_routing` is
    /// observed.
    saw_broadcast: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl ContextTransportProvider for BroadcastWatchTransport {
    fn is_connected(&self) -> bool {
        true
    }

    async fn publish_context(
        &self,
        _context_id: &[u8; 32],
        _params: &ContextParams,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    async fn delete_published(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    async fn send_message(
        &self,
        context_id: &[u8; 32],
        encrypted_payload: &[u8],
        _ttl: scp_protocol::envelope::outer::BlobTtl,
    ) -> Result<(), scp_protocol::context::ContextError> {
        if *context_id == self.expected_routing && !encrypted_payload.is_empty() {
            self.saw_broadcast
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
}

/// Builds Alice's creator supervisor wired to a caller-supplied transport (so a
/// test can observe the outbound Commit broadcast). Mirrors [`alice_supervisor`]
/// otherwise.
fn alice_supervisor_with_transport(
    transport: Box<dyn ContextTransportProvider>,
) -> (Arc<Supervisor>, Arc<NodeMlsFactory>) {
    let crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let event_log: Box<dyn ContextEventLogProvider> = Box::new(MerkleEventLogProvider::new());
    let sup = Supervisor::with_providers(
        Arc::clone(&crypto),
        transport,
        event_log,
        pair_resolver(),
        None,
        None,
        None,
        None,
        fresh_mls_storage(),
        scp_runtime::domain_handlers(),
    );
    (sup, crypto)
}

/// Proves the ROOT fix: `execute_add_member` now broadcasts the epoch-advancing
/// MLS Commit to the existing members (parity with remove/reset). Before the
/// fix the add's Commit was only buffered into the broadcast-suppressed
/// `WelcomeGenerated` event and NEVER hit the transport — so an add into a
/// multi-member context silently desynced every existing member. Here the
/// invite routes `AddMember` through the actor; the recording transport must
/// capture a `send_message` to the context routing id carrying the Commit.
#[tokio::test]
async fn invite_member_broadcasts_the_add_commit_to_existing_members() {
    let ctx_id = ctx_hex(0xd6);
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);

    let want_routing = scp_protocol::context::context_routing_id(&ctx_id);
    let saw_broadcast = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let transport = BroadcastWatchTransport {
        expected_routing: want_routing,
        saw_broadcast: Arc::clone(&saw_broadcast),
    };
    let (alice_sup, _alice_crypto) = alice_supervisor_with_transport(Box::new(transport));
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the encrypted context");

    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;

    let outcome = alice_sup
        .invite_member(
            ctx_id.clone(),
            alice.clone(),
            bob.clone(),
            kp_public_bytes,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(
                alice_signing_key().clone(),
            ),
        )
        .await
        .expect("alice invites bob");
    assert!(
        matches!(outcome, InviteMemberOutcome::Sealed { .. }),
        "SingleAdmin invite seals a bundle"
    );

    // The add's Commit must have been broadcast to the context routing id.
    assert!(
        saw_broadcast.load(std::sync::atomic::Ordering::SeqCst),
        "the in-actor governance add must broadcast its epoch Commit to existing \
         members (a non-empty send_message to the context routing id)"
    );
}

// ---------------------------------------------------------------------------
// Test M3 — auth by construction: a voting context refuses the invite.
// ---------------------------------------------------------------------------

/// A voting governance model (`Threshold`) does NOT authorize a unilateral
/// invite. `invite_member` refuses BEFORE proposing — it does NOT create a
/// dead-on-arrival pending proposal — and returns
/// `Err(ContextError::InvalidState)` because governed-context invitations are
/// not yet implemented, adding NO member (no sealed bundle, no MLS add, no
/// proposal). This is the structural auth gate: an honest error, not a
/// phantom-success outcome that drops the invite while claiming a deferral.
#[tokio::test]
async fn invite_member_into_voting_context_is_rejected() {
    let ctx_id = ctx_hex(0xd7);
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);

    let voting_params = ContextParams {
        governance: GovernanceModelConfig::Threshold {
            threshold: 2,
            signers: vec![alice.clone(), bob.clone()],
            voting_window_secs: 86_400,
        },
        ..joiner_params()
    };

    let (alice_sup, _alice_crypto) = alice_supervisor();
    alice_sup
        .create_context(
            ctx_id.clone(),
            voting_params,
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the voting context");

    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;

    let err = alice_sup
        .invite_member(
            ctx_id.clone(),
            alice.clone(),
            bob.clone(),
            kp_public_bytes,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(
                alice_signing_key().clone(),
            ),
        )
        .await
        .expect_err("a voting context refuses a unilateral invite with an error");

    // The refusal is an honest `InvalidState` error — no phantom-success
    // outcome, no proposal, no member.
    assert!(
        matches!(err, scp_protocol::context::ContextError::InvalidState(_)),
        "a unilateral invite into a voting context is refused with InvalidState; got {err:?}"
    );
    // No member was added — the add did not run.
    assert_eq!(
        alice_sup.member_count(&ctx_id).await,
        Some(1),
        "the refused invite adds NO member to the voting context"
    );
    // And NO proposal was created: the SingleAdmin-only gate returns before any
    // governance proposal is submitted, so the context has zero pending
    // proposals.
    assert!(
        alice_sup
            .list_proposals(&ctx_id)
            .await
            .expect("listing proposals succeeds")
            .is_empty(),
        "the refused invite creates NO governance proposal"
    );
}

// ---------------------------------------------------------------------------
// Test M4 — auth by construction: a non-admin caller cannot invite.
// ---------------------------------------------------------------------------

/// A non-admin caller inviting into a `SingleAdmin` context is rejected by the
/// governance gate (`propose_governance_action_checked` verifies the proposer's
/// `governance:propose` capability, and `SingleAdminEngine::propose` rejects any
/// non-admin proposer). `invite_member` returns `Err` and adds NO member —
/// authorization is a property of the governance gate, not an ad-hoc check.
#[tokio::test]
async fn invite_member_by_non_admin_is_rejected() {
    let ctx_id = ctx_hex(0xd8);
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);

    // Alice creates the SingleAdmin context (she is the admin).
    let (alice_sup, _alice_crypto) = alice_supervisor();
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the encrypted SingleAdmin context");

    // Bob (NOT the admin, not even a member) reserves a KeyPackage and attempts
    // to invite himself using HIS OWN signing key as the proposer.
    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;

    let result = alice_sup
        .invite_member(
            ctx_id.clone(),
            bob.clone(),
            bob.clone(),
            kp_public_bytes,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(
                bob_signing_key().clone(),
            ),
        )
        .await;

    assert!(
        result.is_err(),
        "a non-admin caller must not be able to invite into a SingleAdmin context; got {result:?}"
    );
    // No member was added — the governance gate rejected before the add ran.
    assert_eq!(
        alice_sup.member_count(&ctx_id).await,
        Some(1),
        "a rejected non-admin invite adds NO member"
    );
}

// ---------------------------------------------------------------------------
// Test M5 — no zombie member on a post-add sealing/delivery failure (FIX 4).
// ---------------------------------------------------------------------------

/// A transport that BROADCASTS successfully (so the add's epoch Commit is
/// delivered and the add itself succeeds) but whose invitation delivery
/// (`send_to_routing_id`) returns a FATAL (non-`TransportFailed`) error. This
/// drives the post-add failure path: the invitee is really added, but the sealed
/// Welcome can never be delivered.
struct FatalDeliveryTransport;

#[async_trait::async_trait]
impl ContextTransportProvider for FatalDeliveryTransport {
    fn is_connected(&self) -> bool {
        true
    }

    async fn publish_context(
        &self,
        _context_id: &[u8; 32],
        _params: &ContextParams,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    async fn delete_published(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    // Commit broadcast succeeds (so both the add and the compensating remove
    // deliver their epoch Commits without enqueuing).
    async fn send_message(
        &self,
        _context_id: &[u8; 32],
        _encrypted_payload: &[u8],
        _ttl: scp_protocol::envelope::outer::BlobTtl,
    ) -> Result<(), scp_protocol::context::ContextError> {
        Ok(())
    }

    // Invitation delivery fails FATALLY (not `TransportFailed`), so the invitee
    // gets nothing — this is the case that must trigger the compensating remove.
    async fn send_to_routing_id(
        &self,
        _routing_id: &[u8; 32],
        _payload: &[u8],
        _ttl: u32,
    ) -> Result<(), scp_protocol::context::ContextError> {
        Err(scp_protocol::context::ContextError::CryptoFailed(
            "fatal invitation delivery failure (test)".to_owned(),
        ))
    }
}

/// Proves FIX 4: after the governance add commits (real MLS add + role_state +
/// broadcast Commit), a FATAL failure in the invitation sealing/delivery path
/// must NOT leave a zombie member behind. `invite_member` dispatches a
/// compensating `RemoveMember` through the same actor governance gate (which
/// broadcasts its own Commit) and surfaces the original error, so the group is
/// restored to its pre-invite membership.
#[tokio::test]
async fn invite_member_rolls_back_the_add_on_delivery_failure() {
    let ctx_id = ctx_hex(0xd9);
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);

    let (alice_sup, _alice_crypto) =
        alice_supervisor_with_transport(Box::new(FatalDeliveryTransport));
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the encrypted context");

    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;

    let result = alice_sup
        .invite_member(
            ctx_id.clone(),
            alice.clone(),
            bob.clone(),
            kp_public_bytes,
            &scp_runtime_core::context::actor::CommandSigner::local_ed25519(
                alice_signing_key().clone(),
            ),
        )
        .await;

    // The fatal delivery error is surfaced to the caller.
    assert!(
        result.is_err(),
        "a fatal post-add delivery failure surfaces as an error; got {result:?}"
    );
    // And the added member was rolled back — no zombie. The compensating remove
    // ran through the actor governance gate, so the creator's membership is back
    // to just alice.
    assert_eq!(
        alice_sup.member_count(&ctx_id).await,
        Some(1),
        "the compensating remove rolls back the added member — no zombie member remains"
    );
}

// ---------------------------------------------------------------------------
// Test N — BLACK-2J10-001-R creator-substitution regression (§5.13.3 rule 8).
// ---------------------------------------------------------------------------

/// An honest SingleAdmin context commits `creator_did = Alice` into its `0xFF02`
/// group-context extension. Mallory (an in-group member) forges an invitation
/// bundle that names HERSELF as `creator_did`, signs it with her OWN key (which
/// the resolver resolves, so the bundle signature verifies), and carries Alice's
/// REAL params — so every bundle check passes. The join is nonetheless REJECTED
/// by the §5.13.3 rule-8 creator binding (`bundle.creator_did` != the committed
/// genesis creator), BEFORE any `SingleAdminEngine(Mallory)` is built or any
/// crypto is installed.
///
/// Mallory carries Alice's real params, so `governance_policy_hash` (which
/// commits Alice as the `SingleAdmin` admin) matches; only the creator
/// binding ties `bundle.creator_did` to the committed creator, and without it
/// `build_welcome_joiner_state` would install Mallory as the context admin.
#[tokio::test]
async fn spawn_from_welcome_rejects_creator_substitution_before_admin_install() {
    let bob = DID::from(BOB_DID);
    let ctx_id = ctx_hex(0x9e);
    let ctx_bytes = context_id_to_bytes(&ctx_id);
    // The joiner params are SingleAdmin, the model whose admin the forged
    // bundle's creator would become.
    let params = joiner_params();
    assert!(
        matches!(params.governance, GovernanceModelConfig::SingleAdmin { .. }),
        "the regression targets the SingleAdmin governance model"
    );

    // Bob's joiner supervisor with a resolver that also resolves Mallory, so her
    // self-signed bundle passes the signature check and the rule-8 binding is the
    // sole reason for rejection.
    let (sup, _bob_crypto) = bob_supervisor_with_resolver(None, trio_resolver());
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;

    // Alice creates the honest SCP group (its `0xFF02` extension commits
    // creator = Alice via `honest_ext`) and adds Bob's reserved KP, producing the
    // real Welcome. The committed extension rides through the add Commit unchanged
    // as part of the group's cryptographic identity, so it still binds creator =
    // Alice regardless of who issued the add.
    let alice_crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let alice_owned = alice_crypto
        .create_mls_group_with_context(
            &honest_ext(&ctx_id, &params),
            scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
                .0
                .as_bytes(),
        )
        .expect("alice creates the honest SCP context group committing creator=Alice");
    let add_output = alice_welcome_for_bob(&ctx_bytes, alice_owned, &kp_public_bytes);

    // Mallory's forged bundle: creator_did = Mallory, signed with Mallory's key,
    // params = Alice's REAL params. Hints == Mallory so the HPKE open succeeds and
    // the §5.13.3 rule-8 binding is what rejects (not the open or the signature).
    let mallory = DID::from(MALLORY_DID);
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let bundle = signed_bundle(
        &mallory_signing_key(),
        &mallory,
        &ctx_id,
        &params,
        add_output.welcome_bytes,
    );
    let req = seal_bundle(
        &bundle,
        &bob_recipient,
        &ctx_id,
        &mallory,
        reservation_id,
        some_pseudonym(),
    );

    let err = sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect_err("a creator-substituted bundle must be rejected");

    // The rejection is the §5.13.3 rule-8 creator-DID binding.
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::ContextBindingRefused {
                site: "spawn-from-Welcome",
                reason: scp_protocol::context::ScpContextBindingError::CreatorMismatch { .. },
            }
        ),
        "expected the rule-8 creator-binding rejection, got {err:?}"
    );

    // No `SingleAdminEngine(Mallory)`: the binding check fires BEFORE
    // `install_joined_group` and `build_welcome_joiner_state` (which builds the
    // governance engine from `creator_did`), so NO context actor is registered
    // and Bob's crypto provider has NO installed group for this id.
    assert!(
        sup.lookup_for_test(&ctx_id).is_none(),
        "no context actor may be registered for a creator-substituted join — \
         build_welcome_joiner_state (and SingleAdminEngine::new) never ran"
    );
    assert_eq!(
        sup.member_count(&ctx_id).await,
        None,
        "an unregistered context yields None member_count — no admin was installed"
    );
    assert!(
        sup.local_mls_epoch(&ctx_id).await.is_none(),
        "no MLS group may be installed after a creator-binding rejection"
    );
}

// ---------------------------------------------------------------------------
// FIX 1 (BLACK-2JF-01) — `discard_joined_context` is a COMPLETE teardown.
// ---------------------------------------------------------------------------

/// The FFI compensating path (a post-irreversible-commit join step failing —
/// e.g. a concurrent close/leave removed the bridge state before the
/// authenticated ceiling could be synced) must FULLY reverse what
/// `spawn_actor_from_welcome` materialized, not merely drop the in-memory actor
/// handle. `discard_joined_context` removes the actor AND destroys the resident
/// MLS crypto group AND deletes the durable Class-S snapshot the join persisted,
/// mirroring the entrypoint's OWN post-consume rollback arms. A bare
/// `despawn_actor` would leave the crypto group + snapshot behind, so on restart
/// the "torn-down" context would RESURRECT (FFI/runtime divergence) and the
/// residual snapshot would block a fresh re-join via the durable
/// first-writer-wins precheck (Precheck D).
///
/// This drives a REAL happy-path join (installs a group, registers an actor,
/// persists a snapshot into the shared recording store), asserts all three
/// pieces of state exist, then calls `discard_joined_context` and asserts each
/// is fully reversed: no actor handle remains, the crypto group is destroyed,
/// and no durable snapshot remains — so a subsequent restore (which reads
/// `load_context`) finds NOTHING to resurrect.
#[tokio::test]
async fn discard_joined_context_fully_reverses_a_welcome_join() {
    let rec = RecordingPersistence::default();
    let (result, j) = join_bob(0x6d, Some(Box::new(rec.clone()))).await;
    result.expect("the happy-path join succeeds");

    // --- Pre-teardown: all three pieces of join state are present. ---
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_some(),
        "a live context actor is registered for the joiner"
    );
    assert!(
        j.sup.local_mls_epoch(&j.ctx_id).await.is_some(),
        "the joined MLS group is resident in the crypto provider"
    );
    assert!(
        rec.load_context(&j.ctx_id)
            .await
            .expect("load never errors")
            .is_some(),
        "the join persisted an initial Class-S snapshot"
    );

    // Populate the supervisor-owned Class-M floor registry with a real
    // per-sender registry floor for this ctx (as the mirror-forward would on
    // live traffic) so the teardown has non-empty state to prune (ADR-049
    // PR-4). `max_advance = u64::MAX` keeps the single +1 advance well within
    // the overshoot ceiling without importing the const.
    j.sup
        .check_and_advance_sender_epoch_for_test(&j.ctx_bytes, BOB_DID, 1, u64::MAX)
        .expect("first sender-epoch advance is accepted");
    assert!(
        j.sup.floors_for_test().contains_key(&j.ctx_bytes),
        "a registry floor entry exists for the joined context before teardown"
    );

    // --- COMPLETE teardown (the FFI compensating path). ---
    let removed = j
        .sup
        .discard_joined_context(&j.ctx_id)
        .await
        .expect("the discard stops the actor and deletes the snapshot");
    assert!(
        removed,
        "discard_joined_context reports it removed the live actor handle"
    );

    // 1. Actor handle gone — no orphaned live actor lingers.
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "the actor handle is removed"
    );
    assert_eq!(
        j.sup.member_count(&j.ctx_id).await,
        None,
        "an unregistered context yields None member_count (the mailbox is gone)"
    );

    // 2. Crypto group destroyed — a bare `despawn_actor` would leave it
    //    resident (`local_mls_epoch` answers `None` once the actor's MLS group
    //    is gone / the actor is despawned).
    assert!(
        j.sup.local_mls_epoch(&j.ctx_id).await.is_none(),
        "the resident MLS group is destroyed"
    );

    // 3. Durable snapshot deleted → a restore finds NOTHING to resurrect and
    //    Precheck D no longer blocks a fresh re-join. The delete was actually
    //    issued to the backend (recorded), and a subsequent load is empty.
    assert!(
        rec.load_context(&j.ctx_id)
            .await
            .expect("load never errors")
            .is_none(),
        "no durable snapshot remains — a restore cannot resurrect the context"
    );
    assert!(
        rec.deletes.contains(&j.ctx_id),
        "the snapshot delete was issued to the persistence backend"
    );

    // 4. Supervisor-owned Class-M floor registry entry pruned (ADR-049 PR-4) —
    //    mirrors the provider's per-context floor-map prune inside
    //    `destroy_mls_group`. Without this the authoritative registry would leak a
    //    `ContextFloors` entry (and its per-sender maps) for every torn-down
    //    context. Safe on permanent teardown: a re-created deterministic id is a
    //    NEW MLS group with fresh keys, so the discarded floors are moot.
    assert!(
        !j.sup.floors_for_test().contains_key(&j.ctx_bytes),
        "the registry floor entry is pruned on permanent teardown — no leak"
    );
}

/// A [`RecordingPersistence`] whose `persist_context`, once armed, signals
/// `entered` and then waits for a permit from `gate` before it writes, so a
/// test can hold an actor's write in flight.
#[derive(Clone)]
struct GatedPersistence {
    inner: RecordingPersistence,
    armed: Arc<std::sync::atomic::AtomicBool>,
    gate: Arc<tokio::sync::Semaphore>,
    entered: Arc<tokio::sync::Notify>,
    loads: Arc<std::sync::atomic::AtomicUsize>,
}

impl GatedPersistence {
    fn new() -> Self {
        Self {
            inner: RecordingPersistence::default(),
            armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            gate: Arc::new(tokio::sync::Semaphore::new(0)),
            entered: Arc::new(tokio::sync::Notify::new()),
            loads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Holds every later `persist_context` at the gate.
    fn arm(&self) {
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Lets every held and later `persist_context` through.
    fn release(&self) {
        self.armed.store(false, std::sync::atomic::Ordering::SeqCst);
        self.gate
            .add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
    }

    async fn has_snapshot(&self, context_id: &str) -> bool {
        self.inner
            .load_context(context_id)
            .await
            .expect("load never errors")
            .is_some()
    }

    /// Waits, in paused test time, for the snapshot of `context_id` to be
    /// deleted, and fails the test if it is still there after 60 s.
    async fn await_deleted(&self, context_id: &str) {
        for _ in 0..600 {
            if !self.has_snapshot(context_id).await {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            !self.has_snapshot(context_id).await,
            "a snapshot of the discarded context remains after its actor exited"
        );
    }
}

#[async_trait::async_trait]
impl ContextPersistence for GatedPersistence {
    async fn persist_context(
        &self,
        context_id: &str,
        snapshot: &scp_runtime_core::context::state::ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            self.entered.notify_one();
            self.gate.acquire().await?.forget();
        }
        self.inner.persist_context(context_id, snapshot).await
    }
    async fn load_context(
        &self,
        context_id: &str,
    ) -> Result<
        Option<scp_runtime_core::context::state::ContextSnapshot>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.load_context(context_id).await
    }
    async fn delete_context(
        &self,
        context_id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.inner.delete_context(context_id).await
    }
    async fn list_persisted_contexts(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        self.inner.list_persisted_contexts().await
    }
}

/// Waits until the actor behind `held` has exited, so its last write has
/// landed before a test reads the store.
async fn await_exit(held: &scp_runtime_core::context::actor::handle::ContextActorHandle) {
    held.stop_and_await_exit_unbounded_for_test().await;
}

/// A clone of the actor handle held outside the registry (a bridge's cached
/// handle) keeps the actor running past the registry removal, and the actor's
/// post-loop drain persists its state after it acknowledges `Shutdown`. The
/// discard must wait for the actor's exit, not for the ack, before it deletes
/// the snapshot; otherwise the drain writes the snapshot back, a restart
/// resurrects the context, and Precheck D refuses a fresh re-join.
///
/// The drain's write is held at a gate, so the ack has arrived and the write
/// has not landed: the discard must still be waiting there, and once the write
/// is let through the snapshot must end up deleted.
#[tokio::test]
async fn discard_joined_context_deletes_after_the_actors_last_write() {
    let gated = GatedPersistence::new();
    let (result, j) = join_bob(0x6e, Some(Box::new(gated.clone()))).await;
    result.expect("the happy-path join succeeds");
    let held = j
        .sup
        .lookup_for_test(&j.ctx_id)
        .expect("a live context actor is registered for the joiner");
    gated.arm();

    let sup = Arc::clone(&j.sup);
    let id = j.ctx_id.clone();
    let discard = tokio::spawn(async move { sup.discard_joined_context(&id).await });
    gated.entered.notified().await;
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert!(
        !discard.is_finished(),
        "the discard waits for the actor's exit while its last write is in flight"
    );

    gated.release();
    let removed = discard
        .await
        .expect("the discard task does not panic")
        .expect("the discard stops the actor and deletes the snapshot");
    assert!(removed, "the discard removed the live actor handle");
    drop(held);
    assert!(
        !gated.has_snapshot(&j.ctx_id).await,
        "no write from the discarded actor may land after the snapshot delete"
    );
}

/// An actor that does not exit within the reply bound, because its last write
/// after the `Shutdown` ack is stuck, makes the discard return a typed error.
/// The snapshot must stay until the actor exits, and be deleted after its
/// last write: deleting it at once would let that write leave a `Closed`
/// snapshot behind, which Precheck D then holds against every re-join. A
/// second discard of the id meanwhile is refused and deletes nothing.
#[tokio::test]
async fn a_timed_out_discard_deletes_the_snapshot_after_the_stuck_last_write() {
    let gated = GatedPersistence::new();
    let (result, j) = join_bob(0x6f, Some(Box::new(gated.clone()))).await;
    result.expect("the happy-path join succeeds");
    let held = j
        .sup
        .lookup_for_test(&j.ctx_id)
        .expect("a live context actor is registered for the joiner");
    gated.arm();
    tokio::time::pause();

    let error = j
        .sup
        .discard_joined_context(&j.ctx_id)
        .await
        .expect_err("the exit wait times out while the last write is stuck");
    assert!(
        matches!(error, scp_protocol::context::ContextError::ActorBusy(_)),
        "the caller gets the typed exit-wait error, got {error:?}"
    );
    assert!(
        gated.has_snapshot(&j.ctx_id).await,
        "the join's snapshot stays while the discarded actor can still write"
    );
    let again = j
        .sup
        .discard_joined_context(&j.ctx_id)
        .await
        .expect_err("a second discard is refused while the first one waits for the exit");
    assert!(
        matches!(again, scp_protocol::context::ContextError::ActorBusy(_)),
        "the second discard gets the typed pending error, got {again:?}"
    );
    assert!(
        gated.has_snapshot(&j.ctx_id).await,
        "a second discard leaves the snapshot to the first one's teardown"
    );

    gated.release();
    await_exit(&held).await;
    gated.await_deleted(&j.ctx_id).await;
}

/// A discard whose `Shutdown` finds the mailbox full never queues it, so the
/// actor runs on and writes its live state once the mailbox drains. The
/// discard returns a typed error and must still stop the actor and delete the
/// snapshot after its last write; otherwise the context resurrects `Active`
/// on restart.
#[tokio::test]
async fn a_discard_that_finds_a_full_mailbox_deletes_the_snapshot_after_the_last_write() {
    let gated = GatedPersistence::new();
    let (result, j) = join_bob(0x70, Some(Box::new(gated.clone()))).await;
    result.expect("the happy-path join succeeds");
    let held = j
        .sup
        .lookup_for_test(&j.ctx_id)
        .expect("a live context actor is registered for the joiner");
    gated.arm();
    tokio::time::pause();

    // `Pause` marks the actor dirty, so its coalesce arm persists, and the
    // gate holds the actor inside that write.
    held.send_pause()
        .await
        .expect("the actor acknowledges Pause");
    gated.entered.notified().await;
    let fillers: Vec<_> = (0..scp_runtime_core::context::supervisor::ACTOR_MAILBOX_CAPACITY)
        .map(|_| {
            let filler = held.clone();
            tokio::spawn(async move {
                let _reply = filler.send_persist_sync().await;
            })
        })
        .collect();
    for _ in 0..(4 * scp_runtime_core::context::supervisor::ACTOR_MAILBOX_CAPACITY) {
        tokio::task::yield_now().await;
    }

    let error = j
        .sup
        .discard_joined_context(&j.ctx_id)
        .await
        .expect_err("the Shutdown send times out on the full mailbox");
    assert!(
        matches!(error, scp_protocol::context::ContextError::ActorBusy(_)),
        "the caller gets the typed exit-wait error, got {error:?}"
    );
    assert!(
        gated.has_snapshot(&j.ctx_id).await,
        "the join's snapshot stays while the discarded actor can still write"
    );

    gated.release();
    for filler in fillers {
        filler.await.expect("a filler task does not panic");
    }
    await_exit(&held).await;
    gated.await_deleted(&j.ctx_id).await;
}

/// Panics `held`'s actor through the testing-only seam. The send errors once
/// the actor has unwound, so its result carries nothing.
#[cfg(feature = "testing")]
async fn induce_actor_panic(held: &scp_runtime_core::context::actor::handle::ContextActorHandle) {
    let cmd = scp_runtime_core::context::actor::commands::ContextCommand::LifecycleControl(
        scp_runtime_core::context::actor::commands::LifecycleControlCommand::TestInducePanic {
            sentinel: "discard-race".to_owned(),
        },
    );
    let _sent = held
        .send_with_timeout(cmd, std::time::Duration::from_secs(5))
        .await;
}

/// Yields until the crash watchdog has recorded a crash for `context_id`. The
/// watchdog records the crash and reaches its respawn's
/// `bootstrap_spawn_lock` wait in one poll, so on this current-thread runtime
/// a recorded crash means the watchdog is queued on that lock.
#[cfg(feature = "testing")]
async fn await_crash_recorded(sup: &Supervisor, context_id: &str) {
    for _ in 0..10_000 {
        if sup.crash_windows_for_test().contains_key(context_id) {
            return;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        sup.crash_windows_for_test().contains_key(context_id),
        "the watchdog records the actor's panic"
    );
}

/// The crash watchdog's respawn and a discard of the same joined context race
/// for `bootstrap_spawn_lock`. Here the watchdog queues on the lock first: the
/// test holds the lock while the actor panics and while the discard starts.
/// The respawn then restores the context before the discard can delete its
/// snapshot. The discard must still end with no actor and no snapshot: it
/// waits for the respawn and tears down the actor the respawn registered.
/// Removing the discard's registry entry outside `bootstrap_spawn_lock` lets
/// the respawn register a live actor after the removal, which the discard
/// then leaves running with its snapshot.
#[cfg(feature = "testing")]
#[tokio::test]
async fn a_crash_respawn_queued_before_a_discard_leaves_no_actor_and_no_snapshot() {
    let rec = RecordingPersistence::default();
    let (result, j) = join_bob(0x71, Some(Box::new(rec.clone()))).await;
    result.expect("the happy-path join succeeds");
    let crashed = j
        .sup
        .lookup_for_test(&j.ctx_id)
        .expect("a live context actor is registered for the joiner");

    let spawn_guard = j.sup.lock_bootstrap_spawn_for_test().await;
    induce_actor_panic(&crashed).await;
    await_crash_recorded(&j.sup, &j.ctx_id).await;
    drop(crashed);

    let sup = Arc::clone(&j.sup);
    let id = j.ctx_id.clone();
    let discard = tokio::spawn(async move { sup.discard_joined_context(&id).await });
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    drop(spawn_guard);

    let outcome = discard.await.expect("the discard task does not panic");
    assert!(
        matches!(outcome, Ok(true)),
        "the discard tears down the actor the respawn registered, got {outcome:?}"
    );
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "no actor runs for the discarded context"
    );
    assert!(
        rec.load_context(&j.ctx_id)
            .await
            .expect("load never errors")
            .is_none(),
        "no snapshot of the discarded context remains"
    );
}

/// A respawn that starts while a discard of the id is in progress refuses
/// with a typed error before it reads the snapshot, and registers no actor.
/// The discard then finishes and deletes the snapshot. A respawn that
/// ignored the discard would restore the context from the snapshot the
/// discard is about to delete, and the discard would leave that actor running.
#[tokio::test]
async fn a_respawn_during_a_discard_reads_no_snapshot_and_registers_no_actor() {
    let gated = GatedPersistence::new();
    let (result, j) = join_bob(0x72, Some(Box::new(gated.clone()))).await;
    result.expect("the happy-path join succeeds");
    let held = j
        .sup
        .lookup_for_test(&j.ctx_id)
        .expect("a live context actor is registered for the joiner");
    gated.arm();

    // The drain write after the discard's `Shutdown` waits at the gate, so
    // the discard has removed the actor and is waiting for its exit.
    let sup = Arc::clone(&j.sup);
    let id = j.ctx_id.clone();
    let discard = tokio::spawn(async move { sup.discard_joined_context(&id).await });
    gated.entered.notified().await;

    let loads_before = gated.loads.load(std::sync::atomic::Ordering::SeqCst);
    let refused = j
        .sup
        .respawn_from_snapshot_for_test(&j.ctx_id, &DID(BOB_DID.to_owned()))
        .await;
    assert!(
        matches!(
            refused,
            Err(scp_protocol::context::ContextError::ContextNotRegistered(_))
        ),
        "a respawn during the discard is refused with a typed error, got {refused:?}"
    );
    assert_eq!(
        gated.loads.load(std::sync::atomic::Ordering::SeqCst),
        loads_before,
        "the refused respawn reads no snapshot"
    );
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "the refused respawn registers no actor"
    );

    gated.release();
    let removed = discard
        .await
        .expect("the discard task does not panic")
        .expect("the discard stops the actor and deletes the snapshot");
    assert!(removed, "the discard removed the live actor handle");
    await_exit(&held).await;
    assert!(
        !gated.has_snapshot(&j.ctx_id).await,
        "no snapshot of the discarded context remains"
    );
}

/// A discard that finds no actor registered (the slot is empty while the
/// snapshot remains, as after a poison despawn) and a respawn queued on
/// `bootstrap_spawn_lock` behind it: the discard deletes the snapshot before
/// the respawn runs, so the respawn finds no snapshot and registers no actor.
/// A discard that released the locks between its registry check and its
/// teardown would let the queued respawn restore the context first, and then
/// fail with `InvalidState` and keep the snapshot.
#[tokio::test]
async fn a_respawn_queued_behind_a_discard_of_an_empty_slot_restores_nothing() {
    let rec = RecordingPersistence::default();
    let (result, j) = join_bob(0x74, Some(Box::new(rec.clone()))).await;
    result.expect("the happy-path join succeeds");
    let held = j
        .sup
        .lookup_for_test(&j.ctx_id)
        .expect("a live context actor is registered for the joiner");
    assert!(
        j.sup.despawn_actor(&j.ctx_id).await,
        "the joiner's actor was registered"
    );
    await_exit(&held).await;
    drop(held);
    assert!(
        rec.load_context(&j.ctx_id)
            .await
            .expect("load never errors")
            .is_some(),
        "the snapshot outlives the despawn"
    );

    // Queue the discard on the lock first, then the respawn behind it
    // (tokio's Mutex grants waiters in FIFO order).
    let spawn_guard = j.sup.lock_bootstrap_spawn_for_test().await;
    let sup = Arc::clone(&j.sup);
    let id = j.ctx_id.clone();
    let discard = tokio::spawn(async move { sup.discard_joined_context(&id).await });
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    let sup = Arc::clone(&j.sup);
    let id = j.ctx_id.clone();
    let respawn = tokio::spawn(async move {
        sup.respawn_from_snapshot_for_test(&id, &DID(BOB_DID.to_owned()))
            .await
    });
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    drop(spawn_guard);

    let outcome = discard.await.expect("the discard task does not panic");
    assert!(
        matches!(outcome, Ok(false)),
        "the discard of an empty slot deletes the snapshot, got {outcome:?}"
    );
    let respawned = respawn.await.expect("the respawn task does not panic");
    assert!(
        respawned.is_err(),
        "the respawn behind the discard finds no snapshot to restore, got {respawned:?}"
    );
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "no actor runs for the discarded context"
    );
    assert!(
        rec.load_context(&j.ctx_id)
            .await
            .expect("load never errors")
            .is_none(),
        "no snapshot of the discarded context remains"
    );
}

/// The crash watchdog respawns only the actor it watched. When another path
/// removes the crashed actor from the registry before the watchdog takes
/// `bootstrap_spawn_lock`, as a discard that finished first does, the
/// watchdog reads no snapshot and registers no actor.
#[cfg(feature = "testing")]
#[tokio::test]
async fn the_watchdog_does_not_respawn_a_crashed_actor_another_path_removed() {
    let gated = GatedPersistence::new();
    let (result, j) = join_bob(0x73, Some(Box::new(gated.clone()))).await;
    result.expect("the happy-path join succeeds");
    let crashed = j
        .sup
        .lookup_for_test(&j.ctx_id)
        .expect("a live context actor is registered for the joiner");

    let spawn_guard = j.sup.lock_bootstrap_spawn_for_test().await;
    induce_actor_panic(&crashed).await;
    await_crash_recorded(&j.sup, &j.ctx_id).await;
    drop(crashed);
    assert!(
        j.sup.despawn_actor(&j.ctx_id).await,
        "the crashed actor's handle was still registered"
    );
    let loads_before = gated.loads.load(std::sync::atomic::Ordering::SeqCst);
    drop(spawn_guard);

    // The watchdog takes the lock, finds no crashed actor, and returns
    // without a respawn; after that the lock is free again.
    drop(j.sup.lock_bootstrap_spawn_for_test().await);
    assert_eq!(
        gated.loads.load(std::sync::atomic::Ordering::SeqCst),
        loads_before,
        "the watchdog reads no snapshot for an actor another path removed"
    );
    assert!(
        j.sup.lookup_for_test(&j.ctx_id).is_none(),
        "the watchdog registers no actor for an actor another path removed"
    );
}

// ---------------------------------------------------------------------------
// Test N — §9(b) runtime pin: the joiner is `Active` AND send-capable through
// its actor command path (not merely crypto-capable).
// ---------------------------------------------------------------------------

/// A transport that accepts every `send_message` (returns `Ok`, so the send
/// pipeline completes rather than fail-closed on the `NotConfigured` default)
/// and counts the non-empty application ciphertexts it observes. An
/// [`AtomicUsize`](std::sync::atomic::AtomicUsize) keeps the sync transport hot
/// path lock-free.
struct AcceptingSendTransport {
    /// Incremented for each non-empty `send_message` payload observed.
    sends: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl ContextTransportProvider for AcceptingSendTransport {
    fn is_connected(&self) -> bool {
        true
    }

    async fn publish_context(
        &self,
        _context_id: &[u8; 32],
        _params: &ContextParams,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    async fn delete_published(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    async fn send_message(
        &self,
        _context_id: &[u8; 32],
        encrypted_payload: &[u8],
        _ttl: scp_protocol::envelope::outer::BlobTtl,
    ) -> Result<(), scp_protocol::context::ContextError> {
        if !encrypted_payload.is_empty() {
            self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
}

/// Builds Bob's real joiner `Supervisor` wired to a caller-supplied transport so
/// a test can drive a REAL application send through the spawned joiner's actor
/// and observe it succeed (the [`bob_supervisor`] default is
/// `NotConfiguredTransportProvider`, whose `send_message` fails closed).
/// Mirrors [`bob_supervisor`] otherwise.
fn bob_supervisor_with_transport(transport: Box<dyn ContextTransportProvider>) -> Arc<Supervisor> {
    let crypto = Arc::new(NodeMlsFactory::new(
        BOB_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let event_log: Box<dyn ContextEventLogProvider> = Box::new(MerkleEventLogProvider::new());
    Supervisor::with_providers(
        crypto,
        transport,
        event_log,
        pair_resolver(),
        None,
        None,
        None,
        None,
        fresh_mls_storage(),
        scp_runtime::domain_handlers(),
    )
}

/// §9(b) RUNTIME pin: the Welcome-joiner that `spawn_actor_from_welcome` stands
/// up is `Active` and SEND-CAPABLE through its actor command path — not merely
/// crypto-capable.
///
/// The sibling landing-state tests
/// ([`spawn_from_welcome_group_round_trips_both_directions`],
/// [`invite_member_round_trip_stands_up_a_bidirectional_joiner`]) assert only the
/// reachable joiner state (registered, group installed at the joined epoch); they
/// do NOT exercise the lifecycle send-gate. An application send routed through
/// `Supervisor::send_message` (→ `MessagingCommand::SendMessage` →
/// `state::require_active` in `messaging.rs`) is the ONLY path that exercises
/// it. Step 3a of `spawn_actor_from_welcome` transitions the joiner's handle to
/// `Active`; without it the handle is stuck in `Creating` and every
/// `Active`-gated operation fails closed with `ContextError::ContextNotActive`.
///
/// This test therefore FAILS if step 3a is reverted — the direct pin sees
/// `Creating` instead of `Active`, and the behavioral pin's send returns
/// `Err(ContextNotActive)` instead of `Ok`.
#[tokio::test]
async fn spawn_from_welcome_joiner_is_active_and_send_capable() {
    let seed = 0x2f;
    let bob = DID::from(BOB_DID);
    let alice = DID::from(ALICE_DID);
    let group_ctx_id = ctx_hex(seed);
    let group_ctx_bytes = context_id_to_bytes(&group_ctx_id);

    // Bob's joiner supervisor wired to a WORKING (accepting) transport so a real
    // send returns `Ok` rather than the `NotConfigured` fail-closed default.
    let sends = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sup = bob_supervisor_with_transport(Box::new(AcceptingSendTransport {
        sends: Arc::clone(&sends),
    }));

    // Bob reserves a real KP from his own store (§9.16.1 wrapping key published
    // so the KP declares `0xFF02`).
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&sup, &bob).await;

    // Alice (bare creator provider) creates the honest SCP context group and
    // adds Bob's reserved KP, producing the real Welcome addressed to that KP.
    let alice_crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let alice_owned = alice_crypto
        .create_mls_group_with_context(
            &honest_ext(&group_ctx_id, &joiner_params()),
            scp_protocol::crypto::sender_keys::generate_wrapping_keypair()
                .0
                .as_bytes(),
        )
        .expect("alice creates the SCP context group (0xFF02)");
    let add_output = alice_welcome_for_bob(&group_ctx_bytes, alice_owned, &kp_public_bytes);

    // Seal the creator-signed §5.12.3 bundle to Bob's wrapping key and spawn.
    let bob_recipient = wrapping_point(&sup, &bob).await;
    let req = seal_join_request(
        &alice_signing_key(),
        &alice,
        &group_ctx_id,
        &joiner_params(),
        add_output.welcome_bytes,
        &bob_recipient,
        &group_ctx_id,
        &alice,
        reservation_id,
    );
    let handle = sup
        .spawn_actor_from_welcome(bob.clone(), req)
        .await
        .expect("spawn_actor_from_welcome succeeds on a valid Welcome");

    // (a) DIRECT PIN — the joiner's lifecycle handle is `Active` post-spawn
    //     (sync getter after item-2's ArcSwap conversion). FAILS with `Creating`
    //     if step 3a is reverted.
    assert_eq!(
        handle.state(),
        scp_protocol::context::ContextState::Active,
        "spawn_actor_from_welcome must leave the joiner handle Active (§9(b))"
    );

    // (b) BEHAVIORAL PIN — a real application send routed through the joiner's
    //     actor command path passes `require_active`. Seed Alice's per-member
    //     pseudonym so the 2-member fan-out (§9.10.4) has a recipient routing id.
    sup.seed_peer_pseudonym(&group_ctx_id, alice.clone(), [0x42; 32])
        .await
        .expect("seed alice's per-member pseudonym");

    let result = sup
        .send_message(
            handle.context_id(),
            &bob,
            b"joiner send after welcome (\xc2\xa79b)",
            MessageSigner::Active(
                &scp_runtime_core::context::actor::CommandSigner::local_ed25519(bob_signing_key()),
            ),
            None,
            None,
        )
        .await;
    assert!(
        result.is_ok(),
        "the joiner's actor must accept an application send (require_active \
         passes); a reverted step-3a activation yields Err(ContextNotActive). \
         Got: {result:?}"
    );

    // The send actually reached the wire (a non-empty application ciphertext was
    // broadcast to Alice's pseudonym), so the `Ok` is a real send, not a no-op.
    assert!(
        sends.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the accepted send must have produced at least one application ciphertext"
    );
}

// ---------------------------------------------------------------------------
// Test §9(b)-app — a real B→A APPLICATION-DATA round-trip (coverage gap pin).
// ---------------------------------------------------------------------------

/// §9.16.6 Mitigation-1 pin (unit-reachable half of the B→A application path):
/// a Welcome-joiner's live ACTOR ANSWERS an incumbent's §9.16.2 sender-key PULL,
/// reading membership from the joined MLS group tree — NOT the empty
/// `member_wrapping_keys` cache.
///
/// # The regression this pins (the coverage gap that shipped a bug green)
///
/// Application messages ride a per-sender AEAD layer on top of the MLS group key,
/// so for the creator (Alice) to open a joiner's (Bob's) application traffic she
/// must first hold Bob's sender key. A Welcome-joiner does not PUSH its key (a
/// push seals to each incumbent's STABLE `0xFF01` wrapping key, and
/// [`scp_mls::extract_member_wrapping_key`] returns only the local member's
/// key; its rustdoc says why), so incumbents PULL it (§9.16.2).
/// The pull answer originally gated membership on the `member_wrapping_keys` cache
/// — EMPTY for a joiner — and rejected every incumbent's request as "from a
/// non-member", leaving the joiner RECEIVE-ONLY. The fix reads membership from the
/// joiner's MLS group tree (§9.16.6 Mitigation 1).
///
/// ADR-049 PR-7 (SCP-CRYPTOMOVE-001) moved the answer onto the live actor: the
/// pull is answered by `Supervisor::handle_sender_key_request` (the `context/`
/// actor's `ContextCryptoState::handle_sender_key_request`), the SAME H1 gate now
/// on the actor. This test drives that ACTOR answer directly — the unit-reachable
/// non-vacuity anchor.
///
/// # Full application round-trip relocated to fullstack (ADR-049 PR-7)
///
/// The remaining half — Bob SEALS an application message and Alice OPENS it (the
/// `seal` → `open` application pipeline) — used to run here by taking both parties'
/// crypto onto throwaway actor state via `take_into_actor`. PR-7 made the crypto
/// already-actor-resident after spawn, so that seam double-takes and panics. The
/// end-to-end B→A application seal/open round-trip (with payload equality) now
/// lives at the fullstack test `welcome_joiner_application_data_round_trips_to_creator`
/// (`crates/scp-testing/tests/integration/welcome_delivery.rs`), whose join path
/// runs this very PULL via `incumbents_pull_joiner_sender_key`.
///
/// # Non-vacuity
///
/// If the H1 gate is reverted to the `member_wrapping_keys` check, Bob's actor
/// declines (returns `Ok(None)` / `Err`) and the `expect`s below fail — this test
/// cannot pass on the old, buggy gate. The `sender_did == BOB_DID` assertion
/// further proves the answer carries BOB's key (not an empty/echoed response).
#[tokio::test]
async fn spawn_from_welcome_application_data_round_trips_joiner_to_creator() {
    // Bob joins Alice's real SCP context group via the Welcome path.
    let (result, j) = join_bob(0x40, None).await;
    result.expect("spawn_actor_from_welcome succeeds");

    // Landing state: the joiner is registered and its joined group is installed at
    // the joined absolute epoch (1) — the prerequisites for answering a pull.
    assert_eq!(
        j.sup.member_count(&j.ctx_id).await,
        Some(2),
        "the joiner's actor is registered and serves its mailbox"
    );
    assert_eq!(
        j.sup.local_mls_epoch(&j.ctx_id).await,
        Some(1),
        "the joined MLS group is installed at the joined absolute epoch (1)"
    );

    // Alice (the incumbent) builds a signed §9.16.2 `SenderKeyRequest` carrying a
    // FRESH EPHEMERAL wrapping key (generated INSIDE `request_sender_key`).
    let alice_signing = alice_signing_key();
    let custody = InMemoryKeyCustody::new();
    let alice_signing_handle = custody.import_ed25519_key(&alice_signing.to_bytes()).await;
    let request = scp_runtime_types::crypto::sender_keys::key_protocol::request_sender_key(
        &custody,
        &alice_signing_handle,
        ALICE_DID,
        BOB_DID,
        1, // joiner's initial sender-key epoch (not validated by the responder)
        &scp_clock::SystemClock,
    )
    .await
    .expect("alice builds a signed sender-key request for bob's key");

    // Bob's LIVE ACTOR answers via `Supervisor::handle_sender_key_request` (ADR-049
    // PR-7): the H1 §9.16.6 Mitigation-1 membership gate now runs on the actor's
    // OWNED crypto state, reading Bob's MLS group tree (Alice is a member) rather
    // than his empty `member_wrapping_keys` cache. A reverted gate returns `None` /
    // `Err` here and the `expect`s fail.
    let response_bytes = j
        .sup
        .handle_sender_key_request(
            &j.ctx_id,
            &request.request_message,
            alice_signing.verifying_key().as_bytes(),
        )
        .await
        .expect(
            "bob's actor ACCEPTS alice's sender-key request — the H1 gate reads bob's MLS \
             group membership, not his empty member_wrapping_keys cache (§9.16.6 Mitigation 1)",
        )
        .expect("bob's actor returns a response for a member requester");

    // Decode via the tagged `SenderKeyDistributionMessage` envelope the receiver
    // actually parses (`decrypt_and_dispatch` → `SenderKeyDistributionMessage::
    // from_bytes`), matching bob's actor answer path
    // (`state.rs::handle_sender_key_request` → `.to_bytes()`). A bare
    // `SenderKeyResponse` decode here would silently ignore the `msg_type` tag and
    // fail to assert the wrapped wire shape the pull protocol requires.
    let msg = scp_protocol::crypto::sender_keys::SenderKeyDistributionMessage::from_bytes(
        &response_bytes,
    )
    .expect("decode bob's SenderKeyDistributionMessage envelope");
    // `assert!(matches!(..))` + `let-else { return }` rather than a
    // `match … => panic!()` catch-all: this file is a `#[cfg(test)] #[path = …]
    // mod` whose test gate lives at the declaration site in `mod.rs`, so the
    // `check-handler-no-panic.sh` scanner (which reads file contents, not the
    // module graph) cannot see the gate and would flag a `panic!`/`unreachable!`
    // here as a production actor panic. The assert carries the same diagnostic;
    // the `else { return }` arm is the asserted-unreachable branch.
    assert!(
        matches!(
            msg,
            scp_protocol::crypto::sender_keys::SenderKeyDistributionMessage::KeyResponse(_)
        ),
        "expected a KeyResponse envelope, got {msg:?}",
    );
    let scp_protocol::crypto::sender_keys::SenderKeyDistributionMessage::KeyResponse(response) =
        msg
    else {
        return;
    };
    assert_eq!(
        response.sender_did, BOB_DID,
        "the response carries bob's sender key (not an empty/echoed answer)"
    );
}

/// Waits up to `within` for a `PseudonymRotationDue` on `events` whose epoch
/// is at least `min` and returns that epoch; `None` on timeout. A signal for
/// an epoch below `min` is one the actor sent before the test moved the clock.
async fn next_rotation_due_from(
    events: &mut tokio::sync::broadcast::Receiver<(
        String,
        scp_protocol::context::membership::ContextEvent,
    )>,
    within: std::time::Duration,
    min: u64,
) -> Option<u64> {
    tokio::time::timeout(within, async {
        loop {
            match events.recv().await {
                Ok((
                    _,
                    scp_protocol::context::membership::ContextEvent::PseudonymRotationDue {
                        pseudonym_epoch,
                    },
                )) if pseudonym_epoch >= min => return pseudonym_epoch,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    std::future::pending::<()>().await;
                }
            }
        }
    })
    .await
    .ok()
}

/// Spec 05 §5.13.3 rule 9 and spec 09 §9.10.4.1: a Welcome joiner installs
/// the creator's `T0` from the committed `0xFF02` extension, so it rotates on
/// the creator's interval boundaries and its TTL counts from `T0`, not from
/// its join time.
///
/// Alice creates at `T0` with a 3600 s interval and a 5 h TTL; Bob joins by
/// Welcome at `T0 + 3.5 h`, over one shared `TestClock`. Bob's first v2 epoch
/// is 3, the same epoch Alice's next rotation carries, and both record their
/// epoch-3 rotation. Neither signals at `T0 + 4 h − 1 s`; both signal epoch 4
/// at `T0 + 4 h`. Bob's persisted TTL deadline is `T0 + 5 h`, not
/// `T0 + 8.5 h`.
#[tokio::test]
async fn a_welcome_joiner_rotates_and_expires_on_the_creators_t0() {
    use scp_clock::Clock as _;
    use scp_protocol::context::params::PseudonymRotationPolicy;

    const INTERVAL: u64 = 3_600;
    const TTL: u64 = 5 * 3_600;
    // A real-time `T0`, so the KeyPackage lifetimes the stores mint under the
    // shared clock stay valid against the MLS layer's own clock.
    let t0 = scp_clock::SystemClock.now_secs();
    let clock = Arc::new(scp_clock::TestClock::new(t0));
    let ctx_id = ctx_hex(0x5A);
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);
    let params = ContextParams {
        pseudonym_rotation: Some(PseudonymRotationPolicy {
            interval_secs: Some(INTERVAL),
            on_membership_change: false,
        }),
        ttl: Some(std::time::Duration::from_secs(TTL)),
        ..joiner_params()
    };

    // An accepting transport, so each rotation's announcement goes out and
    // clears `announce_pending`; a pending announcement would hold the next
    // rotation back.
    let node = |did: &str, persistence: Option<Box<dyn ContextPersistence>>| {
        let (tx, rx) = tokio::sync::broadcast::channel(4_096);
        let sup = Supervisor::with_providers(
            Arc::new(NodeMlsFactory::new(
                did.to_owned(),
                Arc::new(scp_clock::SystemClock),
            )),
            Box::new(AcceptingSendTransport {
                sends: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }),
            Box::new(MerkleEventLogProvider::new()),
            pair_resolver(),
            persistence,
            None,
            Some(tx),
            Some(Arc::clone(&clock) as Arc<dyn scp_clock::Clock>),
            fresh_mls_storage(),
            scp_runtime::domain_handlers(),
        );
        (sup, rx)
    };
    // Each rotation persists fail-closed, so both nodes need a store.
    let (alice_sup, mut alice_events) =
        node(ALICE_DID, Some(Box::new(RecordingPersistence::default())));
    let bob_store = RecordingPersistence::default();
    let (bob_sup, mut bob_events) = node(BOB_DID, Some(Box::new(bob_store.clone())));

    alice_sup
        .create_context(
            ctx_id.clone(),
            params,
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the context at T0");
    let (reservation_id, kp_public_bytes) = reserve_bob_kp(&bob_sup, &bob).await;

    clock.set(t0 + 3 * INTERVAL + INTERVAL / 2);
    let InviteMemberOutcome::Sealed { bundle, .. } = alice_sup
        .invite_member(
            ctx_id.clone(),
            alice.clone(),
            bob.clone(),
            kp_public_bytes,
            &CommandSigner::local_ed25519(alice_signing_key()),
        )
        .await
        .expect("alice invites bob at T0 + 3.5 h");
    let _ = wrapping_point(&bob_sup, &bob).await;
    bob_sup
        .spawn_actor_from_welcome(
            bob.clone(),
            WelcomeJoinRequest {
                context_id: ctx_id.clone(),
                creator_did: alice.clone(),
                sealed_bundle_enc: bundle.enc,
                sealed_bundle_ct: bundle.ciphertext,
                reservation_id,
                local_pseudonym: some_pseudonym(),
            },
        )
        .await
        .expect("bob joins by Welcome at T0 + 3.5 h");

    let alice_ids = alice_sup
        .local_routing_ids(&ctx_id)
        .await
        .expect("alice's routing ids");
    let bob_ids = bob_sup
        .local_routing_ids(&ctx_id)
        .await
        .expect("bob's routing ids");
    assert_eq!(
        bob_ids.next_pseudonym_epoch,
        Some(3),
        "bob's first v2 epoch is the schedule index floor(3.5 h / 1 h) counted from the creator's T0"
    );
    assert_eq!(
        bob_ids.next_pseudonym_epoch, alice_ids.next_pseudonym_epoch,
        "the joiner's next epoch equals the creator's"
    );

    // Bob's TTL deadline lands through the actor's coalesced Class-C persist.
    let deadline = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(d) = bob_store
                .store
                .get(&ctx_id)
                .and_then(|s| s.value().ttl_deadline_secs)
            {
                return d;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("bob persists a TTL deadline");
    assert_eq!(
        deadline,
        t0 + TTL,
        "bob's TTL deadline is T0 + 5 h, not his join time + 5 h"
    );

    // Both nodes record their epoch-3 rotation, the one their schedule makes
    // due at T0 + 3.5 h.
    for (sup, did, key, rid) in [
        (&alice_sup, &alice, alice_signing_key(), [0x3A; 32]),
        (&bob_sup, &bob, bob_signing_key(), [0x3B; 32]),
    ] {
        sup.rotate_pseudonym(&ctx_id, did, &CommandSigner::local_ed25519(key), 3, rid)
            .await
            .expect("the epoch-3 rotation commits");
        let ids = sup
            .local_routing_ids(&ctx_id)
            .await
            .expect("routing ids after the rotation");
        assert_eq!(ids.pseudonym_epoch, Some(3), "{did} holds epoch 3");
        assert!(!ids.announce_pending, "{did}'s announcement went out");
    }

    // From here the actors' schedule sleeps run on paused tokio time, while
    // the shared `TestClock` stays where the test sets it.
    tokio::time::pause();
    while alice_events.try_recv().is_ok() {}
    while bob_events.try_recv().is_ok() {}
    // Each window spans the half interval the arms sleep after the rotation,
    // plus a minute of re-checks: 1,860 s. The windows run in sequence on
    // paused tokio time, and Bob's TTL arm fires 1.5 h (5,400 s) of tokio time
    // after his join. Four full windows (7,440 s) would pass that arm. The test
    // stays under it because only the two `None` windows run their full
    // length (3,720 s); each `Some` window returns as soon as its signal
    // arrives.
    let within = std::time::Duration::from_secs(INTERVAL / 2 + 60);

    // One second before the boundary, neither node signals.
    clock.set(t0 + 4 * INTERVAL - 1);
    assert_eq!(
        next_rotation_due_from(&mut alice_events, within, 4).await,
        None,
        "alice signals nothing at T0 + 4 h - 1 s"
    );
    assert_eq!(
        next_rotation_due_from(&mut bob_events, within, 4).await,
        None,
        "bob signals nothing at T0 + 4 h - 1 s"
    );

    clock.set(t0 + 4 * INTERVAL);
    assert_eq!(
        next_rotation_due_from(&mut alice_events, within, 4).await,
        Some(4),
        "alice signals epoch 4 at T0 + 4 h"
    );
    assert_eq!(
        next_rotation_due_from(&mut bob_events, within, 4).await,
        Some(4),
        "bob signals epoch 4 at T0 + 4 h, on the creator's boundary"
    );
}

// ---------------------------------------------------------------------------
// F1 — the inviter verifies the invitee's KeyPackage attestation (§9.7.1)
// before it adds the invitee or seals the invitation.
// ---------------------------------------------------------------------------

/// A transport whose broadcasts succeed and which counts invitation
/// deliveries addressed to `watched`.
struct InvitationDeliveryCounter {
    watched: [u8; 32],
    deliveries: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl ContextTransportProvider for InvitationDeliveryCounter {
    fn is_connected(&self) -> bool {
        true
    }

    async fn publish_context(
        &self,
        _context_id: &[u8; 32],
        _params: &ContextParams,
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    async fn delete_published(
        &self,
        _context_id: &[u8; 32],
    ) -> Result<(), scp_protocol::context::builder::ContextCreationError> {
        Ok(())
    }

    async fn send_message(
        &self,
        _context_id: &[u8; 32],
        _encrypted_payload: &[u8],
        _ttl: scp_protocol::envelope::outer::BlobTtl,
    ) -> Result<(), scp_protocol::context::ContextError> {
        Ok(())
    }

    async fn send_to_routing_id(
        &self,
        routing_id: &[u8; 32],
        _payload: &[u8],
        _ttl: u32,
    ) -> Result<(), scp_protocol::context::ContextError> {
        if routing_id == &self.watched {
            self.deliveries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }
}

/// Alice's creator supervisor over `resolver`, with a transport that counts
/// invitation deliveries to Bob's `scp-invitations` routing id. Returns the
/// supervisor and the delivery counter.
fn alice_supervisor_counting_bob_deliveries(
    resolver: KeyResolver,
) -> (Arc<Supervisor>, Arc<std::sync::atomic::AtomicUsize>) {
    let deliveries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport = InvitationDeliveryCounter {
        watched: scp_protocol::crypto::envelope_seal::derive_invitation_routing_id(BOB_DID),
        deliveries: Arc::clone(&deliveries),
    };
    let crypto = Arc::new(NodeMlsFactory::new(
        ALICE_DID.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let event_log: Box<dyn ContextEventLogProvider> = Box::new(MerkleEventLogProvider::new());
    let sup = Supervisor::with_providers(
        crypto,
        Box::new(transport),
        event_log,
        resolver,
        None,
        None,
        None,
        None,
        fresh_mls_storage(),
        scp_runtime::domain_handlers(),
    );
    (sup, deliveries)
}

/// A wrapping public key Mallory controls: the public half of an `HpkeP256`
/// key in Mallory's own test custody.
async fn mallory_wrapping_public_key() -> [u8; 65] {
    let custody = InMemoryKeyCustody::new();
    let handle = custody
        .generate_keypair(KeyType::HpkeP256)
        .await
        .expect("mallory's custody makes an HpkeP256 key");
    let public = custody
        .public_key(&handle)
        .await
        .expect("mallory's custody holds the key");
    <[u8; 65]>::try_from(public.as_bytes()).expect("an HpkeP256 public key is 65 bytes")
}

fn bob_credential() -> scp_mls::credential::ScpCredential {
    scp_mls::credential::ScpCredential::new(BOB_DID.to_owned(), None, SigningKeyId::Active)
        .expect("bob's credential")
}

/// Mallory's `KeyPackage` in Bob's name, with Mallory's wrapping key in `0xFF01`
/// and no `0xFF03`.
fn unattested_key_package_for_bob(mallory_wrap: &[u8; 65]) -> Vec<u8> {
    use openmls::prelude::tls_codec::Serialize as _;
    let (bundle, _signer, _provider) = scp_mls::group::generate_key_package_with_context_params(
        &bob_credential(),
        mallory_wrap,
        &scp_clock::SystemClock,
    )
    .expect("an unattested KeyPackage builds");
    bundle.key_package().tls_serialize_detached().unwrap()
}

/// Mallory's `KeyPackage` in Bob's name, with Mallory's wrapping key in `0xFF01`
/// and an `0xFF03` that names Bob but is signed by Mallory's `#active` key.
async fn mallory_signed_key_package_for_bob(mallory_wrap: &[u8; 65]) -> Vec<u8> {
    use scp_runtime_types::crypto::mls::test_support::MintAttestedForTest as _;
    scp_runtime_types::crypto::mls::production_backend::ProductionMlsBackend::new(Arc::new(
        scp_clock::SystemClock,
    ))
    .mint_attested_with_key_for_test(&bob_credential(), mallory_wrap, &mallory_signing_key())
    .await
    .expect("mallory mints a KeyPackage")
    .key_package_bytes
}

/// Mallory's `KeyPackage` in Bob's name, with Mallory's leaf keys and wrapping
/// key, carrying the `0xFF03` attestation copied from Bob's genuine
/// `KeyPackage` `bob_kp`.
fn grafted_key_package_for_bob(bob_kp: &[u8], mallory_wrap: &[u8; 65]) -> Vec<u8> {
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::{
        BasicCredential, CredentialWithKey, Extensions, KeyPackage, OpenMlsProvider as _,
        ProtocolVersion,
    };
    use openmls_basic_credential::SignatureKeyPair;
    let provider = scp_mls::InMemoryMlsProvider::default();
    let genuine = scp_mls::wire::parse_key_package_in(bob_kp)
        .unwrap()
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .unwrap();
    let bob_attestation = scp_mls::keypackage_attestation::leaf_facts(&genuine)
        .unwrap()
        .attestation
        .expect("bob's genuine KeyPackage carries 0xFF03");

    let signer = SignatureKeyPair::new(scp_mls::SCP_CIPHERSUITE.signature_algorithm()).unwrap();
    let extensions = Extensions::from_vec(vec![
        scp_mls::wrapping_extension::make_wrapping_key_extension(mallory_wrap),
        bob_attestation.make_attestation_extension(),
    ])
    .unwrap();
    let credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(bob_credential().to_bytes().unwrap()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(scp_mls::scp_leaf_capabilities())
        .leaf_node_extensions(extensions)
        .build(
            scp_mls::SCP_CIPHERSUITE,
            &provider,
            &signer,
            credential_with_key,
        )
        .unwrap();
    bundle.key_package().tls_serialize_detached().unwrap()
}

/// Alice creates an encrypted context on `alice_sup`, offers `key_package` as
/// Bob's, and returns `invite_member`'s error after asserting that the
/// invitation failed before any add, seal or delivery: the roster and epoch
/// are unchanged and nothing reached Bob's invitation routing id.
async fn invite_bob_expecting_rejection(
    alice_sup: &Arc<Supervisor>,
    deliveries: &std::sync::atomic::AtomicUsize,
    seed: u8,
    key_package: Vec<u8>,
) -> scp_protocol::context::ContextError {
    let ctx_id = ctx_hex(seed);
    let alice = DID::from(ALICE_DID);
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the encrypted context");
    let epoch_before = alice_sup.local_mls_epoch(&ctx_id).await;

    let result = alice_sup
        .invite_member(
            ctx_id.clone(),
            alice,
            DID::from(BOB_DID),
            key_package,
            &CommandSigner::local_ed25519(alice_signing_key()),
        )
        .await;
    let err = result.expect_err("a substituted KeyPackage must not yield a sealed invitation");
    assert_eq!(
        alice_sup.member_count(&ctx_id).await,
        Some(1),
        "the roster is unchanged"
    );
    assert_eq!(
        alice_sup.local_mls_epoch(&ctx_id).await,
        epoch_before,
        "the epoch is unchanged"
    );
    assert_eq!(
        deliveries.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing is delivered to bob's invitation routing id"
    );
    err
}

/// F1: `invite_member` refuses a `KeyPackage` offered in Bob's name that Bob's
/// `#active` key did not attest, before it adds Bob or seals anything:
/// (1) no `0xFF03`; (2) an `0xFF03` naming Bob signed by Mallory's key;
/// (3) Bob's genuine `0xFF03` grafted onto Mallory's `KeyPackage`. Each carries
/// Mallory's wrapping key in `0xFF01`, the key an accepted invitation would be
/// sealed to.
#[tokio::test]
async fn invite_member_rejects_a_substituted_key_package_before_any_seal() {
    let mallory_wrap = mallory_wrapping_public_key().await;
    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_reservation, bob_kp) = reserve_bob_kp(&bob_sup, &DID::from(BOB_DID)).await;

    let cases: [(&str, Vec<u8>, &str); 3] = [
        (
            "no 0xFF03",
            unattested_key_package_for_bob(&mallory_wrap),
            "carries no attestation (0xFF03)",
        ),
        (
            "0xFF03 signed by mallory",
            mallory_signed_key_package_for_bob(&mallory_wrap).await,
            "attestation rejected",
        ),
        (
            "bob's 0xFF03 grafted onto mallory's KeyPackage",
            grafted_key_package_for_bob(&bob_kp, &mallory_wrap),
            "attestation rejected",
        ),
    ];
    for (seed, (case, key_package, reason)) in (0xf1..).zip(cases) {
        let (alice_sup, deliveries) = alice_supervisor_counting_bob_deliveries(pair_resolver());
        let err = invite_bob_expecting_rejection(&alice_sup, &deliveries, seed, key_package).await;
        assert!(
            matches!(
                err,
                scp_protocol::context::ContextError::InvalidKeyPackage(_)
            ),
            "{case}: expected InvalidKeyPackage, got {err:?}"
        );
        let scp_protocol::context::ContextError::InvalidKeyPackage(msg) = err else {
            return;
        };
        assert!(msg.contains(reason), "{case}: {msg}");
    }
}

/// A `KeyPackage` in Bob's name whose `0xFF03` Bob's `#agent` key signed is
/// refused before any add, seal or delivery: §9.7.1 admits only the `#active`
/// key as the attester, and the resolver here names a distinct, valid key for
/// Bob at `#agent`, so a verifier that resolved `#agent` would accept it.
#[tokio::test]
async fn invite_member_rejects_a_key_package_attested_by_the_invitee_agent_key() {
    use scp_runtime_types::crypto::mls::test_support::MintAttestedForTest as _;
    let mallory_wrap = mallory_wrapping_public_key().await;
    let agent_key =
        scp_runtime_types::crypto::mls::test_support::test_agent_key_for_test(&bob_signing_key());
    let key_package =
        scp_runtime_types::crypto::mls::production_backend::ProductionMlsBackend::new(Arc::new(
            scp_clock::SystemClock,
        ))
        .mint_attested_with_key_for_test(&bob_credential(), &mallory_wrap, &agent_key)
        .await
        .expect("bob's #agent key attests a KeyPackage")
        .key_package_bytes;
    let resolver = pair_resolver();
    assert_eq!(
        resolver(&DID::from(BOB_DID), SigningKeyId::Agent),
        Some(agent_key.verifying_key()),
        "the resolver names the attesting key at bob's #agent"
    );

    let (alice_sup, deliveries) = alice_supervisor_counting_bob_deliveries(resolver);
    let err = invite_bob_expecting_rejection(&alice_sup, &deliveries, 0xf6, key_package).await;
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
}

/// Mallory's valid `KeyPackage`, attested by her own `#active` key, offered as
/// Bob's is refused before any add, seal or delivery: its credential names
/// Mallory, not the invitee.
#[tokio::test]
async fn invite_member_rejects_another_identitys_valid_key_package_offered_as_the_invitee() {
    use scp_runtime_types::crypto::mls::test_support::MintAttestedForTest as _;
    let mallory_wrap = mallory_wrapping_public_key().await;
    let mallory_credential =
        scp_mls::credential::ScpCredential::new(MALLORY_DID.to_owned(), None, SigningKeyId::Active)
            .expect("mallory's credential");
    let key_package =
        scp_runtime_types::crypto::mls::production_backend::ProductionMlsBackend::new(Arc::new(
            scp_clock::SystemClock,
        ))
        .mint_attested_with_key_for_test(&mallory_credential, &mallory_wrap, &mallory_signing_key())
        .await
        .expect("mallory attests her own KeyPackage")
        .key_package_bytes;

    let (alice_sup, deliveries) = alice_supervisor_counting_bob_deliveries(trio_resolver());
    let err = invite_bob_expecting_rejection(&alice_sup, &deliveries, 0xf7, key_package).await;
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
    let scp_protocol::context::ContextError::InvalidKeyPackage(msg) = &err else {
        return;
    };
    assert!(msg.contains("does not name its owner"), "{msg}");
}

/// A `KeyPackage` in Bob's name with no `0xFF01` wrapping key is refused
/// before any add, seal or delivery: there is no key to seal the invitation
/// to.
#[tokio::test]
async fn invite_member_rejects_a_key_package_without_a_wrapping_key() {
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::{BasicCredential, CredentialWithKey, KeyPackage};
    use openmls_basic_credential::SignatureKeyPair;
    let provider = scp_mls::InMemoryMlsProvider::default();
    let signer = SignatureKeyPair::new(scp_mls::SCP_CIPHERSUITE.signature_algorithm()).unwrap();
    let credential_with_key = CredentialWithKey {
        credential: BasicCredential::new(bob_credential().to_bytes().unwrap()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let bundle = KeyPackage::builder()
        .leaf_node_capabilities(scp_mls::scp_leaf_capabilities())
        .build(
            scp_mls::SCP_CIPHERSUITE,
            &provider,
            &signer,
            credential_with_key,
        )
        .unwrap();
    let key_package = bundle.key_package().tls_serialize_detached().unwrap();

    let (alice_sup, deliveries) = alice_supervisor_counting_bob_deliveries(pair_resolver());
    let err = invite_bob_expecting_rejection(&alice_sup, &deliveries, 0xf8, key_package).await;
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
    let scp_protocol::context::ContextError::InvalidKeyPackage(msg) = &err else {
        return;
    };
    assert!(msg.contains("0xFF01"), "{msg}");
}

/// A reserve after Bob's `#active` key rotates burns every pooled `KeyPackage`
/// the old key attested and waits for a refill the new key attests: the
/// reserved `KeyPackage` invites under the rotated DID document, and every
/// pooled `KeyPackage` left verifies under the new key.
#[tokio::test]
async fn a_reserve_after_an_active_key_rotation_invites_with_a_key_package_the_new_key_attested() {
    use std::sync::{PoisonError, RwLock};
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);
    let rotated = SigningKey::from_bytes(&[0xB8; 32]);
    let bob_active = Arc::new(RwLock::new(bob_signing_key().verifying_key()));
    let resolver: KeyResolver = {
        let alice = alice.clone();
        let alice_vk = alice_signing_key().verifying_key();
        let bob = bob.clone();
        let bob_active = Arc::clone(&bob_active);
        Arc::new(move |did: &DID, role: SigningKeyId| {
            if !matches!(role, SigningKeyId::Active) {
                None
            } else if did == &alice {
                Some(alice_vk)
            } else if did == &bob {
                Some(*bob_active.read().unwrap_or_else(PoisonError::into_inner))
            } else {
                None
            }
        })
    };
    let (bob_sup, _bob_crypto) = bob_supervisor_with_resolver(None, Arc::clone(&resolver));
    bob_sup
        .reserve_key_package(bob.clone(), &bob_signer())
        .await
        .expect("the first #active key reserves");
    let store = bob_sup
        .key_package_store_for_for_test(&bob)
        .await
        .expect("bob's store");
    store
        .send(|reply| KeyPackageCommand::Replenish { reply })
        .await
        .expect("the first key's refill ends");

    *bob_active.write().unwrap_or_else(PoisonError::into_inner) = rotated.verifying_key();
    let (_reservation, kp) = bob_sup
        .reserve_key_package(bob.clone(), &CommandSigner::local_ed25519(rotated.clone()))
        .await
        .expect("the rotated #active key reserves");
    store
        .send(|reply| KeyPackageCommand::Replenish { reply })
        .await
        .expect("the rotated key's refill ends");

    let pooled = store
        .send(|reply| KeyPackageCommand::ListPooled { reply })
        .await
        .expect("bob's pool lists");
    assert!(
        !pooled.is_empty(),
        "the rotated key's refill pooled KeyPackages"
    );
    let backend = scp_runtime_types::crypto::mls::production_backend::ProductionMlsBackend::new(
        Arc::new(scp_clock::SystemClock),
    );
    for (kp_ref, bytes) in &pooled {
        let validated = scp_runtime_types::crypto::mls::backend::MlsBackend::validate_key_package(
            &backend,
            bytes,
            &scp_clock::SystemClock,
        )
        .await
        .expect("a pooled KeyPackage validates");
        let wrapping = validated.leaf.wrapping_key.expect("0xFF01");
        let verified =
            scp_runtime_types::crypto::mls::attestation_verification::verify_add_attestation(
                Arc::clone(&resolver),
                &scp_clock::SystemClock,
                &validated.leaf,
                &wrapping,
                validated.leaf.attestation.as_ref().expect("0xFF03"),
            )
            .await;
        assert!(
            verified.is_ok(),
            "pooled {kp_ref:?} does not verify under the rotated key: {verified:?}"
        );
    }

    let (alice_sup, deliveries) = alice_supervisor_counting_bob_deliveries(resolver);
    let ctx_id = ctx_hex(0xf9);
    alice_sup
        .create_context(
            ctx_id.clone(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the encrypted context");
    let outcome = alice_sup
        .invite_member(
            ctx_id,
            alice,
            bob,
            kp,
            &CommandSigner::local_ed25519(alice_signing_key()),
        )
        .await
        .expect("the rotated key's KeyPackage invites");
    assert!(matches!(outcome, InviteMemberOutcome::Sealed { .. }));
    assert_eq!(deliveries.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// F1: a `KeyPackage` Bob's previous `#active` key attested is refused once
/// Bob's DID document names another key (§9.12, rotation is revocation).
#[tokio::test]
async fn invite_member_rejects_a_key_package_signed_by_a_rotated_away_key() {
    use scp_mls::keypackage_attestation::AttestationVerifyError;
    use scp_runtime_types::crypto::mls::attestation_verification::AttestationRuntimeVerifyError;

    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_reservation, bob_kp) = reserve_bob_kp(&bob_sup, &DID::from(BOB_DID)).await;

    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);
    let alice_vk = alice_signing_key().verifying_key();
    let rotated_vk = SigningKey::from_bytes(&[0xB7; 32]).verifying_key();
    let resolver: KeyResolver = Arc::new(move |did: &DID, _: SigningKeyId| {
        if did == &alice {
            Some(alice_vk)
        } else {
            (did == &bob).then_some(rotated_vk)
        }
    });
    let (alice_sup, deliveries) = alice_supervisor_counting_bob_deliveries(resolver);
    let err = invite_bob_expecting_rejection(&alice_sup, &deliveries, 0xf4, bob_kp).await;
    let expected =
        AttestationRuntimeVerifyError::Verify(AttestationVerifyError::SignatureInvalid).to_string();
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
    let scp_protocol::context::ContextError::InvalidKeyPackage(msg) = err else {
        return;
    };
    assert!(msg.ends_with(&expected), "{msg}");
}

/// F1: a `KeyPackage` whose signer's `#active` key does not resolve is refused,
/// fail-closed (§9.7.1 "Resolution failure policy", Add).
#[tokio::test]
async fn invite_member_rejects_a_key_package_whose_key_does_not_resolve() {
    use scp_runtime_types::crypto::mls::attestation_verification::AttestationRuntimeVerifyError;

    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_reservation, bob_kp) = reserve_bob_kp(&bob_sup, &DID::from(BOB_DID)).await;

    let alice = DID::from(ALICE_DID);
    let alice_vk = alice_signing_key().verifying_key();
    let resolver: KeyResolver =
        Arc::new(move |did: &DID, _: SigningKeyId| (did == &alice).then_some(alice_vk));
    let (alice_sup, deliveries) = alice_supervisor_counting_bob_deliveries(resolver);
    let err = invite_bob_expecting_rejection(&alice_sup, &deliveries, 0xf5, bob_kp).await;
    let expected = AttestationRuntimeVerifyError::ResolutionNotFound.to_string();
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
    let scp_protocol::context::ContextError::InvalidKeyPackage(msg) = err else {
        return;
    };
    assert!(msg.ends_with(&expected), "{msg}");
}

// ---------------------------------------------------------------------------
// The invitation seal and open over the invitee's wrapping key (SCP-307,
// spec 05 §5.12.3.1, spec 09 §9.16.1-§9.16.2).
// ---------------------------------------------------------------------------

/// Alice's supervisor with an encrypted context `ctx_id`, Bob's KeyPackage
/// reserved from `bob_sup`, and Alice's sealed invitation for it. Returns the
/// reservation and the join request that carries the invitation.
async fn alice_invites_bob(
    ctx_id: &str,
    bob_sup: &Arc<Supervisor>,
) -> (ReservationId, Vec<u8>, WelcomeJoinRequest) {
    alice_invites_bob_reserving_with(ctx_id, bob_sup, &bob_signer()).await
}

/// [`alice_invites_bob`], with Bob's KeyPackage reserved through
/// `bob_active_signer`, his `#active` signer.
async fn alice_invites_bob_reserving_with(
    ctx_id: &str,
    bob_sup: &Arc<Supervisor>,
    bob_active_signer: &CommandSigner,
) -> (ReservationId, Vec<u8>, WelcomeJoinRequest) {
    let alice = DID::from(ALICE_DID);
    let bob = DID::from(BOB_DID);
    let (alice_sup, _alice_crypto) = alice_supervisor();
    alice_sup
        .create_context(
            ctx_id.to_owned(),
            joiner_params(),
            alice.clone(),
            some_pseudonym(),
            Vec::new(),
        )
        .await
        .expect("alice creates the encrypted context");
    let (reservation_id, kp_public_bytes) = bob_sup
        .reserve_key_package(bob.clone(), bob_active_signer)
        .await
        .expect("reserve a pooled KP for join");
    let InviteMemberOutcome::Sealed { bundle, .. } = alice_sup
        .invite_member(
            ctx_id.to_owned(),
            alice.clone(),
            bob,
            kp_public_bytes.clone(),
            &CommandSigner::local_ed25519(alice_signing_key()),
        )
        .await
        .expect("alice seals an invitation for bob");
    let req = WelcomeJoinRequest {
        context_id: ctx_id.to_owned(),
        creator_did: alice,
        sealed_bundle_enc: bundle.enc,
        sealed_bundle_ct: bundle.ciphertext,
        reservation_id: reservation_id.clone(),
        local_pseudonym: some_pseudonym(),
    };
    (reservation_id, kp_public_bytes, req)
}

/// A copy of `req`: `WelcomeJoinRequest` is consumed by the join, and a test
/// that retries one invitation joins with copies.
fn copy_request(req: &WelcomeJoinRequest) -> WelcomeJoinRequest {
    WelcomeJoinRequest {
        context_id: req.context_id.clone(),
        creator_did: req.creator_did.clone(),
        sealed_bundle_enc: req.sealed_bundle_enc.clone(),
        sealed_bundle_ct: req.sealed_bundle_ct.clone(),
        reservation_id: req.reservation_id.clone(),
        local_pseudonym: req.local_pseudonym,
    }
}

/// Whether `reservation_id` is still a live, unconsumed reservation in
/// `owner`'s KeyPackage store. A consumed or unknown reservation answers
/// `InvalidState`. The store already running is asked directly, so the probe
/// works while the owner's wrapping key cannot load; otherwise the store is
/// spawned after loading the key.
async fn reservation_is_live(
    sup: &Arc<Supervisor>,
    owner: &DID,
    reservation_id: &ReservationId,
) -> bool {
    let running = sup
        .key_package_stores_for_test()
        .get(owner)
        .map(|h| h.value().clone());
    let store = match running {
        Some(store) => store,
        None => sup
            .key_package_store_for_loaded(owner)
            .await
            .expect("the owner's KeyPackage store"),
    };
    let lookup = store
        .send(|reply| KeyPackageCommand::ReservedWrappingKey {
            reservation_id: reservation_id.clone(),
            reply,
        })
        .await;
    assert!(
        matches!(
            lookup,
            Ok(_) | Err(scp_protocol::context::ContextError::InvalidState(_))
        ),
        "unexpected reservation lookup error: {:?}",
        lookup.as_ref().err()
    );
    lookup.is_ok()
}

/// Asserts a failed join consumed nothing and stood nothing up: the
/// reservation is live and no actor or group exists for the context.
async fn assert_join_left_no_trace(
    sup: &Arc<Supervisor>,
    owner: &DID,
    reservation_id: &ReservationId,
    ctx_id: &str,
) {
    assert!(
        reservation_is_live(sup, owner, reservation_id).await,
        "a join that failed before the consume leaves the reservation live"
    );
    assert!(
        sup.lookup_for_test(ctx_id).is_none(),
        "no actor is registered"
    );
    assert!(
        sup.local_mls_epoch(ctx_id).await.is_none(),
        "no group is installed"
    );
}

/// `invite_member` seals the invitation to the `0xFF01` of the invitee's
/// KeyPackage, which is the invitee's wrapping key, with a 65-byte
/// uncompressed DHKEM(P-256) enc. The ciphertext opens with an agreement on
/// that key's custody handle and with no other key of the same custody.
#[tokio::test]
async fn invite_member_seals_to_the_invitee_key_package_wrapping_key() {
    let ctx_id = ctx_hex(0xe1);
    let bob = DID::from(BOB_DID);
    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (_, kp_public_bytes, req) = alice_invites_bob(&ctx_id, &bob_sup).await;

    let wrapping_key = bob_sup
        .load_wrapping_key_for_test(&bob)
        .await
        .expect("bob's wrapping key");
    let advertised = bob_sup
        .verify_key_package_attestation(&bob, &kp_public_bytes)
        .await
        .expect("bob's KeyPackage verifies and carries 0xFF01");
    assert_eq!(
        advertised.as_bytes(),
        wrapping_key.public(),
        "the KeyPackage's 0xFF01 is bob's wrapping key"
    );

    assert_eq!(req.sealed_bundle_enc.len(), 65, "the enc is a P-256 point");
    assert_eq!(
        req.sealed_bundle_enc[0], 0x04,
        "the enc is uncompressed SEC1"
    );
    let enc = scp_protocol::crypto::hpke::p256::validate_enc(&req.sealed_bundle_enc)
        .expect("the enc is on the curve");

    let custody = bob_sup
        .testing_wrapping_custody()
        .expect("the test supervisor's in-memory wrapping custody");
    let open_with = |dh: scp_platform::traits::SharedSecret, public: [u8; 65]| {
        scp_protocol::crypto::envelope_seal::hpke_open_invitation_with_external_dh(
            &req.sealed_bundle_ct,
            dh.as_bytes(),
            &scp_protocol::crypto::hpke::p256::P256Point::try_from(&public[..])
                .expect("the wrapping key is a P-256 point"),
            &enc,
            &ctx_id,
            ALICE_DID,
        )
    };

    let dh = custody
        .dh_agree(wrapping_key.handle_for_test(), enc.as_bytes())
        .await
        .expect("the wrapping handle agrees");
    let wire =
        open_with(dh, *wrapping_key.public()).expect("the wrapping key opens the invitation");
    let bundle = scp_protocol::context::ActorInvitationBundle::from_wire_bytes(&wire)
        .expect("the plaintext is the invitation bundle");
    assert_eq!(bundle.creator_did, DID::from(ALICE_DID));

    let other = custody
        .generate_keypair(KeyType::HpkeP256)
        .await
        .expect("a second P-256 key");
    let other_public: [u8; 65] = custody
        .public_key(&other)
        .await
        .expect("its public key")
        .as_bytes()
        .try_into()
        .expect("65 bytes");
    let other_dh = custody
        .dh_agree(&other, enc.as_bytes())
        .await
        .expect("the other handle agrees");
    assert!(
        open_with(other_dh, other_public).is_err(),
        "another P-256 key of the same custody cannot open the invitation"
    );
}

/// The join opens only through the handle of the joiner's own wrapping key,
/// read from its record. (i) The record names another P-256 key of the same
/// custody: the three-way check refuses it as `InvalidKeyPackage`, since the
/// reserved `0xFF01` differs. (ii) The record names an Ed25519 handle: the
/// load refuses it as `WrappingKeyHandleInvalid`, since custody reports a
/// 32-byte key, not the record's 65-byte point. (iii) The record is right and
/// the ciphertext is tampered: the AEAD refuses it as `CryptoFailed`. Each
/// leaves the reservation live, and the untampered invitation then joins.
#[tokio::test]
async fn sealed_invitation_opens_only_through_the_invitee_wrapping_handle() {
    let ctx_id = ctx_hex(0xe2);
    let bob = DID::from(BOB_DID);
    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let (reservation_id, _, req) = alice_invites_bob(&ctx_id, &bob_sup).await;
    let custody = bob_sup
        .testing_wrapping_custody()
        .expect("the test supervisor's in-memory wrapping custody");
    let storage = Arc::clone(
        bob_sup
            .mls_storage_ref_for_test()
            .expect("bob's MLS storage"),
    );
    let genuine = bob_sup
        .load_wrapping_key_for_test(&bob)
        .await
        .expect("bob's wrapping key");
    let (genuine_handle, genuine_public) = (*genuine.handle_for_test(), *genuine.public());
    let point_record = |handle: scp_platform::traits::KeyHandle, public: [u8; 65]| {
        let storage = Arc::clone(&storage);
        let bob_sup = Arc::clone(&bob_sup);
        let bob = bob.clone();
        async move {
            bob_sup.wrapping_keys_for_test().remove(&bob);
            scp_runtime_core::store::wrapping_key::store_wrapping_key_handle_for_test(
                storage.as_ref(),
                &bob,
                &handle,
                &public,
            )
            .await
            .expect("the record is rewritten");
        }
    };

    // (i) Another P-256 key of the same custody.
    let other = custody
        .generate_keypair(KeyType::HpkeP256)
        .await
        .expect("a second P-256 key");
    let other_public: [u8; 65] = custody
        .public_key(&other)
        .await
        .expect("its public key")
        .as_bytes()
        .try_into()
        .expect("65 bytes");
    point_record(other, other_public).await;
    let err = bob_sup
        .spawn_actor_from_welcome(bob.clone(), copy_request(&req))
        .await
        .expect_err("another P-256 key cannot open the invitation");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "(i) expected InvalidKeyPackage, got {err:?}"
    );
    assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;

    // (ii) An Ed25519 handle in the record.
    let ed25519 = custody
        .generate_keypair(KeyType::Ed25519)
        .await
        .expect("an Ed25519 key");
    point_record(ed25519, genuine_public).await;
    let err = bob_sup
        .spawn_actor_from_welcome(bob.clone(), copy_request(&req))
        .await
        .expect_err("an Ed25519 handle cannot open the invitation");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::WrappingKeyHandleInvalid
        ),
        "(ii) expected WrappingKeyHandleInvalid, got {err:?}"
    );
    assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;

    // (iii) The genuine handle and a tampered ciphertext.
    point_record(genuine_handle, genuine_public).await;
    let mut tampered = copy_request(&req);
    let last = tampered.sealed_bundle_ct.len() - 1;
    tampered.sealed_bundle_ct[last] ^= 0x01;
    let err = bob_sup
        .spawn_actor_from_welcome(bob.clone(), tampered)
        .await
        .expect_err("a tampered ciphertext fails the AEAD");
    assert!(
        matches!(err, scp_protocol::context::ContextError::CryptoFailed(_)),
        "(iii) expected CryptoFailed, got {err:?}"
    );
    assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;

    bob_sup
        .spawn_actor_from_welcome(bob.clone(), req)
        .await
        .expect("the genuine handle opens the untampered invitation");
    assert!(
        !reservation_is_live(&bob_sup, &bob, &reservation_id).await,
        "the successful join consumed the reservation"
    );
}

/// When the custody reports a wrapping public key other than the reserved
/// KeyPackage's `0xFF01` and the record's, the join refuses before any
/// agreement as `InvalidKeyPackage`, and the reservation stays live.
#[tokio::test]
async fn join_rejects_a_reservation_whose_wrapping_key_differs_from_the_custody_key_before_consume()
{
    let ctx_id = ctx_hex(0xe3);
    let bob = DID::from(BOB_DID);
    let custody =
        Arc::new(scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody::new());
    let bob_sup = bob_supervisor_over(None, fresh_mls_storage(), &custody);
    let (reservation_id, _, req) = alice_invites_bob(&ctx_id, &bob_sup).await;

    let substitute = custody
        .inner
        .generate_keypair(KeyType::HpkeP256)
        .await
        .expect("a substitute P-256 key");
    let substitute_public = custody
        .inner
        .public_key(&substitute)
        .await
        .expect("its public key");
    custody.set_public_key_fault(Some(
        scp_runtime_types::crypto::dh_counting_custody::PublicKeyFault::Bytes(
            substitute_public.as_bytes().to_vec(),
        ),
    ));
    let err = bob_sup
        .spawn_actor_from_welcome(bob.clone(), copy_request(&req))
        .await
        .expect_err("a custody key other than the reserved 0xFF01 cannot open");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
    assert_eq!(custody.dh_calls(), 0, "no agreement runs");
    assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;

    custody.set_public_key_fault(None);
    bob_sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect("with the custody answering truthfully, the same invitation joins");
}

/// When the wrapping key's record names a P-256 key other than the reserved
/// KeyPackage's `0xFF01`, and custody agrees with the record, the join
/// refuses before any agreement as `InvalidKeyPackage`, and the reservation
/// stays live.
#[tokio::test]
async fn join_rejects_a_reserved_wrapping_key_that_differs_from_the_recorded_key() {
    let ctx_id = ctx_hex(0xea);
    let bob = DID::from(BOB_DID);
    let custody =
        Arc::new(scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody::new());
    let bob_sup = bob_supervisor_over(None, fresh_mls_storage(), &custody);
    let (reservation_id, _, req) = alice_invites_bob(&ctx_id, &bob_sup).await;

    let other = custody
        .inner
        .generate_keypair(KeyType::HpkeP256)
        .await
        .expect("a second P-256 key");
    let other_public: [u8; 65] = custody
        .inner
        .public_key(&other)
        .await
        .expect("its public key")
        .as_bytes()
        .try_into()
        .expect("65 bytes");
    bob_sup.wrapping_keys_for_test().remove(&bob);
    scp_runtime_core::store::wrapping_key::store_wrapping_key_handle_for_test(
        bob_sup
            .mls_storage_ref_for_test()
            .expect("bob's MLS storage")
            .as_ref(),
        &bob,
        &other,
        &other_public,
    )
    .await
    .expect("the record names the other key");

    let err = bob_sup
        .spawn_actor_from_welcome(bob.clone(), copy_request(&req))
        .await
        .expect_err("a recorded key other than the reserved 0xFF01 cannot open");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
    assert_eq!(custody.dh_calls(), 0, "no agreement runs");
    assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;
}

/// A custody that reports a 33-byte wrapping public key fails the join as
/// `InvalidKeyPackage` before any agreement, and the reservation stays live.
#[tokio::test]
async fn join_rejects_a_custody_wrapping_public_key_that_is_not_a_p256_point() {
    let ctx_id = ctx_hex(0xeb);
    let bob = DID::from(BOB_DID);
    let custody =
        Arc::new(scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody::new());
    let bob_sup = bob_supervisor_over(None, fresh_mls_storage(), &custody);
    let (reservation_id, _, req) = alice_invites_bob(&ctx_id, &bob_sup).await;
    let good = bob_sup
        .wrapping_public_key(&bob)
        .await
        .expect("bob's wrapping key");

    custody.set_public_key_fault(Some(
        scp_runtime_types::crypto::dh_counting_custody::PublicKeyFault::Bytes(good[..33].to_vec()),
    ));
    let err = bob_sup
        .spawn_actor_from_welcome(bob.clone(), copy_request(&req))
        .await
        .expect_err("a 33-byte custody key cannot open");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::InvalidKeyPackage(_)
        ),
        "expected InvalidKeyPackage, got {err:?}"
    );
    assert_eq!(custody.dh_calls(), 0, "no agreement runs");
    assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;
}

/// Which wrapping-key custody call never answers.
#[derive(Clone, Copy, Debug)]
enum HangingCall {
    PublicKey,
    DhAgree,
}

/// A join whose wrapping-key custody call `call` never answers holds no
/// `bootstrap_spawn_lock` while it waits, fails as `Custody(TimedOut)`
/// (SCP-CRYPTO-4062) once the custody budget runs out, and leaves the
/// reservation live; the same invitation then joins once custody answers.
async fn join_times_out_on_a_hanging_custody(call: HangingCall, seed: u8) {
    let ctx_id = ctx_hex(seed);
    let bob = DID::from(BOB_DID);
    let custody =
        Arc::new(scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody::new());
    let bob_sup = bob_supervisor_over(None, fresh_mls_storage(), &custody);
    let (reservation_id, _, req) = alice_invites_bob(&ctx_id, &bob_sup).await;

    // The setup runs on real time, since its resolver calls run on the
    // blocking pool, which paused time does not wait for.
    tokio::time::pause();
    match call {
        HangingCall::PublicKey => custody.set_public_key_fault(Some(
            scp_runtime_types::crypto::dh_counting_custody::PublicKeyFault::Hang,
        )),
        HangingCall::DhAgree => custody.set_dh_hang(true),
    }
    let entered = custody.hang_entered();
    let joining = tokio::spawn({
        let bob_sup = Arc::clone(&bob_sup);
        let bob = bob.clone();
        let req = copy_request(&req);
        async move { bob_sup.spawn_actor_from_welcome(bob, req).await }
    });
    entered.notified().await;
    assert!(
        bob_sup.bootstrap_spawn_lock_is_free_for_test(),
        "{call:?}: the join holds no bootstrap lock while custody hangs"
    );
    tokio::time::advance(
        scp_runtime_core::context::actor::SIGN_TIMEOUT + std::time::Duration::from_secs(1),
    )
    .await;
    let err = joining
        .await
        .expect("the join task completes")
        .expect_err("a hanging custody fails the join");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::Custody(f)
                if f.kind == scp_crypto::CustodyFailureKind::TimedOut
        ),
        "{call:?}: expected Custody(TimedOut), got {err:?}"
    );
    tokio::time::resume();
    assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;

    custody.set_public_key_fault(None);
    custody.set_dh_hang(false);
    bob_sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect("with custody answering, the same invitation joins");
}

/// A custody whose `public_key` never answers times the join out as
/// `Custody(TimedOut)` with no bootstrap lock taken.
#[tokio::test]
async fn join_times_out_when_custody_never_answers_public_key() {
    join_times_out_on_a_hanging_custody(HangingCall::PublicKey, 0xec).await;
}

/// A custody whose `dh_agree` never answers times the join out as
/// `Custody(TimedOut)` with no bootstrap lock taken.
#[tokio::test]
async fn join_times_out_when_custody_never_answers_dh_agree() {
    join_times_out_on_a_hanging_custody(HangingCall::DhAgree, 0xed).await;
}

/// A custody that cannot agree with the wrapping key fails the join as
/// `Custody` key-not-found, which every bridge reports as 4006. Nothing is
/// consumed and nothing stands up.
#[tokio::test]
async fn join_fails_closed_when_custody_cannot_agree() {
    let (result, joined) = run_join_with_wrapping_key_loss(
        0xe5,
        None,
        CreatorGroup::Honest(Box::new(joiner_params())),
        joiner_params(),
        None,
        Some(WrappingKeyLoss::CannotAgree),
    )
    .await;
    let err = result.expect_err("a custody that cannot agree fails the join");
    assert!(
        matches!(
            &err,
            scp_protocol::context::ContextError::Custody(failure) if failure.is_key_not_found()
        ),
        "expected Custody key-not-found, got {err:?}"
    );
    assert_join_left_no_trace(
        &joined.sup,
        &DID::from(BOB_DID),
        &joined.reservation_id,
        &joined.ctx_id,
    )
    .await;
}

/// No custody call follows the join's agreement, so a custody that destroys
/// the wrapping key right after agreeing still lets the join finish. The loss
/// surfaces at the next load: a supervisor rebuilt over the same storage and
/// custody refuses the record as `WrappingKeyHandleInvalid`.
#[tokio::test]
async fn join_succeeds_when_custody_loses_the_wrapping_key_after_agree_and_a_reload_reports_it() {
    let (result, joined) = run_join_with_wrapping_key_loss(
        0xe6,
        None,
        CreatorGroup::Honest(Box::new(joiner_params())),
        joiner_params(),
        None,
        Some(WrappingKeyLoss::AfterAgree),
    )
    .await;
    result.expect("the join completes once the agreement has run");
    assert_eq!(joined.sup.member_count(&joined.ctx_id).await, Some(2));

    let custody = joined.loss_custody.expect("the loss custody");
    let rebuilt = bob_supervisor_over(None, joined.mls_storage, &custody);
    let err = rebuilt
        .load_wrapping_key_for_test(&DID::from(BOB_DID))
        .await
        .expect_err("the record names a key the custody destroyed");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::WrappingKeyHandleInvalid
        ),
        "expected WrappingKeyHandleInvalid, got {err:?}"
    );
}

/// A joiner restarted between the invitation and the join reloads its
/// wrapping key's handle from the record and opens with it: the custody
/// generated one key in all, and the join ran exactly one agreement.
#[tokio::test]
async fn invite_then_restart_joiner_then_join_opens_with_the_reloaded_custody_handle() {
    let ctx_id = ctx_hex(0xe7);
    let bob = DID::from(BOB_DID);
    let custody =
        Arc::new(scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody::new());
    let storage = fresh_mls_storage();
    let before = bob_supervisor_over(None, Arc::clone(&storage), &custody);
    let (_, _, req) = alice_invites_bob(&ctx_id, &before).await;
    assert_eq!(custody.generate_calls(), 1, "one wrapping key exists");
    let generated = custody.generated_handles();
    drop(before);

    let after = bob_supervisor_over(None, storage, &custody);
    let dh_before = custody.dh_calls();
    after
        .spawn_actor_from_welcome(bob.clone(), req)
        .await
        .expect("the restarted joiner opens the invitation");
    assert_eq!(custody.dh_calls() - dh_before, 1, "the join agrees once");
    assert_eq!(custody.generate_calls(), 1, "the restart generated no key");
    let reloaded = after
        .load_wrapping_key_for_test(&bob)
        .await
        .expect("the reloaded key");
    assert_eq!(
        generated,
        vec![*reloaded.handle_for_test()],
        "the join used the handle generated before the restart"
    );
    assert_eq!(after.member_count(&ctx_id).await, Some(2));
}

/// A joiner restarted over a custody that no longer holds its wrapping key
/// fails the join at the key load as `WrappingKeyHandleInvalid`, before any
/// agreement, and the reservation stays live.
#[tokio::test]
async fn join_after_restart_with_a_custody_that_lost_the_wrapping_key_fails_before_consume() {
    let ctx_id = ctx_hex(0xe8);
    let bob = DID::from(BOB_DID);
    let storage = fresh_mls_storage();
    let original = Arc::new(InMemoryKeyCustody::new());
    let before = bob_supervisor_over(None, Arc::clone(&storage), &original);
    let (reservation_id, _, req) = alice_invites_bob(&ctx_id, &before).await;
    drop(before);

    let lost = Arc::new(scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody::new());
    let after = bob_supervisor_over(None, Arc::clone(&storage), &lost);
    let err = after
        .spawn_actor_from_welcome(bob.clone(), req)
        .await
        .expect_err("a custody without the wrapping key cannot open");
    assert!(
        matches!(
            err,
            scp_protocol::context::ContextError::WrappingKeyHandleInvalid
        ),
        "expected WrappingKeyHandleInvalid, got {err:?}"
    );
    assert_eq!(lost.dh_calls(), 0, "no agreement runs");
    assert_eq!(
        lost.generate_calls(),
        0,
        "the load generates no replacement key"
    );
    assert!(
        after.lookup_for_test(&ctx_id).is_none(),
        "no actor is registered"
    );
    drop(after);

    // The reservation is durable: a supervisor over the same storage and the
    // custody that holds the key finds it live.
    let recovered = bob_supervisor_over(None, storage, &original);
    assert!(
        reservation_is_live(&recovered, &bob, &reservation_id).await,
        "the failed join left the reservation live"
    );
}

/// Every malformed enc form fails the join as `InvitationEncMalformed`
/// before any custody call of any kind, so the reservation stays live; the
/// well-formed enc then joins.
#[tokio::test]
async fn join_rejects_a_malformed_enc_before_keypackage_consumption() {
    let ctx_id = ctx_hex(0xe9);
    let bob = DID::from(BOB_DID);
    let custody =
        Arc::new(scp_runtime_types::crypto::dh_counting_custody::DhCountingCustody::new());
    let bob_sup = bob_supervisor_over(None, fresh_mls_storage(), &custody);
    let (reservation_id, _, req) = alice_invites_bob(&ctx_id, &bob_sup).await;
    let good: [u8; 65] = req
        .sealed_bundle_enc
        .as_slice()
        .try_into()
        .expect("a 65-byte enc");

    // p, the P-256 field prime.
    let p: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ];
    let with = |edit: &dyn Fn(&mut [u8; 65])| {
        let mut enc = good;
        edit(&mut enc);
        enc.to_vec()
    };
    let compressed = |tag: u8| [&[tag][..], &good[1..33]].concat();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("32 bytes", good[..32].to_vec()),
        ("64 bytes", good[1..].to_vec()),
        ("66 bytes", [good.as_slice(), &[0]].concat()),
        ("a single 0x00", vec![0x00]),
        ("65 bytes led by 0x00", with(&|e| e[0] = 0x00)),
        ("33-byte 0x02 compressed", compressed(0x02)),
        ("33-byte 0x03 compressed", compressed(0x03)),
        ("x = p", with(&|e| e[1..33].copy_from_slice(&p))),
        ("y = p", with(&|e| e[33..65].copy_from_slice(&p))),
        ("off the curve", with(&|e| e[64] ^= 0x01)),
    ];
    let calls_before = custody.calls();
    for (name, enc) in cases {
        let mut malformed = copy_request(&req);
        malformed.sealed_bundle_enc = enc;
        let err = bob_sup
            .spawn_actor_from_welcome(bob.clone(), malformed)
            .await
            .expect_err("a malformed enc fails the join");
        assert!(
            matches!(
                err,
                scp_protocol::context::ContextError::InvitationEncMalformed(_)
            ),
            "{name}: expected InvitationEncMalformed, got {err:?}"
        );
        assert_eq!(
            custody.calls(),
            calls_before,
            "{name}: the join made no custody call"
        );
        assert_join_left_no_trace(&bob_sup, &bob, &reservation_id, &ctx_id).await;
    }

    bob_sup
        .spawn_actor_from_welcome(bob, req)
        .await
        .expect("the well-formed enc joins");
}

/// The join sends its `ConfirmConsume` while it holds `bootstrap_spawn_lock`.
/// Bob's `KeyPackage` store mints as a subtask it polls beside its mailbox, so
/// with the refill's second mint blocked in the custody sign, the confirm is
/// served and the join completes; the lock is free again afterwards.
#[tokio::test]
async fn a_join_confirms_under_the_bootstrap_lock_while_a_mint_waits_on_custody() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let bob = DID::from(BOB_DID);
    let (bob_sup, _bob_crypto) = bob_supervisor(None);
    let permits = Arc::new(tokio::sync::Semaphore::new(1));
    let signs = Arc::new(AtomicUsize::new(0));
    let gated = CommandSigner::new(Arc::new(
        scp_runtime_types::crypto::mls::test_support::GatedSigner {
            key: bob_signing_key(),
            permits: Arc::clone(&permits),
            signs: Arc::clone(&signs),
        },
    ));
    let (_reservation_id, _kp, req) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        alice_invites_bob_reserving_with(&ctx_hex(0xc3), &bob_sup, &gated),
    )
    .await
    .expect("the first mint serves the reserve and alice invites bob");
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while signs.load(Ordering::Acquire) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the refill's second mint is waiting on the custody sign");
    assert_eq!(
        permits.available_permits(),
        0,
        "the custody sign is held shut"
    );

    // Well inside `SIGN_TIMEOUT`, so a confirm queued behind the blocked mint
    // cannot be freed by the custody sign timing out.
    tokio::time::timeout(
        scp_runtime_core::context::actor::SIGN_TIMEOUT / 3,
        bob_sup.spawn_actor_from_welcome(bob, req),
    )
    .await
    .expect("the confirm under the bootstrap lock does not wait on the blocked mint")
    .expect("bob joins");
    assert_eq!(
        signs.load(Ordering::Acquire),
        2,
        "the second mint is still waiting on custody"
    );
    assert!(
        bob_sup.bootstrap_spawn_lock_is_free_for_test(),
        "the join released the bootstrap lock"
    );
}
