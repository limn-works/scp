//! Cross-context tool bridge between two SCP contexts (`06-services-and-ai.md`
//! §6.2), on production components only.
//!
//! The bridge operator is the one member of both contexts. The bridge opens
//! its encrypted storage, obtains the operator's identity, and runs as that
//! operator on a `Supervisor` over production providers:
//!
//!   1. Creates Context A, the caller, and Context B, the provider, each
//!      hosted on one server.
//!   2. Registers the translator outlet in Context B with a `RegisterOutlet`
//!      governance action. Until SCP-342 the runtime refuses that action with
//!      `ContextError::OutletRegistrationUnavailable` (`SCP-OUTLET-6036`),
//!      because no member can verify the operator's signature over the
//!      outlet (`05-contexts.md` §5.4 "Registration and its policy"), so the
//!      bridge stops here with that error and runs step 6.
//!   3. Establishes the interface from A to B for that outlet with an
//!      `EstablishOutletInterface` governance action in A, approved for both
//!      sides (§6.2.0.1).
//!   4. Invokes the outlet from A through the cross-context outlet invocation
//!      saga (§6.2.4), which runs the translator at Commit-B and returns the
//!      committed receipt and output.
//!   5. Invokes it again at chain depth 8, which Context B refuses with
//!      `SCP-SAGA-13020`, since the default maximum depth is 8 (§6.2.4).
//!   6. Flushes, drains the `Supervisor` (ADR-049 Decision 16), and closes its
//!      store, on every exit after the `Supervisor` exists.
//!
//! No build can create an identity today. Creation needs a pre-rotation
//! custody on a substrate that satisfies `09-security-model.md` §9.7.4.1 item
//! 3a, and none ships, so [`create_operator_identity`] fails closed with
//! `SCP-IDENT-1100` (`03-identity.md` §3.10.10) and the bridge exits 1. A test
//! runs [`run_bridge`] as an identity it creates, against a server started in
//! the test process, and checks that it stops at step 2 and tears down.
//!
//! Storage layout under `SCP_BRIDGE_STORAGE_PATH`, the one `scp-node` uses
//! (`17-persistence-and-storage.md` §17.3, §17.6):
//! - `.key`: the SQLCipher key, unless `SCP_STORAGE_KEY` supplies it.
//! - `custody/`: the key custody that holds the operator's keys.
//! - `mls/`: MLS state, the saga journal, context snapshots and the event log.

// Links the one `#[global_allocator]`, which wipes every heap block before
// freeing it (09-security-model.md §9.15, freed heap memory).
use scp_alloc as _;

mod translator;

use std::fmt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use scp_core::context::actor::CommandSigner;
use scp_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use scp_core::context::governance::{
    GovernanceAction, GovernanceModelConfig, ProposalInput, ProposalInputError,
};
use scp_core::context::outlets::interface::OutletInterface;
use scp_core::context::outlets::{OutletKind, OutletRegistrationTerms, OutletSchema};
use scp_core::context::persistence::ContextPersistence;
use scp_core::context::providers::MerkleEventLogProvider;
use scp_core::context::state::context_id_to_bytes;
use scp_core::context::supervisor::{
    single_custody_source, CrossContextOutletInvocationRequest, DrainWithDeadline,
    DurableProviders, JoinFailure, SagaError, SagaSigners, Supervisor,
};
use scp_core::context::{
    Capability, ContextCreationError, ContextError, ContextHandle, ContextMode, ContextParams,
};
use scp_core::crypto::mls::provider::NodeMlsFactory;
use scp_core::store::context::{ProtocolRepositoryContextBridge, ProtocolRepositoryEventLogBridge};
use scp_core::store::ProtocolRepository;
use scp_did::DID;
use scp_identity::dht::ScpIdentity;
use scp_identity::{DidCache, DualLayerResolver, IdentityError, NoOpRelayQuerier};
use scp_node::self_host::{
    build_pkarr_client, colocated_document_vm_key_resolver, open_sqlite, resolve_storage_key,
    validate_storage_path, HostSiteError, SELF_HOST_DRAIN_DEADLINE,
};
use scp_platform::sqlite::{SqliteKeyCustody, SqliteStorage};
use scp_platform::{CustodySigner, KeyCustody, PlatformError};
use scp_sqlite_pools::ConnectionFence;
use scp_transport::native::adapter::{CoverTraffic, NativeRelayAdapter};
use scp_transport::profile::TransportProfile;
use scp_transport::provider::RelayTransportProvider;
use scp_transport::relay::connection::{RelayUrlSource, SourcedRelayUrl};
use scp_transport::TransportError;
use sha2::{Digest, Sha256};

/// The source of the outlet's implementation, which `implementation_hash`
/// covers.
const TRANSLATOR_SOURCE: &[u8] = include_bytes!("translator.rs");

/// The translator outlet's identifier in Context B.
const OUTLET_ID: &str = "outlet-translator";

/// The chain depth the second invocation asserts. Context B adds one hop and
/// refuses a depth above the default maximum of 8 (§6.2.4).
const REFUSED_CHAIN_DEPTH: u8 = 8;

/// The bridge's configuration, read from the environment.
struct BridgeConfig {
    /// `SCP_BRIDGE_STORAGE_PATH`, default `scp-bridge-data`.
    storage_path: PathBuf,
    /// `SCP_BRIDGE_TRANSPORT_URL`: the URL of the server that hosts both
    /// contexts. Read only once an identity exists.
    transport_url: Option<String>,
}

impl BridgeConfig {
    fn from_env() -> Self {
        Self {
            storage_path: std::env::var_os("SCP_BRIDGE_STORAGE_PATH")
                .map_or_else(|| PathBuf::from("scp-bridge-data"), PathBuf::from),
            transport_url: std::env::var("SCP_BRIDGE_TRANSPORT_URL").ok(),
        }
    }
}

/// Why the bridge stopped.
#[derive(Debug)]
enum BridgeError {
    /// The storage directory, its key, or one of its databases failed.
    Storage(HostSiteError),
    /// The key custody failed to open.
    Custody(PlatformError),
    /// No operator identity could be obtained.
    Identity(IdentityError),
    /// An identity exists and `SCP_BRIDGE_TRANSPORT_URL` is unset.
    TransportUrlMissing,
    /// The connection to the server failed or the URL was refused.
    Transport(TransportError),
    /// The DHT client for DID resolution could not be built.
    DhtClient(HostSiteError),
    /// The `#active` key cannot sign.
    Signer(PlatformError),
    /// The operator's routing pseudonym for a context could not be derived.
    Pseudonym(PlatformError),
    /// A context could not be created.
    CreateContext(ContextCreationError),
    /// A governance action could not become a proposal input.
    Input {
        action: &'static str,
        error: ProposalInputError,
    },
    /// A governance action was refused.
    Governance {
        action: &'static str,
        error: ContextError,
    },
    /// A governance action was accepted and not executed.
    NotExecuted { action: &'static str },
    /// The system clock is before the Unix epoch.
    Clock,
    /// The invocation saga did not commit.
    Saga(SagaError),
    /// The committed saga carried no output.
    MissingOutput,
    /// The committed output is not JSON.
    Output(serde_json::Error),
    /// The invocation at [`REFUSED_CHAIN_DEPTH`] committed.
    ChainDepthAccepted,
    /// A context snapshot did not reach storage during teardown.
    Flush(ContextError),
    /// The `Supervisor` drain missed its deadline. The MLS store closes only
    /// once the drain ends.
    DrainTimedOut,
    /// The `Supervisor` drain task panicked or was cancelled; the MLS store
    /// stays open.
    DrainFailed(JoinFailure),
    /// The MLS store refused to close.
    Close(PlatformError),
}

impl fmt::Display for BridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "storage: {e}"),
            Self::Custody(e) => write!(f, "key custody: {e}"),
            Self::Identity(e) => write!(f, "{}: {e}", e.code()),
            Self::TransportUrlMissing => write!(
                f,
                "SCP_BRIDGE_TRANSPORT_URL is unset; set it to the wss:// URL of the server \
                 that hosts both contexts"
            ),
            Self::Transport(e) => write!(f, "connecting to the server: {e}"),
            Self::DhtClient(e) => write!(f, "DHT client: {e}"),
            Self::Signer(e) => write!(f, "the #active key cannot sign: {e}"),
            Self::Pseudonym(e) => write!(f, "deriving the routing pseudonym: {e}"),
            Self::CreateContext(e) => write!(f, "creating a context: {e}"),
            Self::Input { action, error } => write!(f, "{action}: {error}"),
            Self::Governance { action, error } => write!(f, "{action}: {error}"),
            Self::NotExecuted { action } => {
                write!(f, "{action}: the proposal was not executed")
            }
            Self::Clock => write!(f, "the system clock is before the Unix epoch"),
            Self::Saga(e) => write!(f, "invoking the outlet: {e}"),
            Self::MissingOutput => write!(f, "the committed invocation carried no output"),
            Self::Output(e) => write!(f, "the committed output is not JSON: {e}"),
            Self::ChainDepthAccepted => write!(
                f,
                "the invocation at chain depth {REFUSED_CHAIN_DEPTH} committed; Context B \
                 must refuse it"
            ),
            Self::Flush(e) => write!(f, "flushing context snapshots: {e}"),
            Self::DrainTimedOut => write!(
                f,
                "the Supervisor drain missed its deadline; the MLS store closes only once the \
                 drain ends"
            ),
            Self::DrainFailed(failure) => write!(
                f,
                "the Supervisor drain ended without returning ({failure:?}); storage was left \
                 open"
            ),
            Self::Close(e) => write!(f, "closing the MLS store: {e}"),
        }
    }
}

impl std::error::Error for BridgeError {}

/// The bridge's storage: the key custody, and the MLS store with the one
/// repository every durable provider reads through.
struct BridgeStorage {
    custody: Arc<SqliteKeyCustody>,
    mls: Arc<SqliteStorage>,
    repository: Arc<ProtocolRepository<Arc<SqliteStorage>>>,
}

/// Creates the storage directory, resolves its key once, and opens the key
/// custody and the MLS store under `fence`.
async fn open_storage(
    fence: &ConnectionFence,
    config: &BridgeConfig,
) -> Result<BridgeStorage, BridgeError> {
    validate_storage_path(&config.storage_path)
        .await
        .map_err(BridgeError::Storage)?;
    let key = resolve_storage_key(&config.storage_path)
        .await
        .map_err(BridgeError::Storage)?;
    let custody_store = open_sqlite(fence, &config.storage_path.join("custody"), &key)
        .await
        .map_err(BridgeError::Storage)?;
    let custody = SqliteKeyCustody::new(custody_store)
        .await
        .map_err(BridgeError::Custody)?;
    let mls = Arc::new(
        open_sqlite(fence, &config.storage_path.join("mls"), &key)
            .await
            .map_err(BridgeError::Storage)?,
    );
    let repository = Arc::new(ProtocolRepository::new(Arc::clone(&mls)));
    Ok(BridgeStorage {
        custody: Arc::new(custody),
        mls,
        repository,
    })
}

/// Creates the bridge operator's identity, whose keys `custody` holds.
///
/// No production path exists: creation needs a pre-rotation custody on a
/// substrate independent of `custody` (`09-security-model.md` §9.7.4.1 item
/// 3a), and none ships, so this fails closed.
///
/// # Errors
///
/// [`IdentityError::NoIndependentSubstrate`] (`SCP-IDENT-1100`) on every
/// build.
fn create_operator_identity(_custody: &SqliteKeyCustody) -> Result<ScpIdentity, IdentityError> {
    // Stub — see SCP-311
    Err(IdentityError::NoIndependentSubstrate)
}

/// Connects to `url` as an operator-supplied URL, which must be `wss://`, or
/// `ws://` to a loopback host (`10-infrastructure-and-self-hosting.md` §10.12.6).
/// Each PUBLISH's delete token is kept in `storage`, so a restart can still
/// delete what was published (ADR-004 operations 1 and 5).
async fn connect(
    url: &str,
    cover: CoverTraffic,
    storage: &Arc<SqliteStorage>,
) -> Result<NativeRelayAdapter, BridgeError> {
    let sourced = SourcedRelayUrl {
        url: url.to_owned(),
        source: RelayUrlSource::Explicit,
    };
    let profile = TransportProfile::platform_default();
    let delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore> =
        Arc::new(scp_transport::delete_token::StorageDeleteTokenStore::new(
            Arc::clone(storage),
            Arc::new(scp_clock::SystemClock),
        ));
    NativeRelayAdapter::connect_sourced(&sourced, Some(&profile), cover, delete_tokens)
        .await
        .map_err(BridgeError::Transport)
}

/// Builds the production `Supervisor` for `operator` over `storage`. DID
/// resolution for governance key lookup reads `did_cache` first, then the
/// server and the DHT (§3.10.4).
async fn build_supervisor(
    operator: &ScpIdentity,
    transport_url: &str,
    storage: &BridgeStorage,
    did_cache: Arc<DidCache>,
) -> Result<Arc<Supervisor>, BridgeError> {
    let durable = DurableProviders::from_handle(Arc::clone(&storage.mls));
    let persistence: Box<dyn ContextPersistence> = Box::new(ProtocolRepositoryContextBridge::new(
        Arc::clone(&storage.repository),
    ));
    let event_log: Box<dyn ContextEventLogProvider> =
        Box::new(MerkleEventLogProvider::with_persistence(Arc::new(
            ProtocolRepositoryEventLogBridge::new(Arc::clone(&storage.repository)),
        )));

    // One connection carries the contexts. DID records resolve from the DHT
    // layer alone: no node-record querier exists until the node network
    // lands (story SCP-368), so the relay layer answers the honest absent
    // state.
    let transport: Box<dyn ContextTransportProvider> = Box::new(RelayTransportProvider::new(
        connect(transport_url, CoverTraffic::FromProfile, &storage.mls).await?,
    ));
    let resolver = Arc::new(DualLayerResolver::without_healing(
        Arc::new(NoOpRelayQuerier),
        build_pkarr_client(&[]).map_err(BridgeError::DhtClient)?,
        did_cache,
        vec![transport_url.to_owned()],
    ));
    let key_resolver =
        colocated_document_vm_key_resolver(resolver, tokio::runtime::Handle::current());

    let crypto = Arc::new(NodeMlsFactory::new(
        operator.did.clone(),
        Arc::new(scp_clock::SystemClock),
    ));
    let clock = crypto.clock();
    Ok(Supervisor::with_providers_and_journal(
        crypto,
        transport,
        event_log,
        key_resolver,
        persistence,
        None,
        None,
        Some(clock),
        durable,
        // The operator's wrapping key lives in its own custody (spec 09 §9.16.1).
        single_custody_source(Arc::clone(&storage.custody)),
        scp_core::context::domain_handlers(),
    ))
}

/// The translator outlet's registration terms, operated by `operator_did`.
// Stub — see SCP-342: the runtime refuses a `RegisterOutlet` action until
// members verify the operator's signed body beside its Commit.
fn translator_registration(operator_did: &DID, registered_at: u64) -> OutletRegistrationTerms {
    OutletRegistrationTerms {
        outlet_id: OUTLET_ID.to_owned(),
        kind: OutletKind::Action,
        // The executor translates the text it is given and reads no context
        // content, so it declares no read area and no capability.
        reads_context: scp_core::context::outlets::ContextReadAreas::NONE,
        declared_capabilities: Vec::new(),
        name: "Translator".to_owned(),
        description: "Translates text between languages".to_owned(),
        schema: OutletSchema::new(
            serde_json::json!({
                "type": "object",
                "properties": {
                    "text": { "type": "string" },
                    "target_language": { "type": "string" }
                },
                "required": ["text", "target_language"]
            }),
            serde_json::json!({
                "type": "object",
                "properties": {
                    "translated": { "type": "string" },
                    "source_language": { "type": "string" }
                },
                "required": ["translated", "source_language"]
            }),
        ),
        // The operator chooses the artifact the hash covers (§5.4); this
        // template hashes the source of its executor.
        implementation_hash: Sha256::digest(TRANSLATOR_SOURCE).into(),
        test_vectors: vec![],
        operator_did: operator_did.clone(),
        cost: None,
        message_catalog: vec![],
        registered_at,
    }
}

/// How many epochs a context this binary creates keeps (spec 05 §5.16.2
/// item 11): the value spec 05's own `ContextParams` example uses.
const EPOCH_RETENTION: std::num::NonZeroU32 = std::num::NonZeroU32::MIN.saturating_add(7);

/// The current time in milliseconds since the Unix epoch.
fn now_ms() -> Result<u64, BridgeError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| BridgeError::Clock)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| BridgeError::Clock)
}

/// Creates a single-admin encrypted context on `transport_url` with
/// `ceiling`, routed by the operator's pseudonym for it (§9.10.4).
async fn create_context(
    supervisor: &Arc<Supervisor>,
    operator: &ScpIdentity,
    custody: &SqliteKeyCustody,
    transport_url: &str,
    ceiling: Vec<Capability>,
) -> Result<ContextHandle, BridgeError> {
    // The context identifier is 32 random bytes in lowercase hex, the form
    // every FFI bridge mints and the runtime decodes to its 32-byte digest
    // (ADR-056). ADR-071 derives the identifier from the genesis record
    // instead (`05-contexts.md` §5.16.6), which no code does yet.
    let context_id = hex::encode(rand::random::<[u8; 32]>());
    let pseudonym = custody
        .derive_pseudonym(&operator.identity_key, context_id.as_bytes())
        .await
        .map_err(BridgeError::Pseudonym)?;
    let params = ContextParams {
        mode: ContextMode::Encrypted,
        ceiling,
        // Spec 05 §5.13.3: at creation the admin is the creator.
        governance: GovernanceModelConfig::SingleAdmin {
            admin_did: DID(operator.did.clone()),
        },
        ceiling_policy: scp_core::context::params::CeilingPolicy::Immutable,
        promotion_policy: scp_core::context::params::PromotionPolicy::NoPromotion,
        roles: Vec::new(),
        outlets: Vec::new(),
        ttl: None,
        memory_scope: scp_core::context::params::MemoryScope::Ephemeral,
        template_id: None,
        economic_policy: None,
        metadata_visibility: scp_core::context::params::MetadataVisibilityPolicy::default(),
        projection_policy: None,
        max_chain_depth: None,
        max_nesting_depth: None,
        session_cap: None,
        counterparty_policy: scp_core::provenance::CounterpartyPolicy::default(),
        participation_requirements: Vec::new(),
        capability_requirements: scp_core::trust::CapabilityRequirements::default(),
        min_protocol_version: None,
        consequence_rules: Vec::new(),
        allow_automatic_access_revocation: false,
        stream_window_default: scp_core::context::params::default_stream_window_default(),
        stream_credit_stall_secs: scp_core::context::params::default_stream_credit_stall_secs(),
        stream_cancel_ack_secs: scp_core::context::params::default_stream_cancel_ack_secs(),
        stream_ucan_recheck_secs: scp_core::context::params::default_stream_ucan_recheck_secs(),
        max_concurrent_inbound_streams_per_invoker:
            scp_core::context::params::default_max_concurrent_inbound_streams_per_invoker(),
        max_concurrent_inbound_streams_per_origin_invoker:
            scp_core::context::params::default_max_concurrent_inbound_streams_per_origin_invoker(),
        max_concurrent_inbound_streams_per_outlet:
            scp_core::context::params::default_max_concurrent_inbound_streams_per_outlet(),
        pseudonym_rotation: None,
        outlet_registration_policy: scp_core::context::outlets::OutletRegistrationPolicy::empty(),
        extensions: Vec::new(),
        stream_seal_idle_secs: scp_core::context::params::default_stream_seal_idle_secs(),
        stream_max_duration_secs: scp_core::context::params::default_stream_max_duration_secs(),
        epoch_retention: EPOCH_RETENTION,
        // The creator draws the key (spec 05 §5.12.3).
        context_metadata_key: scp_core::context::params::ContextMetadataKey::random(),
        predecessor_root: None,
        // Not a node-list context (spec 05 §5.12.3.5).
        node_list: None,
        parents: Vec::new(),
    };
    supervisor
        .create_context(
            context_id,
            params,
            DID(operator.did.clone()),
            Some(*pseudonym.routing_id()),
            vec![transport_url.to_owned()],
        )
        .await
        .map_err(BridgeError::CreateContext)
}

/// Proposes `action` in `context` as the operator, the context's single
/// admin, and requires that it executed.
async fn govern(
    supervisor: &Arc<Supervisor>,
    context: &ContextHandle,
    operator: &DID,
    signer: &CommandSigner,
    name: &'static str,
    action: GovernanceAction,
) -> Result<(), BridgeError> {
    let input = ProposalInput::try_from(action).map_err(|error| BridgeError::Input {
        action: name,
        error,
    })?;
    let outcome = supervisor
        .propose_governance_action_checked(context.context_id(), operator, input, signer)
        .await
        .map_err(|error| BridgeError::Governance {
            action: name,
            error,
        })?;
    if outcome.execution_result.is_none() {
        return Err(BridgeError::NotExecuted { action: name });
    }
    Ok(())
}

/// What one run of the bridge did.
#[derive(Debug)]
struct Invocation {
    /// The time the registration sent to Context B names.
    registered_at: u64,
    /// The translator's output, as the committed saga carries it.
    output: serde_json::Value,
    /// The committed saga's identifier.
    saga_id: String,
    /// The length of the committed receipt Context B signed.
    receipt_len: usize,
    /// Context B's refusal of the invocation at [`REFUSED_CHAIN_DEPTH`].
    chain_depth_refusal: SagaError,
}

/// Invokes the translator from `caller` in `target` through the
/// cross-context outlet invocation saga (§6.2.4).
async fn invoke(
    supervisor: &Arc<Supervisor>,
    operator: &DID,
    signer: &CommandSigner,
    caller: &ContextHandle,
    target: &ContextHandle,
    chain_depth: u8,
    sent_at_ms: u64,
) -> Result<scp_core::context::supervisor::SagaOutput, SagaError> {
    let request = CrossContextOutletInvocationRequest {
        caller_context_id: context_id_to_bytes(caller.context_id()),
        target_context_id: context_id_to_bytes(target.context_id()),
        caller_did: operator.clone(),
        outlet_registration_id: OUTLET_ID.to_owned(),
        ucan_proof_id: None,
        input: serde_json::json!({
            "text": "Hello, world!",
            "target_language": "es"
        }),
        asserted_chain_depth: chain_depth,
        asserted_nonce: rand::random::<[u8; 16]>(),
        // Context B refuses a send time more than five minutes from its own
        // clock (§9.14).
        asserted_timestamp_ms: sent_at_ms,
    };
    // A failed handler crosses back as the fixed `SCP-OUTLET-6130`
    // `execution.handler-panic`: its own text stays on the target's side
    // (spec 05 §5.4.4 "Cross-context wrapping"), as in every bridge.
    let executor = |input: serde_json::Value| async move {
        translator::translate(&input).map_err(|_| {
            use scp_core::context::outlets::error_codes::{
                CODE_EXECUTION_FAULT, SLUG_EXECUTION_HANDLER_PANIC,
            };
            Box::new(
                scp_core::context::outlets::errors::OutletErrorSurface::from_code(
                    CODE_EXECUTION_FAULT,
                    SLUG_EXECUTION_HANDLER_PANIC,
                    None,
                ),
            )
        })
    };
    Box::pin(supervisor.start_cross_context_outlet_invocation_saga(
        request,
        SagaSigners {
            target: signer.clone(),
            caller: signer.clone(),
        },
        executor,
    ))
    .await
}

/// Runs steps 1 to 5 of the module documentation on `supervisor`.
async fn bridge(
    supervisor: &Arc<Supervisor>,
    operator: &ScpIdentity,
    transport_url: &str,
    custody: &Arc<SqliteKeyCustody>,
) -> Result<Invocation, BridgeError> {
    let operator_did = DID(operator.did.clone());
    supervisor.register_local_did(operator_did.clone()).await;
    let signer = CommandSigner::from_custody(
        CustodySigner::new(
            Arc::clone(custody),
            operator.active_signing_key,
            scp_crypto::SigAlg::Ed25519,
        )
        .await
        .map_err(BridgeError::Signer)?,
    );

    let caller = create_context(
        supervisor,
        operator,
        custody,
        transport_url,
        vec![
            Capability::GovernancePropose,
            Capability::OutletInterface,
            Capability::OutletCallAll,
            Capability::MessagesRead,
            Capability::MessagesWrite,
        ],
    )
    .await?;
    let target = create_context(
        supervisor,
        operator,
        custody,
        transport_url,
        vec![Capability::GovernancePropose, Capability::OutletRegister],
    )
    .await?;

    let registration = translator_registration(&operator_did, now_ms()?);
    let registered_at = registration.registered_at;
    govern(
        supervisor,
        &target,
        &operator_did,
        &signer,
        "registering the outlet in Context B",
        GovernanceAction::RegisterOutlet {
            registration: Box::new(registration),
        },
    )
    .await?;
    govern(
        supervisor,
        &caller,
        &operator_did,
        &signer,
        "establishing the interface from Context A to Context B",
        GovernanceAction::EstablishOutletInterface {
            interface: OutletInterface {
                source_context: caller.context_id().to_owned(),
                target_context: target.context_id().to_owned(),
                outlet_id: OUTLET_ID.to_owned(),
                rate_limit: None,
                inbound_rate_limit: None,
                per_caller_rate_limit: None,
                approved_by_source: true,
                approved_by_target: true,
                outbound_policy: None,
                inbound_policy: None,
            },
        },
    )
    .await?;

    let committed = invoke(
        supervisor,
        &operator_did,
        &signer,
        &caller,
        &target,
        0,
        now_ms()?,
    )
    .await
    .map_err(BridgeError::Saga)?;
    let output_bytes = committed.output.ok_or(BridgeError::MissingOutput)?;
    let output = serde_json::from_slice(&output_bytes).map_err(BridgeError::Output)?;
    let chain_depth_refusal = match invoke(
        supervisor,
        &operator_did,
        &signer,
        &caller,
        &target,
        REFUSED_CHAIN_DEPTH,
        now_ms()?,
    )
    .await
    {
        Ok(_) => return Err(BridgeError::ChainDepthAccepted),
        Err(refusal) => refusal,
    };
    Ok(Invocation {
        registered_at,
        output,
        saga_id: committed.saga_id.0,
        receipt_len: committed.receipt.map_or(0, |receipt| receipt.len()),
        chain_depth_refusal,
    })
}

/// Flushes every context snapshot, then drains the `Supervisor` (ADR-049
/// Decision 16) and closes the MLS store it writes through in the drain's
/// after-drain step, which runs only once every tracked task has exited. A
/// drain that misses `deadline` returns before anything is closed; one that
/// ends without returning never closes the store.
///
/// The flush comes first because it reports a snapshot write that did not
/// land as an error, where the actor's own write on exit only logs it.
///
/// # Errors
///
/// [`BridgeError::DrainTimedOut`] or [`BridgeError::DrainFailed`] when the
/// drain does not finish by `deadline`, then [`BridgeError::Flush`] when a
/// snapshot did not land, then [`BridgeError::Close`] when the store refuses
/// to close.
async fn teardown(
    supervisor: &Arc<Supervisor>,
    mls: &Arc<SqliteStorage>,
    deadline: tokio::time::Instant,
) -> Result<(), BridgeError> {
    let flushed = supervisor.flush_all_contexts().await;
    let store = Arc::clone(mls);
    let on_late = |late: Result<Result<(), PlatformError>, JoinFailure>| match late {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            eprintln!("error: after the late Supervisor drain, closing the MLS store: {e}");
        }
        Err(failure) => {
            eprintln!("error: the late Supervisor drain ended without returning ({failure:?})");
        }
    };
    match supervisor
        .drain_with_deadline(deadline, move || store.close(), on_late)
        .await
    {
        DrainWithDeadline::Finished(closed) => {
            flushed.map_err(BridgeError::Flush)?;
            closed.map_err(BridgeError::Close)
        }
        DrainWithDeadline::TimedOut => Err(BridgeError::DrainTimedOut),
        DrainWithDeadline::Failed(failure) => Err(BridgeError::DrainFailed(failure)),
    }
}

/// Runs the bridge as `operator`: builds the `Supervisor`, runs steps 1 to 5,
/// and tears the `Supervisor` down on every exit after it exists.
///
/// # Errors
///
/// The first step that failed. When the bridge and the teardown both fail, the
/// teardown's error is written to stderr and the bridge's is returned.
async fn run_bridge(
    operator: &ScpIdentity,
    transport_url: &str,
    storage: &BridgeStorage,
    did_cache: Arc<DidCache>,
) -> Result<Invocation, BridgeError> {
    let supervisor = build_supervisor(operator, transport_url, storage, did_cache).await?;
    let run = bridge(&supervisor, operator, transport_url, &storage.custody).await;
    let closed = teardown(
        &supervisor,
        &storage.mls,
        tokio::time::Instant::now() + SELF_HOST_DRAIN_DEADLINE,
    )
    .await;
    match (run, closed) {
        (Ok(invocation), Ok(())) => Ok(invocation),
        (Err(e), Ok(())) | (Ok(_), Err(e)) => Err(e),
        (Err(e), Err(teardown_error)) => {
            eprintln!("error: {teardown_error}");
            Err(e)
        }
    }
}

async fn run(fence: &ConnectionFence, config: &BridgeConfig) -> Result<Invocation, BridgeError> {
    let storage = open_storage(fence, config).await?;
    let operator = create_operator_identity(&storage.custody).map_err(BridgeError::Identity)?;
    let transport_url = config
        .transport_url
        .as_deref()
        .ok_or(BridgeError::TransportUrlMissing)?;
    run_bridge(
        &operator,
        transport_url,
        &storage,
        Arc::new(DidCache::new()),
    )
    .await
}

/// Runs the bridge through [`scp_sqlite_pools::run_executable`], which builds the
/// runtime and the `SQLCipher` connection fence, catches a panic, shuts the
/// runtime down, and fences before `main` returns, so no store connection is
/// still in use when `SQLCipher` tears down at exit (persistence spec §17.6,
/// Connections at Process Exit). No path calls `std::process::exit`.
fn main() -> ExitCode {
    scp_sqlite_pools::run_executable(|fence| async move {
        report(run(&fence, &BridgeConfig::from_env()).await)
    })
}

/// Prints the bridge's outcome and returns the process's exit code.
fn report(outcome: Result<Invocation, BridgeError>) -> ExitCode {
    match outcome {
        Ok(invocation) => {
            println!("Outlet registered at: {}", invocation.registered_at);
            println!("Committed saga: {}", invocation.saga_id);
            println!("Receipt: {} bytes", invocation.receipt_len);
            println!("Result: {}", invocation.output);
            println!(
                "Chain depth {REFUSED_CHAIN_DEPTH} refused: {}",
                invocation.chain_depth_refusal
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BridgeError;
    use super::{
        create_operator_identity, open_storage, run_bridge, translator_registration, BridgeConfig,
        BridgeStorage,
    };
    use scp_core::context::ContextError;
    use scp_identity::dht::ScpIdentity;
    use scp_identity::{DidCache, DidMethod, IdentityError, SequenceStore};
    use scp_node::self_host::{build_production_did_method, StorageSequenceStore};
    use scp_platform::testing::InMemoryPreRotationCustody;
    use scp_platform::Storage;
    use scp_sqlite_pools::ConnectionFence;
    use scp_transport::native::server::{RelayConfig, RelayServer, ShutdownHandle};
    use scp_transport::native::storage::BlobStorageBackend;
    use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    /// Starts a relay on a loopback port in this process and returns its URL.
    async fn start_relay() -> (ShutdownHandle, String) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind the relay listener");
        let port = listener.local_addr().expect("relay address").port();
        let url = format!("ws://127.0.0.1:{port}/scp/v1");
        let config = RelayConfig {
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(LiveRelayUrl::new(
                PushReservation::new(&url).expect("canonical relay URL"),
            ))
        };
        let (handle, _addr) = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()))
            .start_with_listener(listener)
            .await
            .expect("start the relay");
        (handle, url)
    }

    /// A bridge run's inputs: storage in a temporary directory, an operator a
    /// test-only pre-rotation custody creates there, the DID cache that holds
    /// the operator's document, and a relay in this process.
    struct Fixture {
        _dir: tempfile::TempDir,
        storage: BridgeStorage,
        operator: ScpIdentity,
        did_cache: Arc<DidCache>,
        relay: ShutdownHandle,
        url: String,
    }

    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = BridgeConfig {
            storage_path: dir.path().join("bridge"),
            transport_url: None,
        };
        let fence = ConnectionFence::new().expect("connection fence");
        let storage = open_storage(&fence, &config).await.expect("open storage");
        let sequences: Arc<dyn SequenceStore> =
            Arc::new(StorageSequenceStore::new(Arc::clone(&storage.mls)));
        let did_cache = Arc::new(DidCache::new());
        let did_method = build_production_did_method(
            Arc::clone(&storage.custody),
            Arc::clone(&did_cache),
            sequences,
            &[],
        )
        .expect("DID method");
        let (operator, document, _pre_rotation) = did_method
            .create(&*storage.custody, &InMemoryPreRotationCustody::new())
            .await
            .expect("create a test operator");
        // Governance verifies the operator's proposals against its document,
        // which identity creation would publish; this test publishes nowhere
        // and puts the document where resolution reads first.
        did_cache.insert(&operator.did, document, 1).await;
        let (relay, url) = start_relay().await;
        Fixture {
            _dir: dir,
            storage,
            operator,
            did_cache,
            relay,
            url,
        }
    }

    #[tokio::test]
    async fn operator_identity_creation_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = BridgeConfig {
            storage_path: dir.path().join("bridge"),
            transport_url: None,
        };
        let fence = ConnectionFence::new().expect("connection fence");
        let storage = open_storage(&fence, &config).await.expect("open storage");
        assert_eq!(
            create_operator_identity(&storage.custody).map(|_| ()),
            Err(IdentityError::NoIndependentSubstrate)
        );
    }

    #[test]
    fn the_registration_hashes_the_executor_source_and_names_the_operator() {
        let source = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/src/translator.rs"))
            .expect("read the executor source");
        let operator = scp_did::DID("did:dht:zbridgeoperatortest".to_owned());
        let registration = translator_registration(&operator, 1_700_000_000_000);
        let expected: [u8; 32] = Sha256::digest(&source).into();
        assert_eq!(registration.implementation_hash, expected);
        assert_eq!(
            registration.operator_did.to_string(),
            "did:dht:zbridgeoperatortest"
        );
        assert_eq!(registration.outlet_id, "outlet-translator");
    }

    /// The runtime refuses the `RegisterOutlet` action until SCP-342, so the
    /// bridge stops at step 2 with `OutletRegistrationUnavailable`, invokes
    /// nothing, and still tears down and closes its MLS store.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_bridge_stops_at_the_refused_outlet_registration_and_tears_down() {
        let f = fixture().await;
        let refusal = run_bridge(&f.operator, &f.url, &f.storage, Arc::clone(&f.did_cache))
            .await
            .expect_err("the runtime refuses the outlet registration");
        assert!(
            matches!(
                refusal,
                BridgeError::Governance {
                    action: "registering the outlet in Context B",
                    error: ContextError::OutletRegistrationUnavailable,
                }
            ),
            "expected the RegisterOutlet refusal, got: {refusal}"
        );
        assert!(
            f.storage.mls.retrieve("any key").await.is_err(),
            "the teardown closed the MLS store"
        );
        f.relay.shutdown();
    }
}
