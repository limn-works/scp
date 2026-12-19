//! Minimal SCP client in Rust, on production components only.
//!
//! The client opens its encrypted storage, obtains its participant identity,
//! builds a `Supervisor` over production providers, creates an encrypted
//! context hosted on one server, sends a message into it, and tears the
//! `Supervisor` down before it closes its storage.
//!
//! No build can create an identity today. Creation needs a pre-rotation
//! custody on a substrate that satisfies the independent-residence requirement
//! of `09-security-model.md` §9.7.4.1 item 3a, and none ships, so
//! [`create_identity`] fails closed with `IdentityError::NoIndependentSubstrate`,
//! `SCP-IDENT-1100` (`03-identity.md` §3.10.10), and the client exits 1 with
//! that error. [`run_session`] is the part that runs once an identity can be
//! created; it takes the identity as a parameter, and a test runs it against a
//! server started in the test process.
//!
//! Storage layout under `SCP_CLIENT_STORAGE_PATH`, the one `scp-node` uses
//! (`17-persistence-and-storage.md` §17.3, §17.6):
//! - `.key`: the SQLCipher key, unless `SCP_STORAGE_KEY` supplies it
//!   (`scp_node::self_host::resolve_storage_key`).
//! - `custody/`: the key custody that holds the identity's keys.
//! - `mls/`: MLS state, the saga journal, context snapshots and the event log.

// Links the one `#[global_allocator]`, which wipes every heap block before
// freeing it (09-security-model.md §9.15, freed heap memory).
use scp_alloc as _;

use std::fmt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use scp_core::context::actor::CommandSigner;
use scp_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use scp_core::context::persistence::ContextPersistence;
use scp_core::context::providers::MerkleEventLogProvider;
use scp_core::context::supervisor::{
    single_custody_source, DrainWithDeadline, DurableProviders, JoinFailure, MessageSigner,
    Supervisor,
};
use scp_core::context::{
    Capability, ContextCreationError, ContextError, ContextMode, ContextParams,
};
use scp_core::crypto::mls::provider::NodeMlsFactory;
use scp_core::store::context::{ProtocolRepositoryContextBridge, ProtocolRepositoryEventLogBridge};
use scp_core::store::ProtocolRepository;
use scp_identity::dht::ScpIdentity;
use scp_identity::relay_querier::RealMultiRelayQuerier;
use scp_identity::{DidCache, DualLayerResolver, IdentityError};
use scp_node::self_host::{
    build_pkarr_client, colocated_document_vm_key_resolver, open_sqlite, resolve_storage_key,
    validate_storage_path, HostSiteError, SELF_HOST_DRAIN_DEADLINE,
};
use scp_platform::sqlite::{SqliteKeyCustody, SqliteStorage};
use scp_platform::{CustodySigner, PlatformError};
use scp_transport::native::adapter::{CoverTraffic, NativeRelayAdapter};
use scp_transport::native::TransportRelayQuerier;
use scp_transport::profile::TransportProfile;
use scp_transport::provider::RelayTransportProvider;
use scp_transport::relay::connection::{RelayUrlSource, SourcedRelayUrl};
use scp_transport::TransportError;

/// The message the client sends into the context it creates.
const GREETING: &[u8] = b"Hello, SCP!";

/// The client's configuration, read from the environment.
struct ClientConfig {
    /// `SCP_CLIENT_STORAGE_PATH`, default `scp-client-data`.
    storage_path: PathBuf,
    /// `SCP_CLIENT_TRANSPORT_URL`: the URL of the server that hosts the
    /// context. Read only once an identity exists.
    transport_url: Option<String>,
}

impl ClientConfig {
    fn from_env() -> Self {
        Self {
            storage_path: std::env::var_os("SCP_CLIENT_STORAGE_PATH")
                .map_or_else(|| PathBuf::from("scp-client-data"), PathBuf::from),
            transport_url: std::env::var("SCP_CLIENT_TRANSPORT_URL").ok(),
        }
    }
}

/// Why the client stopped.
#[derive(Debug)]
enum ClientError {
    /// The storage directory, its key, or one of its databases failed.
    Storage(HostSiteError),
    /// The key custody failed to open.
    Custody(PlatformError),
    /// No identity could be obtained.
    Identity(IdentityError),
    /// An identity exists and `SCP_CLIENT_TRANSPORT_URL` is unset.
    TransportUrlMissing,
    /// The connection to the server failed or the URL was refused.
    Transport(TransportError),
    /// The DHT client for DID resolution could not be built.
    DhtClient(HostSiteError),
    /// The `#active` key cannot sign.
    Signer(PlatformError),
    /// The context could not be created.
    CreateContext(ContextCreationError),
    /// The message could not be sent.
    SendMessage(ContextError),
    /// A context snapshot did not reach storage during teardown.
    Flush(ContextError),
    /// The `Supervisor` drain missed its deadline; the stores stay open.
    DrainTimedOut,
    /// The `Supervisor` drain task panicked or was cancelled; the stores stay
    /// open.
    DrainFailed(JoinFailure),
    /// The MLS store refused to close.
    Close(PlatformError),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "storage: {e}"),
            Self::Custody(e) => write!(f, "key custody: {e}"),
            Self::Identity(e) => write!(f, "{}: {e}", e.code()),
            Self::TransportUrlMissing => write!(
                f,
                "SCP_CLIENT_TRANSPORT_URL is unset; set it to the wss:// URL of the server \
                 that hosts the context"
            ),
            Self::Transport(e) => write!(f, "connecting to the server: {e}"),
            Self::DhtClient(e) => write!(f, "DHT client: {e}"),
            Self::Signer(e) => write!(f, "the #active key cannot sign: {e}"),
            Self::CreateContext(e) => write!(f, "creating the context: {e}"),
            Self::SendMessage(e) => write!(f, "sending the message: {e}"),
            Self::Flush(e) => write!(f, "flushing context snapshots: {e}"),
            Self::DrainTimedOut => write!(
                f,
                "the Supervisor drain missed its {}-second deadline; storage was left open",
                SELF_HOST_DRAIN_DEADLINE.as_secs()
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

impl std::error::Error for ClientError {}

/// The client's storage: the key custody, and the MLS store with the one
/// repository every durable provider reads through.
struct ClientStorage {
    custody: Arc<SqliteKeyCustody>,
    mls: Arc<SqliteStorage>,
    repository: Arc<ProtocolRepository<Arc<SqliteStorage>>>,
}

/// Creates the storage directory, resolves its key once, and opens the key
/// custody and the MLS store.
async fn open_storage(config: &ClientConfig) -> Result<ClientStorage, ClientError> {
    validate_storage_path(&config.storage_path)
        .await
        .map_err(ClientError::Storage)?;
    let key = resolve_storage_key(&config.storage_path)
        .await
        .map_err(ClientError::Storage)?;
    let custody_store = open_sqlite(&config.storage_path.join("custody"), &key)
        .await
        .map_err(ClientError::Storage)?;
    let custody = SqliteKeyCustody::new(custody_store)
        .await
        .map_err(ClientError::Custody)?;
    // MLS state, the saga journal, context snapshots and the event log share
    // one SQLCipher store, so a restart replays them together (§17.6, §17.16).
    let mls = Arc::new(
        open_sqlite(&config.storage_path.join("mls"), &key)
            .await
            .map_err(ClientError::Storage)?,
    );
    let repository = Arc::new(ProtocolRepository::new(Arc::clone(&mls)));
    Ok(ClientStorage {
        custody: Arc::new(custody),
        mls,
        repository,
    })
}

/// Creates the participant identity whose keys `custody` holds.
///
/// No production path exists: creation needs a pre-rotation custody on a
/// substrate independent of `custody` (`09-security-model.md` §9.7.4.1 item
/// 3a), and none ships, so this fails closed.
///
/// # Errors
///
/// [`IdentityError::NoIndependentSubstrate`] (`SCP-IDENT-1100`) on every
/// build.
fn create_identity(_custody: &SqliteKeyCustody) -> Result<ScpIdentity, IdentityError> {
    // Stub — see SCP-311
    Err(IdentityError::NoIndependentSubstrate)
}

/// Connects to `url` as an operator-supplied URL, which must be `wss://`, or
/// `ws://` to a loopback host (`10-infrastructure-and-self-hosting.md` §10.12.6).
async fn connect(url: &str, cover: CoverTraffic) -> Result<NativeRelayAdapter, ClientError> {
    let sourced = SourcedRelayUrl {
        url: url.to_owned(),
        source: RelayUrlSource::Explicit,
    };
    let profile = TransportProfile::platform_default();
    NativeRelayAdapter::connect_sourced(&sourced, Some(&profile), cover)
        .await
        .map_err(ClientError::Transport)
}

/// Builds the production `Supervisor` for `identity` over `storage`.
async fn build_supervisor(
    identity: &ScpIdentity,
    transport_url: &str,
    storage: &ClientStorage,
) -> Result<Arc<Supervisor>, ClientError> {
    let durable = DurableProviders::from_handle(Arc::clone(&storage.mls));
    let persistence: Box<dyn ContextPersistence> = Box::new(ProtocolRepositoryContextBridge::new(
        Arc::clone(&storage.repository),
    ));
    let event_log: Box<dyn ContextEventLogProvider> =
        Box::new(MerkleEventLogProvider::with_persistence(Arc::new(
            ProtocolRepositoryEventLogBridge::new(Arc::clone(&storage.repository)),
        )));

    // One connection carries the context; a second, which publishes nothing,
    // answers DID-record queries for governance key resolution (§3.10.4).
    let transport: Box<dyn ContextTransportProvider> = Box::new(RelayTransportProvider::new(
        connect(transport_url, CoverTraffic::FromProfile).await?,
    ));
    let querier = Arc::new(TransportRelayQuerier::new());
    querier.bind(
        transport_url,
        Arc::new(connect(transport_url, CoverTraffic::Off).await?),
    );
    let resolver = Arc::new(DualLayerResolver::without_healing(
        Arc::new(RealMultiRelayQuerier::new(querier)),
        build_pkarr_client(&[]).map_err(ClientError::DhtClient)?,
        Arc::new(DidCache::new()),
        vec![transport_url.to_owned()],
    ));
    let key_resolver =
        colocated_document_vm_key_resolver(resolver, tokio::runtime::Handle::current());

    let crypto = Arc::new(NodeMlsFactory::new(
        identity.did.clone(),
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
        // The identity's wrapping key lives in its own custody (spec 09 §9.16.1).
        single_custody_source(Arc::clone(&storage.custody)),
        scp_core::context::domain_handlers(),
    ))
}

/// Creates an encrypted context hosted on `transport_url` and sends
/// [`GREETING`] into it, returning the context's identifier.
async fn converse(
    supervisor: &Arc<Supervisor>,
    identity: &ScpIdentity,
    transport_url: &str,
    custody: &Arc<SqliteKeyCustody>,
) -> Result<String, ClientError> {
    let did = scp_did::DID(identity.did.clone());
    supervisor.register_local_did(did.clone()).await;
    let params = ContextParams {
        mode: ContextMode::Encrypted,
        ceiling: vec![
            Capability::MessagesRead,
            Capability::MessagesWrite,
            Capability::RoleAssign,
            Capability::MemberInvite,
            Capability::MemberRemove,
        ],
        ..ContextParams::default()
    };
    let handle = supervisor
        .create_context(
            hex::encode(rand::random::<[u8; 16]>()),
            params,
            did.clone(),
            None,
            vec![transport_url.to_owned()],
        )
        .await
        .map_err(ClientError::CreateContext)?;

    let signer = CommandSigner::from_custody(
        CustodySigner::new(
            Arc::clone(custody),
            identity.active_signing_key,
            scp_crypto::SigAlg::Ed25519,
        )
        .await
        .map_err(ClientError::Signer)?,
    );
    supervisor
        .send_message(
            &handle,
            &did,
            GREETING,
            MessageSigner::Active(&signer),
            None,
            None,
        )
        .await
        .map_err(ClientError::SendMessage)?;
    Ok(handle.context_id().to_owned())
}

/// Flushes every context snapshot, drains the `Supervisor` (ADR-049 Decision
/// 16), and only then closes the MLS store it writes through. A drain that
/// misses its deadline or ends without returning leaves the store open, since
/// a task may still write to it.
///
/// # Errors
///
/// [`ClientError::DrainTimedOut`] or [`ClientError::DrainFailed`] when the
/// drain does not finish, [`ClientError::Flush`] when a snapshot did not land,
/// and [`ClientError::Close`] when the store refuses to close.
async fn teardown(supervisor: &Arc<Supervisor>, mls: &SqliteStorage) -> Result<(), ClientError> {
    let flushed = supervisor.flush_all_contexts().await;
    let deadline = tokio::time::Instant::now() + SELF_HOST_DRAIN_DEADLINE;
    let on_late = |late: Result<(), JoinFailure>| {
        if let Err(failure) = late {
            eprintln!("error: the late Supervisor drain ended without returning ({failure:?})");
        }
    };
    match supervisor
        .drain_with_deadline(deadline, || (), on_late)
        .await
    {
        DrainWithDeadline::Finished(()) => {}
        DrainWithDeadline::TimedOut => return Err(ClientError::DrainTimedOut),
        DrainWithDeadline::Failed(failure) => return Err(ClientError::DrainFailed(failure)),
    }
    mls.close().map_err(ClientError::Close)?;
    flushed.map_err(ClientError::Flush)
}

/// Runs the client's session as `identity`: builds the `Supervisor`, creates
/// a context on `transport_url`, sends [`GREETING`], and tears the
/// `Supervisor` down on every exit after it exists. Returns the context's
/// identifier.
///
/// # Errors
///
/// The first step that failed. When the session and the teardown both fail,
/// the teardown's error is written to stderr and the session's is returned.
async fn run_session(
    identity: &ScpIdentity,
    transport_url: &str,
    storage: &ClientStorage,
) -> Result<String, ClientError> {
    let supervisor = build_supervisor(identity, transport_url, storage).await?;
    let session = converse(&supervisor, identity, transport_url, &storage.custody).await;
    let closed = teardown(&supervisor, &storage.mls).await;
    match (session, closed) {
        (Ok(context_id), Ok(())) => Ok(context_id),
        (Err(e), Ok(())) | (Ok(_), Err(e)) => Err(e),
        (Err(e), Err(teardown_error)) => {
            eprintln!("error: {teardown_error}");
            Err(e)
        }
    }
}

async fn run(config: &ClientConfig) -> Result<(), ClientError> {
    let storage = open_storage(config).await?;
    let identity = create_identity(&storage.custody).map_err(ClientError::Identity)?;
    println!("Identity: {}", identity.did);
    let transport_url = config
        .transport_url
        .as_deref()
        .ok_or(ClientError::TransportUrlMissing)?;
    let context_id = run_session(&identity, transport_url, &storage).await?;
    println!("Created context {context_id} and sent the message.");
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let config = ClientConfig::from_env();
    match run(&config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_supervisor, converse, create_identity, open_storage, run_session, teardown,
        ClientConfig, ClientStorage,
    };
    use scp_identity::{DidCache, DidMethod, IdentityError, SequenceStore};
    use scp_node::self_host::{build_production_did_method, StorageSequenceStore};
    use scp_platform::testing::InMemoryPreRotationCustody;
    use scp_platform::Storage;
    use scp_transport::native::server::{RelayConfig, RelayServer};
    use scp_transport::native::storage::BlobStorageBackend;
    use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation};
    use std::sync::Arc;

    /// Starts a relay on a loopback port in this process and returns its URL.
    async fn start_relay() -> (scp_transport::native::server::ShutdownHandle, String) {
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

    #[tokio::test]
    async fn identity_creation_fails_closed_with_no_independent_substrate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = ClientConfig {
            storage_path: dir.path().join("client"),
            transport_url: None,
        };
        let storage = open_storage(&config).await.expect("open storage");
        assert_eq!(
            create_identity(&storage.custody).map(|_| ()),
            Err(IdentityError::NoIndependentSubstrate)
        );
    }

    /// A session's inputs: storage in a temporary directory, an identity a
    /// test-only pre-rotation custody creates there, and a relay in this
    /// process.
    struct Fixture {
        _dir: tempfile::TempDir,
        storage: ClientStorage,
        identity: scp_identity::dht::ScpIdentity,
        relay: scp_transport::native::server::ShutdownHandle,
        url: String,
    }

    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = ClientConfig {
            storage_path: dir.path().join("client"),
            transport_url: None,
        };
        let storage = open_storage(&config).await.expect("open storage");
        let sequences: Arc<dyn SequenceStore> =
            Arc::new(StorageSequenceStore::new(Arc::clone(&storage.mls)));
        let did_method = build_production_did_method(
            Arc::clone(&storage.custody),
            Arc::new(DidCache::new()),
            sequences,
            &[],
        )
        .expect("DID method");
        let (identity, _document, _pre_rotation) = did_method
            .create(&*storage.custody, &InMemoryPreRotationCustody::new())
            .await
            .expect("create a test identity");
        let (relay, url) = start_relay().await;
        Fixture {
            _dir: dir,
            storage,
            identity,
            relay,
            url,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_session_creates_a_context_sends_and_closes_its_store() {
        let f = fixture().await;
        let context_id = run_session(&f.identity, &f.url, &f.storage)
            .await
            .expect("the session runs");
        assert_eq!(context_id.len(), 32, "{context_id}");
        assert!(
            f.storage.mls.retrieve("any key").await.is_err(),
            "the session's teardown closed the MLS store"
        );
        f.relay.shutdown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_teardown_drains_the_supervisor_before_closing_the_store() {
        let f = fixture().await;
        let supervisor = build_supervisor(&f.identity, &f.url, &f.storage)
            .await
            .expect("supervisor");
        converse(&supervisor, &f.identity, &f.url, &f.storage.custody)
            .await
            .expect("converse");
        assert!(supervisor.has_known_contexts());
        teardown(&supervisor, &f.storage.mls)
            .await
            .expect("teardown");
        assert!(
            !supervisor.has_known_contexts(),
            "the drain shut every context down"
        );
        assert!(
            f.storage.mls.retrieve("any key").await.is_err(),
            "the teardown closed the MLS store"
        );
        f.relay.shutdown();
    }
}
