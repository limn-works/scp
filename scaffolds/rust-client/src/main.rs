//! Minimal SCP client in Rust, on production components only.
//!
//! The client opens its encrypted storage, loads the identity stored there,
//! builds a `Supervisor` over production providers, creates an encrypted
//! context hosted on one server, and sends a message into it.
//!
//! No build can create an identity today. Creation needs a substrate that
//! satisfies the independent-residence requirement of `09-security-model.md`
//! §9.7.4.1 item 3a, and none ships, so every production creation path fails
//! closed with `IdentityError::NoIndependentSubstrate`, `SCP-IDENT-1100`
//! (`03-identity.md` §3.10.10). This client therefore exits 1 with that error
//! on a storage directory that holds no identity, which is every directory
//! today. The steps after the load are the ones it runs once an identity can
//! be created and stored.
//!
//! Storage layout under `SCP_CLIENT_STORAGE_PATH`, the one `scp-node` uses
//! (`17-persistence-and-storage.md` §17.3, §17.6):
//! - `.key`: the SQLCipher key, from `scp_node::self_host::resolve_storage_key_file`.
//! - the root database: the `scp/identity` record, a `StoredValue` of the
//!   identity's key handles and its DID document (§17.3, §17.5).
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
    single_custody_source, DurableProviders, MessageSigner, Supervisor,
};
use scp_core::context::{
    Capability, ContextCreationError, ContextError, ContextMode, ContextParams,
};
use scp_core::crypto::mls::provider::NodeMlsFactory;
use scp_core::store::context::{ProtocolRepositoryContextBridge, ProtocolRepositoryEventLogBridge};
use scp_core::store::ProtocolRepository;
use scp_did::DidDocument;
use scp_identity::dht::{did_from_ed25519_public_key, ScpIdentity};
use scp_identity::relay_querier::RealMultiRelayQuerier;
use scp_identity::{DidCache, DualLayerResolver, IdentityError};
use scp_node::self_host::{
    build_pkarr_client, colocated_document_vm_key_resolver, open_sqlite, resolve_storage_key_file,
    validate_storage_path, HostSiteError,
};
use scp_platform::sqlite::{SqliteKeyCustody, SqliteStorage};
use scp_platform::store_value::{from_stored_value_bytes, StoreValueError};
use scp_platform::{CustodySigner, KeyCustody, KeyHandle, PlatformError, Storage};
use scp_transport::native::adapter::{CoverTraffic, NativeRelayAdapter};
use scp_transport::native::TransportRelayQuerier;
use scp_transport::profile::TransportProfile;
use scp_transport::provider::RelayTransportProvider;
use scp_transport::relay::connection::{RelayUrlSource, SourcedRelayUrl};
use scp_transport::TransportError;

/// The §17.3 key of the stored identity record.
const IDENTITY_STORAGE_KEY: &str = "scp/identity";

/// The message the client sends into the context it creates.
const GREETING: &[u8] = b"Hello, SCP!";

/// The client's configuration, read from the environment.
struct ClientConfig {
    /// `SCP_CLIENT_STORAGE_PATH`, default `scp-client-data`.
    storage_path: PathBuf,
    /// `SCP_CLIENT_TRANSPORT_URL`: the URL of the server that hosts
    /// the context. Required only once an identity loads.
    transport_url: Option<String>,
}

impl ClientConfig {
    fn from_env() -> Self {
        Self {
            storage_path: std::env::var_os("SCP_CLIENT_STORAGE_PATH")
                .map_or_else(|| PathBuf::from("scp-client-data"), PathBuf::from),
            transport_url: std::env::var("SCP_CLIENT_TRANSPORT_URL")
                .ok()
                .filter(|url| !url.is_empty()),
        }
    }
}

/// The record `scp-node` writes under [`IDENTITY_STORAGE_KEY`] (spec §17.3):
/// the identity's key handles and its DID document.
#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedIdentity {
    identity: ScpIdentity,
    document: DidDocument,
}

/// A verification method of the DID document that a custody key must match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeySlot {
    Identity,
    Active,
    Agent,
}

impl KeySlot {
    const fn fragment(self) -> &'static str {
        match self {
            Self::Identity => "#0",
            Self::Active => "#active",
            Self::Agent => "#agent",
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
    /// The identity record could not be read from storage.
    IdentityRead(PlatformError),
    /// Storage holds no identity, and creating one fails closed.
    NoIdentity(IdentityError),
    /// The identity record does not decode.
    IdentityRecord(StoreValueError),
    /// A key the record names is not in custody.
    KeyNotInCustody {
        slot: KeySlot,
        source: PlatformError,
    },
    /// The `#0` key in custody is not a 32-byte Ed25519 key.
    IdentityKeyLength(usize),
    /// The stored DID does not derive from the `#0` key in custody.
    DidMismatch { stored: String, derived: String },
    /// The stored DID document names another DID than the stored identity.
    DocumentMismatch { stored: String, document: String },
    /// The DID document has no verification method for a key the record names.
    VerificationMethodMissing(KeySlot),
    /// A verification method does not carry the key custody holds.
    VerificationMethodMismatch(KeySlot),
    /// An identity loaded and `SCP_CLIENT_TRANSPORT_URL` is unset.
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
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "storage: {e}"),
            Self::Custody(e) => write!(f, "key custody: {e}"),
            Self::IdentityRead(e) => write!(f, "reading {IDENTITY_STORAGE_KEY}: {e}"),
            Self::NoIdentity(e) => write!(
                f,
                "{}: {e}. This storage directory holds no identity, and creating one is the \
                 step that fails closed (03-identity.md 3.10.10)",
                e.code()
            ),
            Self::IdentityRecord(e) => write!(f, "the {IDENTITY_STORAGE_KEY} record: {e}"),
            Self::KeyNotInCustody { slot, source } => write!(
                f,
                "the {} key the identity record names is not in custody: {source}",
                slot.fragment()
            ),
            Self::IdentityKeyLength(len) => {
                write!(
                    f,
                    "the #0 key in custody is {len} bytes, not a 32-byte Ed25519 key"
                )
            }
            Self::DidMismatch { stored, derived } => write!(
                f,
                "the stored DID {stored} does not derive from the #0 key in custody, which \
                 derives {derived}"
            ),
            Self::DocumentMismatch { stored, document } => write!(
                f,
                "the stored DID document names {document}, not the stored DID {stored}"
            ),
            Self::VerificationMethodMissing(slot) => write!(
                f,
                "the stored DID document has no {} verification method",
                slot.fragment()
            ),
            Self::VerificationMethodMismatch(slot) => write!(
                f,
                "the stored DID document's {} verification method does not carry the key in \
                 custody",
                slot.fragment()
            ),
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
        }
    }
}

impl std::error::Error for ClientError {}

/// The client's storage: the root database, which holds the identity record,
/// and the key custody beside it.
struct ClientStorage {
    root: SqliteStorage,
    custody: Arc<SqliteKeyCustody>,
}

/// Creates the storage directory, resolves its key, and opens the root
/// database and the key custody.
async fn open_storage(config: &ClientConfig) -> Result<ClientStorage, ClientError> {
    validate_storage_path(&config.storage_path)
        .await
        .map_err(ClientError::Storage)?;
    let key = resolve_storage_key_file(&config.storage_path)
        .await
        .map_err(ClientError::Storage)?;
    let root = open_sqlite(&config.storage_path, &key)
        .await
        .map_err(ClientError::Storage)?;
    let custody_storage = open_sqlite(&config.storage_path.join("custody"), &key)
        .await
        .map_err(ClientError::Storage)?;
    let custody = SqliteKeyCustody::new(custody_storage)
        .await
        .map_err(ClientError::Custody)?;
    Ok(ClientStorage {
        root,
        custody: Arc::new(custody),
    })
}

/// Loads the identity stored under [`IDENTITY_STORAGE_KEY`] and checks it
/// against `custody`: every key the record names is in custody, the DID
/// derives from `#0`, and each verification method carries its custody key.
///
/// # Errors
///
/// [`ClientError::NoIdentity`] carrying
/// [`IdentityError::NoIndependentSubstrate`] when storage holds no record,
/// because the only way to get one is to create it, which fails closed on
/// every build. The other variants name the check that failed.
async fn load_identity<S: Storage, K: KeyCustody>(
    storage: &S,
    custody: &K,
) -> Result<PersistedIdentity, ClientError> {
    let bytes = storage
        .retrieve(IDENTITY_STORAGE_KEY)
        .await
        .map_err(ClientError::IdentityRead)?
        .ok_or(ClientError::NoIdentity(
            IdentityError::NoIndependentSubstrate,
        ))?;
    let persisted: PersistedIdentity =
        from_stored_value_bytes(&bytes).map_err(ClientError::IdentityRecord)?;
    let identity = &persisted.identity;
    if persisted.document.id != identity.did {
        return Err(ClientError::DocumentMismatch {
            stored: identity.did.clone(),
            document: persisted.document.id.clone(),
        });
    }

    let identity_key =
        custody_public_key(custody, KeySlot::Identity, &identity.identity_key).await?;
    let identity_key_bytes: [u8; 32] = identity_key
        .as_slice()
        .try_into()
        .map_err(|_| ClientError::IdentityKeyLength(identity_key.len()))?;
    let derived = did_from_ed25519_public_key(&identity_key_bytes);
    if derived != identity.did {
        return Err(ClientError::DidMismatch {
            stored: identity.did.clone(),
            derived,
        });
    }
    check_verification_method(&persisted.document, KeySlot::Identity, &identity_key)?;

    let active_key =
        custody_public_key(custody, KeySlot::Active, &identity.active_signing_key).await?;
    check_verification_method(&persisted.document, KeySlot::Active, &active_key)?;

    if let Some(agent_handle) = &identity.agent_signing_key {
        let agent_key = custody_public_key(custody, KeySlot::Agent, agent_handle).await?;
        check_verification_method(&persisted.document, KeySlot::Agent, &agent_key)?;
    }
    Ok(persisted)
}

async fn custody_public_key<K: KeyCustody>(
    custody: &K,
    slot: KeySlot,
    handle: &KeyHandle,
) -> Result<Vec<u8>, ClientError> {
    custody
        .public_key(handle)
        .await
        .map(scp_platform::PublicKey::into_bytes)
        .map_err(|source| ClientError::KeyNotInCustody { slot, source })
}

/// Refuses a document whose `slot` verification method is absent or carries
/// another key than `public_key`.
fn check_verification_method(
    document: &DidDocument,
    slot: KeySlot,
    public_key: &[u8],
) -> Result<(), ClientError> {
    let method = document
        .verification_method
        .iter()
        .find(|method| method.id.ends_with(slot.fragment()))
        .ok_or(ClientError::VerificationMethodMissing(slot))?;
    let expected = format!("z{}", bs58::encode(public_key).into_string());
    if method.public_key_multibase == expected {
        Ok(())
    } else {
        Err(ClientError::VerificationMethodMismatch(slot))
    }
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

/// Builds the production `Supervisor` for `identity`, creates an encrypted
/// context hosted on `transport_url`, and sends [`GREETING`] into it.
async fn run_session(
    config: &ClientConfig,
    storage: ClientStorage,
    persisted: PersistedIdentity,
) -> Result<(), ClientError> {
    let transport_url = config
        .transport_url
        .as_deref()
        .ok_or(ClientError::TransportUrlMissing)?;
    let did = scp_did::DID(persisted.identity.did.clone());

    // MLS state, the saga journal, context snapshots and the event log share
    // one SQLCipher store, so a restart replays them together (§17.6, §17.16).
    let key = resolve_storage_key_file(&config.storage_path)
        .await
        .map_err(ClientError::Storage)?;
    let mls_store = Arc::new(
        open_sqlite(&config.storage_path.join("mls"), &key)
            .await
            .map_err(ClientError::Storage)?,
    );
    let durable = DurableProviders::from_handle(Arc::clone(&mls_store));
    let persistence: Box<dyn ContextPersistence> = Box::new(ProtocolRepositoryContextBridge::new(
        Arc::new(ProtocolRepository::new(Arc::clone(&mls_store))),
    ));
    let event_log: Box<dyn ContextEventLogProvider> = Box::new(
        MerkleEventLogProvider::with_persistence(Arc::new(ProtocolRepositoryEventLogBridge::new(
            Arc::new(ProtocolRepository::new(Arc::clone(&mls_store))),
        ))),
    );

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
        persisted.identity.did.clone(),
        Arc::new(scp_clock::SystemClock),
    ));
    let clock = crypto.clock();
    let supervisor = Supervisor::with_providers_and_journal(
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
    );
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
    let context_id = hex::encode(rand::random::<[u8; 16]>());
    let handle = supervisor
        .create_context(
            context_id,
            params,
            did.clone(),
            None,
            vec![transport_url.to_owned()],
        )
        .await
        .map_err(ClientError::CreateContext)?;
    println!("Created context: {}", handle.context_id());

    let signer = CommandSigner::from_custody(
        CustodySigner::new(
            Arc::clone(&storage.custody),
            persisted.identity.active_signing_key,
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
    println!("Message sent.");
    drop(storage.root);
    Ok(())
}

async fn run(config: &ClientConfig) -> Result<(), ClientError> {
    let storage = open_storage(config).await?;
    let persisted = load_identity(&storage.root, &*storage.custody).await?;
    println!("Loaded identity: {}", persisted.identity.did);
    run_session(config, storage, persisted).await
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
    use super::*;
    use scp_did::VerificationMethod;
    use scp_platform::store_value::to_stored_value_bytes;

    /// Opens the client's storage in a new directory.
    async fn storage(dir: &tempfile::TempDir) -> ClientStorage {
        let config = ClientConfig {
            storage_path: dir.path().to_path_buf(),
            transport_url: None,
        };
        match open_storage(&config).await {
            Ok(storage) => storage,
            Err(error) => panic!("opening storage: {error}"),
        }
    }

    fn method(did: &str, fragment: &str, key: &[u8]) -> VerificationMethod {
        VerificationMethod {
            id: format!("{did}{fragment}"),
            method_type: "Multikey".to_owned(),
            controller: did.to_owned(),
            public_key_multibase: format!("z{}", bs58::encode(key).into_string()),
        }
    }

    /// Mints `#0` and `#active` in `custody` and returns the record that names
    /// them, with a document that carries both keys.
    async fn record(custody: &SqliteKeyCustody) -> PersistedIdentity {
        let generated = (
            custody.generate_identity_keypair().await,
            custody
                .generate_keypair(scp_platform::KeyType::Ed25519)
                .await,
        );
        let (Ok(identity_key), Ok(active_signing_key)) = generated else {
            panic!("generating keys: {generated:?}");
        };
        let keys = (
            custody.public_key(&identity_key).await,
            custody.public_key(&active_signing_key).await,
        );
        let (Ok(identity_public), Ok(active_public)) = keys else {
            panic!("reading public keys: {keys:?}");
        };
        let Ok(identity_bytes) = <[u8; 32]>::try_from(identity_public.as_bytes()) else {
            panic!("the #0 key is not 32 bytes");
        };
        let did = did_from_ed25519_public_key(&identity_bytes);
        PersistedIdentity {
            identity: ScpIdentity {
                identity_key,
                active_signing_key,
                agent_signing_key: None,
                pre_rotation_commitment: [0; 32],
                did: did.clone(),
            },
            document: DidDocument {
                context: Vec::new(),
                id: did.clone(),
                verification_method: vec![
                    method(&did, "#0", identity_public.as_bytes()),
                    method(&did, "#active", active_public.as_bytes()),
                ],
                authentication: Vec::new(),
                assertion_method: Vec::new(),
                also_known_as: Vec::new(),
                service: Vec::new(),
            },
        }
    }

    async fn store(storage: &ClientStorage, persisted: &PersistedIdentity) {
        let bytes = match to_stored_value_bytes(persisted) {
            Ok(bytes) => bytes,
            Err(error) => panic!("encoding the record: {error}"),
        };
        if let Err(error) = storage.root.store(IDENTITY_STORAGE_KEY, &bytes).await {
            panic!("storing the record: {error}");
        }
    }

    async fn load(storage: &ClientStorage) -> Result<PersistedIdentity, ClientError> {
        load_identity(&storage.root, &*storage.custody).await
    }

    fn tempdir() -> tempfile::TempDir {
        match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(error) => panic!("creating a temporary directory: {error}"),
        }
    }

    #[tokio::test]
    async fn storage_without_an_identity_fails_with_no_independent_substrate() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let error = load(&storage).await.err();
        assert!(
            matches!(
                error,
                Some(ClientError::NoIdentity(
                    IdentityError::NoIndependentSubstrate
                ))
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_record_whose_keys_custody_holds_loads() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let persisted = record(&storage.custody).await;
        store(&storage, &persisted).await;
        match load(&storage).await {
            Ok(loaded) => assert_eq!(loaded.identity.did, persisted.identity.did),
            Err(error) => panic!("loading: {error}"),
        }
    }

    #[tokio::test]
    async fn an_undecodable_record_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        if let Err(error) = storage
            .root
            .store(IDENTITY_STORAGE_KEY, b"not a record")
            .await
        {
            panic!("storing: {error}");
        }
        let error = load(&storage).await.err();
        assert!(
            matches!(
                error,
                Some(ClientError::IdentityRecord(
                    StoreValueError::DeserializationFailed(_)
                ))
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_key_custody_does_not_hold_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let persisted = record(&storage.custody).await;
        if let Err(error) = storage
            .custody
            .destroy_key(&persisted.identity.active_signing_key)
            .await
        {
            panic!("destroying #active: {error}");
        }
        store(&storage, &persisted).await;
        let error = load(&storage).await.err();
        assert!(
            matches!(
                error,
                Some(ClientError::KeyNotInCustody {
                    slot: KeySlot::Active,
                    ..
                })
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_did_the_identity_key_does_not_derive_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let mut persisted = record(&storage.custody).await;
        let other = record(&storage.custody).await;
        persisted.identity.did = other.identity.did.clone();
        persisted.document.id = other.identity.did;
        store(&storage, &persisted).await;
        let error = load(&storage).await.err();
        assert!(
            matches!(error, Some(ClientError::DidMismatch { .. })),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_document_for_another_did_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let mut persisted = record(&storage.custody).await;
        persisted.document.id = "did:dht:another".to_owned();
        store(&storage, &persisted).await;
        let error = load(&storage).await.err();
        assert!(
            matches!(error, Some(ClientError::DocumentMismatch { .. })),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_document_without_the_active_method_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let mut persisted = record(&storage.custody).await;
        persisted
            .document
            .verification_method
            .retain(|method| !method.id.ends_with("#active"));
        store(&storage, &persisted).await;
        let error = load(&storage).await.err();
        assert!(
            matches!(
                error,
                Some(ClientError::VerificationMethodMissing(KeySlot::Active))
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_method_carrying_another_key_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let mut persisted = record(&storage.custody).await;
        let other = record(&storage.custody).await;
        persisted.document.verification_method[1] = other.document.verification_method[1].clone();
        store(&storage, &persisted).await;
        let error = load(&storage).await.err();
        assert!(
            matches!(
                error,
                Some(ClientError::VerificationMethodMismatch(KeySlot::Active))
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_loaded_identity_without_a_transport_url_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let persisted = record(&storage.custody).await;
        let config = ClientConfig {
            storage_path: dir.path().to_path_buf(),
            transport_url: None,
        };
        let error = run_session(&config, storage, persisted).await.err();
        assert!(
            matches!(error, Some(ClientError::TransportUrlMissing)),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_plaintext_url_to_another_host_is_refused() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let persisted = record(&storage.custody).await;
        let config = ClientConfig {
            storage_path: dir.path().to_path_buf(),
            transport_url: Some("ws://192.0.2.1/scp/v1".to_owned()),
        };
        let error = run_session(&config, storage, persisted).await.err();
        assert!(
            matches!(
                error,
                Some(ClientError::Transport(TransportError::ProtocolError(_)))
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_server_that_refuses_the_connection_stops_the_session() {
        let dir = tempdir();
        let storage = storage(&dir).await;
        let persisted = record(&storage.custody).await;
        // Bind a port, then free it, so nothing listens there.
        let port = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => match listener.local_addr() {
                Ok(addr) => addr.port(),
                Err(error) => panic!("reading the bound port: {error}"),
            },
            Err(error) => panic!("binding a port: {error}"),
        };
        let config = ClientConfig {
            storage_path: dir.path().to_path_buf(),
            transport_url: Some(format!("ws://127.0.0.1:{port}/scp/v1")),
        };
        let error = run_session(&config, storage, persisted).await.err();
        assert!(
            matches!(
                error,
                Some(ClientError::Transport(TransportError::ConnectionFailed(_)))
            ),
            "{error:?}"
        );
    }
}
