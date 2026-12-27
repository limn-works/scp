//! Personal SCP relay with automatic TLS and DID publishing.
//!
//! A self-hosted relay node that:
//! - Reloads a persistent relay identity (DID). No build of this template can create
//!   an identity today; README.md states why, and a first start exits 1 with
//!   SCP-IDENT-1100
//! - Provisions TLS via Let's Encrypt (ACME), a self-signed certificate, or manual PEM
//!   files, each of which needs `SCP_RELAY_DOMAIN`; without a domain the listener
//!   serves plaintext, and `tls_mode` refuses every TLS setting the node would
//!   discard or could not load before any storage opens
//! - Starts an `ApplicationNode` through `Node::start(NodeConfig { .. })` with relay,
//!   HTTP, and WebSocket endpoints
//! - Publishes the relay's DID to the DHT for discovery
//! - Includes a health check endpoint (`/healthz`)
//! - Shuts down gracefully on SIGINT/SIGTERM
//!
//! See `config.rs` for the full list of environment variables.

mod config;

// Links the one `#[global_allocator]`, which wipes every heap block before
// freeing it (09-security-model.md §9.15, freed heap memory).
use scp_alloc as _;

use std::net::SocketAddr;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;

use axum::response::IntoResponse;
use axum::routing::get;
use scp_identity::{DidCache, SequenceStore};
use scp_node::self_host::{
    build_production_did_method, open_sqlite, resolve_storage_key_file, validate_storage_path,
    StorageSequenceStore,
};
use scp_node::{DhtMode, IdentitySource, Node, NodeConfig, Reach, TlsMode, TlsProvider};
use scp_platform::sqlite::{SqliteKeyCustody, SqliteStorage};
use scp_sqlite_pools::ConnectionFence;
use scp_transport::native::storage::BlobStorageBackend;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::config::Config;

// ---------------------------------------------------------------------------
// Tracing
// ---------------------------------------------------------------------------

/// Initializes the tracing subscriber from config.
fn init_tracing(config: &Config) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| EnvFilter::new("info"))
    });

    if config.log_format == "json" {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// Resolves the SQLCipher encryption key.
///
/// Reads `config.storage_key_hex` (hex-encoded 32 bytes) when set. Otherwise
/// [`scp_node::self_host::resolve_storage_key_file`] reads `{storage_dir}/.key`,
/// or generates a random key and publishes it there durably (mode 0600 on
/// Unix) on the blocking pool, never replacing a key another process wrote
/// first.
async fn resolve_storage_key(
    config: &Config,
    storage_dir: &std::path::Path,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let Some(ref hex_key) = config.storage_key_hex else {
        return resolve_storage_key_file(storage_dir)
            .await
            .map_err(|e| e.to_string());
    };
    let bytes = Zeroizing::new(
        hex::decode(hex_key).map_err(|e| format!("SCP_RELAY_STORAGE_KEY is not valid hex: {e}"))?,
    );
    if bytes.len() != 32 {
        return Err(format!(
            "SCP_RELAY_STORAGE_KEY must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Opens an encrypted SQLite database under `fence` on the blocking pool.
async fn open_store(
    fence: &ConnectionFence,
    dir: &std::path::Path,
    key: &Zeroizing<[u8; 32]>,
) -> Result<SqliteStorage, Failed> {
    open_sqlite(fence, dir, key).await.map_err(|e| {
        tracing::error!(error = %e, path = %dir.display(), "failed to open SQLite storage");
        Failed
    })
}

// ---------------------------------------------------------------------------
// Manual TLS provider
// ---------------------------------------------------------------------------

/// TLS provider that presents a PEM certificate chain and private key the
/// operator manages (certbot, Caddy, and the like). [`tls_mode`] reads and
/// parses both files before any storage opens, and this provider hands the
/// node that parsed pair, so the node never reads the files a second time.
struct ManualTlsProvider {
    certificate: scp_node::tls::CertificateData,
}

impl TlsProvider for ManualTlsProvider {
    fn provision(
        &self,
    ) -> Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<scp_node::tls::CertificateData, scp_node::tls::TlsError>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(std::future::ready(Ok(self.certificate.clone())))
    }
}

// ---------------------------------------------------------------------------
// Health check
// ---------------------------------------------------------------------------

/// Simple health check handler returning 200 OK.
async fn health_handler() -> impl IntoResponse {
    (axum::http::StatusCode::OK, "ok")
}

/// Builds the application router with a health check endpoint.
fn app_router() -> axum::Router {
    axum::Router::new().route("/healthz", get(health_handler))
}

// ---------------------------------------------------------------------------
// Shutdown signal
// ---------------------------------------------------------------------------

/// Waits for SIGINT (Ctrl+C) or SIGTERM for graceful shutdown. Without a
/// SIGTERM handler it waits for Ctrl+C alone.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "no SIGTERM handler; stopping on Ctrl+C only");
                let _ = ctrl_c.await;
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

// ---------------------------------------------------------------------------
// CLI health probe
// ---------------------------------------------------------------------------

/// TCP health probe: connects to the bind address; [`main`] exits 0 or 1.
async fn health_probe(addr: SocketAddr) -> Result<(), Failed> {
    tokio::net::TcpStream::connect(addr)
        .await
        .map(drop)
        .map_err(|_| Failed)
}

// ---------------------------------------------------------------------------
// TLS selection
// ---------------------------------------------------------------------------

/// A TLS setting the relay refuses to start with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TlsConfigError {
    /// `SCP_RELAY_TLS_CERT` is set and `SCP_RELAY_TLS_KEY` is not.
    CertificateWithoutKey,
    /// `SCP_RELAY_TLS_KEY` is set and `SCP_RELAY_TLS_CERT` is not.
    KeyWithoutCertificate,
    /// The named settings ask for TLS, and `SCP_RELAY_DOMAIN` is unset.
    RequiresDomain {
        /// The environment variables that asked for TLS.
        settings: &'static str,
    },
    /// `SCP_RELAY_TLS_CERT` or `SCP_RELAY_TLS_KEY` names a file that is
    /// missing, unreadable, or holds no certificate chain and private key a
    /// TLS 1.3 server accepts.
    ManualCertificateUnusable {
        /// What reading or parsing the pair reported.
        reason: String,
    },
    /// `SCP_RELAY_ACME_EMAIL` is set, and the relay provisions no ACME
    /// certificate: a manual pair or the self-signed switch is set, or
    /// `SCP_RELAY_DOMAIN` is unset.
    AcmeEmailWithoutAcme,
}

impl std::fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CertificateWithoutKey => f.write_str(
                "SCP_RELAY_TLS_CERT is set and SCP_RELAY_TLS_KEY is not. Manual TLS reads a \
                 certificate chain and a private key from two PEM files, so set \
                 SCP_RELAY_TLS_KEY, or unset SCP_RELAY_TLS_CERT.",
            ),
            Self::KeyWithoutCertificate => f.write_str(
                "SCP_RELAY_TLS_KEY is set and SCP_RELAY_TLS_CERT is not. Manual TLS reads a \
                 certificate chain and a private key from two PEM files, so set \
                 SCP_RELAY_TLS_CERT, or unset SCP_RELAY_TLS_KEY.",
            ),
            Self::RequiresDomain { settings } => write!(
                f,
                "Setting {settings} asks this relay to terminate TLS, and SCP_RELAY_DOMAIN is unset. \
                 Without a domain the node runs NAT-traversed, provisions no certificate and \
                 serves its listener in plaintext, so it would discard the setting. Set \
                 SCP_RELAY_DOMAIN to the name the certificate covers, or unset {settings}."
            ),
            Self::ManualCertificateUnusable { reason } => write!(
                f,
                "SCP_RELAY_TLS_CERT and SCP_RELAY_TLS_KEY name no usable certificate: {reason}. \
                 The node would fall back to plaintext on a certificate it cannot load, so the \
                 relay refuses to start. Point both at the PEM certificate chain and private key."
            ),
            Self::AcmeEmailWithoutAcme => f.write_str(
                "SCP_RELAY_ACME_EMAIL is set, and this relay provisions no ACME certificate: ACME \
                 runs only with SCP_RELAY_DOMAIN set and neither SCP_RELAY_TLS_CERT nor \
                 SCP_RELAY_TLS_SELF_SIGNED set. Unset SCP_RELAY_ACME_EMAIL, or remove the setting \
                 that replaces ACME.",
            ),
        }
    }
}

/// The relay's TLS settings, as `config.rs` reads them from the environment.
struct TlsSettings<'a> {
    cert_path: Option<&'a std::path::Path>,
    key_path: Option<&'a std::path::Path>,
    self_signed: bool,
    acme_email: Option<&'a str>,
}

/// Decides the [`TlsMode`] `Node::start` takes for `reach`, and refuses every
/// setting the node would discard or could not use.
///
/// `scp-node` provisions TLS only on `Reach::Domain`; on every other reach the
/// listener is plaintext whatever `TlsMode` it receives. On `Reach::Domain`, a
/// certificate the node fails to load sends it to the NAT-traversed plaintext
/// path. Both would leave the relay serving plaintext while its operator asked
/// for TLS, so this reads and parses a manual pair here, before any storage
/// opens. Manual PEM files outrank the self-signed switch, which outranks ACME.
///
/// # Errors
///
/// [`TlsConfigError::CertificateWithoutKey`] or
/// [`TlsConfigError::KeyWithoutCertificate`] for half a PEM pair;
/// [`TlsConfigError::RequiresDomain`] for a PEM pair or the self-signed switch
/// on a reach other than `Reach::Domain`;
/// [`TlsConfigError::ManualCertificateUnusable`] for a pair that cannot be read
/// or parsed; and [`TlsConfigError::AcmeEmailWithoutAcme`] for an ACME email on
/// any mode other than ACME.
async fn tls_mode(settings: &TlsSettings<'_>, reach: &Reach) -> Result<TlsMode, TlsConfigError> {
    let serves_tls = matches!(reach, Reach::Domain { .. });
    let acme = settings.cert_path.is_none()
        && settings.key_path.is_none()
        && !settings.self_signed
        && serves_tls;
    if settings.acme_email.is_some() && !acme {
        return Err(TlsConfigError::AcmeEmailWithoutAcme);
    }
    match (settings.cert_path, settings.key_path) {
        (Some(_), None) => Err(TlsConfigError::CertificateWithoutKey),
        (None, Some(_)) => Err(TlsConfigError::KeyWithoutCertificate),
        (Some(_), Some(_)) if !serves_tls => Err(TlsConfigError::RequiresDomain {
            settings: "SCP_RELAY_TLS_CERT and SCP_RELAY_TLS_KEY",
        }),
        (Some(cert_path), Some(key_path)) => {
            let certificate = load_manual_certificate(cert_path, key_path).await?;
            tracing::info!(
                cert = %cert_path.display(),
                key = %key_path.display(),
                "using manual TLS certificates"
            );
            Ok(TlsMode::Custom(Arc::new(ManualTlsProvider { certificate })))
        }
        (None, None) if settings.self_signed && !serves_tls => {
            Err(TlsConfigError::RequiresDomain {
                settings: "SCP_RELAY_TLS_SELF_SIGNED",
            })
        }
        (None, None) if settings.self_signed => {
            tracing::warn!(
                "using self-signed TLS certificate (development only, not trusted by browsers)"
            );
            Ok(TlsMode::SelfSigned)
        }
        (None, None) if serves_tls => Ok(TlsMode::Acme {
            email: settings.acme_email.map(str::to_owned),
        }),
        (None, None) => {
            tracing::info!(
                "no domain configured: serving the HTTP and WebSocket listener in plaintext; \
                 MLS encrypts every context payload"
            );
            Ok(TlsMode::Plaintext)
        }
    }
}

/// Reads the PEM pair and builds the TLS 1.3 server configuration the node
/// builds from it, so a pair that would fail there fails here.
async fn load_manual_certificate(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<scp_node::tls::CertificateData, TlsConfigError> {
    let unusable = |reason: String| TlsConfigError::ManualCertificateUnusable { reason };
    let certificate_chain_pem = tokio::fs::read_to_string(cert_path)
        .await
        .map_err(|e| unusable(format!("cannot read {}: {e}", cert_path.display())))?;
    let private_key_pem = Zeroizing::new(
        tokio::fs::read_to_string(key_path)
            .await
            .map_err(|e| unusable(format!("cannot read {}: {e}", key_path.display())))?,
    );
    let certificate = scp_node::tls::CertificateData {
        certificate_chain_pem,
        private_key_pem,
    };
    scp_node::tls::build_reloadable_tls_config(&certificate)
        .map_err(|e| unusable(e.to_string()))?;
    Ok(certificate)
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// A run that stopped on a failure it already logged; [`main`] exits 1 on it.
struct Failed;

/// Runs the relay through [`scp_sqlite_pools::run_executable`], which builds
/// the runtime and the connection fence, catches a panic, shuts the runtime
/// down, and fences before `main` returns (persistence spec §17.6,
/// Connections at Process Exit).
///
/// No path calls `std::process::exit`: a failure returns [`Failed`], so the
/// fence runs on every exit path. A connection still held when the fence's
/// limit passes ends the process with status 70.
fn main() -> ExitCode {
    scp_sqlite_pools::run_executable(|fence| async move {
        match run(&fence).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(Failed) => ExitCode::FAILURE,
        }
    })
}

/// Runs the relay until SIGINT or SIGTERM, opening every `SQLCipher` store
/// under `fence`.
async fn run(fence: &ConnectionFence) -> Result<(), Failed> {
    // Handle --health before initializing tracing (keep probe quiet).
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--health") {
        let config = Config::from_env();
        return health_probe(config.bind_addr).await;
    }

    let config = Config::from_env();
    init_tracing(&config);

    // Without a domain, the relay runs NAT-traversed. The TLS settings are
    // checked against the reach before any storage is opened.
    let reach = match config.domain.clone() {
        Some(domain) => Reach::Domain { domain },
        None => Reach::NatTraversal,
    };
    let tls_settings = TlsSettings {
        cert_path: config.tls_cert_path.as_deref(),
        key_path: config.tls_key_path.as_deref(),
        self_signed: config.tls_self_signed,
        acme_email: config.acme_email.as_deref(),
    };
    let tls = tls_mode(&tls_settings, &reach).await.map_err(|e| {
        tracing::error!(error = %e, "invalid TLS configuration");
        Failed
    })?;

    // Create the storage directory and check that it is writable.
    validate_storage_path(&config.storage_path)
        .await
        .map_err(|e| {
            tracing::error!(
                error = %e,
                path = %config.storage_path.display(),
                "cannot use storage directory"
            );
            Failed
        })?;

    // Resolve encryption key and open storage.
    let storage_key = resolve_storage_key(&config, &config.storage_path)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed to resolve storage encryption key");
            Failed
        })?;

    let node_storage = Arc::new(open_store(fence, &config.storage_path, &storage_key).await?);
    let custody_storage =
        open_store(fence, &config.storage_path.join("custody"), &storage_key).await?;

    let custody = Arc::new(SqliteKeyCustody::new(custody_storage).await.map_err(|e| {
        tracing::error!(error = %e, "failed to initialize key custody");
        Failed
    })?);

    // Build the DID method: BEP44 sequence numbers persist in node storage,
    // so DID document updates stay monotonic across restarts.
    let sequence_store: Arc<dyn SequenceStore> =
        Arc::new(StorageSequenceStore::new(Arc::clone(&node_storage)));
    let did_method = build_production_did_method(
        Arc::clone(&custody),
        Arc::new(DidCache::new()),
        sequence_store,
        &config.dht_gateways,
    )
    .map_err(|e| {
        tracing::error!(error = %e, "failed to create DHT client");
        Failed
    })?;

    // Build the blob storage backend (SQLite by default).
    let blob_db_path = config.storage_path.join("blobs.db");
    let blob_storage = BlobStorageBackend::sqlite(fence, &blob_db_path)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed to open blob storage");
            Failed
        })?;

    tracing::info!(
        reach = ?reach,
        bind_addr = %config.bind_addr,
        storage = %config.storage_path.display(),
        "starting personal relay"
    );

    let node_config = NodeConfig {
        tls,
        dht: DhtMode::Production,
        bind_addr: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        http_bind_addr: Some(config.bind_addr),
        dht_gateways: config.dht_gateways.clone(),
        ..NodeConfig::defaults(
            reach,
            IdentitySource::Persisted {
                custody: Arc::clone(&custody),
                did_method,
            },
            node_storage,
            blob_storage,
        )
    };

    let node = Node::start(node_config).await.map_err(|e| {
        tracing::error!(error = %e, "failed to start application node");
        Failed
    })?;

    // `Node::start` bootstraps the BEP44 publish-sequence counter before its
    // startup publish, so no sequence initialization is needed here.
    tracing::info!(
        did = %node.identity().did(),
        relay_url = %node.relay_url(),
        relay_internal_addr = %node.relay().bound_addr(),
        "personal relay identity ready -- DID published to DHT"
    );

    node.serve(app_router(), shutdown_signal())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "relay exited with error");
            Failed
        })?;

    tracing::info!("personal relay stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{tls_mode, TlsConfigError, TlsSettings};
    use scp_node::{Reach, TlsMode};
    use std::path::{Path, PathBuf};

    const EMAIL: &str = "ops@example.com";

    fn domain() -> Reach {
        Reach::Domain {
            domain: "relay.example.com".to_owned(),
        }
    }

    /// Every reach `scp-node` serves without TLS.
    fn reaches_without_a_domain() -> [Reach; 3] {
        [
            Reach::NatTraversal,
            Reach::Tunnel {
                public_url: "https://relay.example.com".to_owned(),
            },
            Reach::Local,
        ]
    }

    fn settings<'a>(
        cert_path: Option<&'a Path>,
        key_path: Option<&'a Path>,
        self_signed: bool,
        acme_email: Option<&'a str>,
    ) -> TlsSettings<'a> {
        TlsSettings {
            cert_path,
            key_path,
            self_signed,
            acme_email,
        }
    }

    /// A directory holding `cert.pem` and `key.pem`, a self-signed pair for
    /// the test domain that a TLS 1.3 server accepts.
    fn valid_pair() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let pair = scp_node::tls::generate_self_signed("relay.example.com").expect("self-signed");
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, &pair.certificate_chain_pem).expect("write cert");
        std::fs::write(&key, pair.private_key_pem.as_bytes()).expect("write key");
        (dir, cert, key)
    }

    async fn refusal(settings: &TlsSettings<'_>, reach: &Reach) -> TlsConfigError {
        match tls_mode(settings, reach).await {
            Err(e) => e,
            Ok(_) => panic!("expected a refusal on {reach:?}"),
        }
    }

    fn assert_unusable(error: &TlsConfigError, names: &Path) {
        match error {
            TlsConfigError::ManualCertificateUnusable { reason } => assert!(
                reason.contains(&names.display().to_string()),
                "{reason} names {}",
                names.display()
            ),
            other => panic!("expected ManualCertificateUnusable, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn manual_pem_pair_without_a_domain_is_refused() {
        let (_dir, cert, key) = valid_pair();
        for reach in reaches_without_a_domain() {
            assert_eq!(
                refusal(&settings(Some(&cert), Some(&key), false, None), &reach).await,
                TlsConfigError::RequiresDomain {
                    settings: "SCP_RELAY_TLS_CERT and SCP_RELAY_TLS_KEY",
                },
                "{reach:?}"
            );
        }
    }

    #[tokio::test]
    async fn self_signed_without_a_domain_is_refused() {
        for reach in reaches_without_a_domain() {
            assert_eq!(
                refusal(&settings(None, None, true, None), &reach).await,
                TlsConfigError::RequiresDomain {
                    settings: "SCP_RELAY_TLS_SELF_SIGNED",
                },
                "{reach:?}"
            );
        }
    }

    #[tokio::test]
    async fn certificate_without_key_is_refused() {
        let (_dir, cert, _key) = valid_pair();
        assert_eq!(
            refusal(&settings(Some(&cert), None, false, None), &domain()).await,
            TlsConfigError::CertificateWithoutKey
        );
    }

    #[tokio::test]
    async fn key_without_certificate_is_refused() {
        let (_dir, _cert, key) = valid_pair();
        assert_eq!(
            refusal(&settings(None, Some(&key), false, None), &domain()).await,
            TlsConfigError::KeyWithoutCertificate
        );
    }

    #[tokio::test]
    async fn a_missing_certificate_or_key_file_is_refused() {
        let (dir, cert, key) = valid_pair();
        let missing = dir.path().join("missing.pem");
        let error = refusal(
            &settings(Some(&missing), Some(&key), false, None),
            &domain(),
        )
        .await;
        assert_unusable(&error, &missing);
        let error = refusal(
            &settings(Some(&cert), Some(&missing), false, None),
            &domain(),
        )
        .await;
        assert_unusable(&error, &missing);
    }

    #[tokio::test]
    async fn an_unreadable_certificate_file_is_refused() {
        // A directory exists and cannot be read as a file.
        let (dir, _cert, key) = valid_pair();
        let error = refusal(
            &settings(Some(dir.path()), Some(&key), false, None),
            &domain(),
        )
        .await;
        assert_unusable(&error, dir.path());
    }

    #[tokio::test]
    async fn an_unparseable_certificate_or_key_is_refused() {
        let (dir, cert, key) = valid_pair();
        let garbage = dir.path().join("garbage.pem");
        std::fs::write(&garbage, "not a PEM block").expect("write garbage");
        for (c, k) in [(&garbage, &key), (&cert, &garbage)] {
            assert!(
                matches!(
                    refusal(&settings(Some(c), Some(k), false, None), &domain()).await,
                    TlsConfigError::ManualCertificateUnusable { .. }
                ),
                "cert {} key {}",
                c.display(),
                k.display()
            );
        }
    }

    #[tokio::test]
    async fn an_acme_email_on_every_mode_other_than_acme_is_refused() {
        let (_dir, cert, key) = valid_pair();
        let manual = settings(Some(&cert), Some(&key), false, Some(EMAIL));
        let self_signed = settings(None, None, true, Some(EMAIL));
        let no_tls = settings(None, None, false, Some(EMAIL));
        assert_eq!(
            refusal(&manual, &domain()).await,
            TlsConfigError::AcmeEmailWithoutAcme
        );
        assert_eq!(
            refusal(&self_signed, &domain()).await,
            TlsConfigError::AcmeEmailWithoutAcme
        );
        for reach in reaches_without_a_domain() {
            assert_eq!(
                refusal(&no_tls, &reach).await,
                TlsConfigError::AcmeEmailWithoutAcme,
                "{reach:?}"
            );
        }
    }

    #[tokio::test]
    async fn no_tls_setting_without_a_domain_serves_plaintext() {
        for reach in reaches_without_a_domain() {
            assert!(
                matches!(
                    tls_mode(&settings(None, None, false, None), &reach).await,
                    Ok(TlsMode::Plaintext)
                ),
                "{reach:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_domain_serves_the_certificate_the_operator_chose() {
        let (_dir, cert, key) = valid_pair();
        assert!(matches!(
            tls_mode(&settings(Some(&cert), Some(&key), false, None), &domain()).await,
            Ok(TlsMode::Custom(_))
        ));
        assert!(matches!(
            tls_mode(&settings(None, None, true, None), &domain()).await,
            Ok(TlsMode::SelfSigned)
        ));
        assert!(matches!(
            tls_mode(&settings(None, None, false, Some(EMAIL)), &domain()).await,
            Ok(TlsMode::Acme { email: Some(ref e) }) if e == EMAIL
        ));
        assert!(matches!(
            tls_mode(&settings(None, None, false, None), &domain()).await,
            Ok(TlsMode::Acme { email: None })
        ));
    }

    #[tokio::test]
    async fn manual_pem_outranks_the_self_signed_switch() {
        let (_dir, cert, key) = valid_pair();
        assert!(matches!(
            tls_mode(&settings(Some(&cert), Some(&key), true, None), &domain()).await,
            Ok(TlsMode::Custom(_))
        ));
    }

    #[tokio::test]
    async fn the_manual_provider_presents_the_pair_it_parsed() {
        let (dir, cert, key) = valid_pair();
        let expected = std::fs::read_to_string(&cert).expect("read cert");
        let Ok(TlsMode::Custom(provider)) =
            tls_mode(&settings(Some(&cert), Some(&key), false, None), &domain()).await
        else {
            panic!("expected TlsMode::Custom");
        };
        // The files are gone, so the provider can only present the pair it read.
        drop(dir);
        let presented = provider.provision().await.expect("provision");
        assert_eq!(presented.certificate_chain_pem, expected);
    }
}
