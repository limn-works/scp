//! Personal SCP relay with automatic TLS and DID publishing.
//!
//! A self-hosted relay node that:
//! - Creates or reloads a persistent relay identity (DID); README.md states why a
//!   build without the `testing` feature cannot create one yet
//! - Provisions TLS via Let's Encrypt (ACME), a self-signed certificate, or manual PEM
//!   files, each of which needs `SCP_RELAY_DOMAIN`; without a domain the listener
//!   serves plaintext and `plan_tls` refuses every TLS setting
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
use std::path::PathBuf;
use std::pin::Pin;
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

/// Opens an encrypted SQLite database on the blocking pool, exiting on
/// failure.
async fn open_sqlite_or_exit(dir: &std::path::Path, key: &Zeroizing<[u8; 32]>) -> SqliteStorage {
    match open_sqlite(dir, key).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, path = %dir.display(), "failed to open SQLite storage");
            std::process::exit(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Manual TLS provider
// ---------------------------------------------------------------------------

/// TLS provider that loads PEM files from disk (for operators who manage
/// their own certificates via certbot, Caddy, etc.).
struct ManualTlsProvider {
    cert_path: PathBuf,
    key_path: PathBuf,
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
        let cert_path = self.cert_path.clone();
        let key_path = self.key_path.clone();
        Box::pin(async move {
            let cert_pem = tokio::fs::read_to_string(&cert_path).await.map_err(|e| {
                scp_node::tls::TlsError::Certificate(format!(
                    "failed to read cert file {}: {e}",
                    cert_path.display()
                ))
            })?;
            let key_pem = tokio::fs::read_to_string(&key_path).await.map_err(|e| {
                scp_node::tls::TlsError::Certificate(format!(
                    "failed to read key file {}: {e}",
                    key_path.display()
                ))
            })?;
            Ok(scp_node::tls::CertificateData {
                certificate_chain_pem: cert_pem,
                private_key_pem: Zeroizing::new(key_pem),
            })
        })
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

/// Waits for SIGINT (Ctrl+C) or SIGTERM for graceful shutdown.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .unwrap_or_else(|_| {
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .unwrap_or_else(|_| std::process::exit(1))
            });
        tokio::select! {
            _ = ctrl_c => {}
            _ = sigterm.recv() => {}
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

/// TCP health probe: connect to the bind address and exit 0/1.
async fn health_probe(addr: SocketAddr) {
    match tokio::net::TcpStream::connect(addr).await {
        Ok(_) => std::process::exit(0),
        Err(_) => std::process::exit(1),
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TLS selection
// ---------------------------------------------------------------------------

/// The TLS this relay serves, after [`plan_tls`] has checked the operator's
/// settings against the reach the node runs. [`build_tls_mode`] turns it into
/// the [`TlsMode`] `Node::start` takes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TlsPlan {
    /// Terminate TLS with the PEM certificate chain and private key that
    /// `SCP_RELAY_TLS_CERT` and `SCP_RELAY_TLS_KEY` name.
    ManualPem {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    /// Terminate TLS with a certificate `scp-node` signs for the domain.
    SelfSigned,
    /// Terminate TLS with a Let's Encrypt certificate `scp-node` provisions for
    /// the domain over ACME.
    Acme,
    /// Serve the HTTP and WebSocket listener without TLS. MLS still encrypts
    /// every context payload the relay carries.
    Plaintext,
}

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
        }
    }
}

/// Decides which TLS `reach` serves, and refuses a setting `reach` would
/// discard.
///
/// `scp-node` provisions TLS only on `Reach::Domain`; on every other reach its
/// TLS override is `None` and the listener is plaintext whatever `TlsMode` it
/// receives. Refusing here keeps the relay from reporting TLS while it serves
/// plaintext on its public port. Manual PEM files outrank the self-signed
/// switch, which outranks ACME.
///
/// # Errors
///
/// [`TlsConfigError::CertificateWithoutKey`] or
/// [`TlsConfigError::KeyWithoutCertificate`] for half a PEM pair, and
/// [`TlsConfigError::RequiresDomain`] for a PEM pair or the self-signed switch
/// on a reach other than `Reach::Domain`.
fn plan_tls(
    tls_cert_path: Option<&std::path::Path>,
    tls_key_path: Option<&std::path::Path>,
    tls_self_signed: bool,
    reach: &Reach,
) -> Result<TlsPlan, TlsConfigError> {
    let serves_tls = matches!(reach, Reach::Domain { .. });
    match (tls_cert_path, tls_key_path) {
        (Some(_), Some(_)) if !serves_tls => Err(TlsConfigError::RequiresDomain {
            settings: "SCP_RELAY_TLS_CERT and SCP_RELAY_TLS_KEY",
        }),
        (Some(cert_path), Some(key_path)) => Ok(TlsPlan::ManualPem {
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
        }),
        (Some(_), None) => Err(TlsConfigError::CertificateWithoutKey),
        (None, Some(_)) => Err(TlsConfigError::KeyWithoutCertificate),
        (None, None) if tls_self_signed && !serves_tls => Err(TlsConfigError::RequiresDomain {
            settings: "SCP_RELAY_TLS_SELF_SIGNED",
        }),
        (None, None) if tls_self_signed => Ok(TlsPlan::SelfSigned),
        (None, None) if serves_tls => Ok(TlsPlan::Acme),
        (None, None) => Ok(TlsPlan::Plaintext),
    }
}

/// Turns a [`TlsPlan`] into the [`TlsMode`] `Node::start` takes, and logs which
/// certificate the relay presents.
fn build_tls_mode(plan: TlsPlan, acme_email: Option<String>) -> TlsMode {
    match plan {
        TlsPlan::ManualPem {
            cert_path,
            key_path,
        } => {
            tracing::info!(
                cert = %cert_path.display(),
                key = %key_path.display(),
                "using manual TLS certificates"
            );
            TlsMode::Custom(Arc::new(ManualTlsProvider {
                cert_path,
                key_path,
            }))
        }
        TlsPlan::SelfSigned => {
            tracing::warn!(
                "using self-signed TLS certificate (development only, not trusted by browsers)"
            );
            TlsMode::SelfSigned
        }
        TlsPlan::Acme => {
            if let Some(ref email) = acme_email {
                tracing::info!(email = %email, "ACME email set for Let's Encrypt");
            }
            TlsMode::Acme { email: acme_email }
        }
        TlsPlan::Plaintext => {
            tracing::info!(
                "no domain configured: serving the HTTP and WebSocket listener in plaintext; \
                 MLS encrypts every context payload"
            );
            TlsMode::Plaintext
        }
    }
}

#[tokio::main]
async fn main() {
    // Handle --health before initializing tracing (keep probe quiet).
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--health") {
        let config = Config::from_env();
        health_probe(config.bind_addr).await;
        return;
    }

    let config = Config::from_env();
    init_tracing(&config);

    // Without a domain, the relay runs NAT-traversed. The TLS settings are
    // checked against the reach before any storage is opened.
    let reach = match config.domain.clone() {
        Some(domain) => Reach::Domain { domain },
        None => Reach::NatTraversal,
    };
    let plan = match plan_tls(
        config.tls_cert_path.as_deref(),
        config.tls_key_path.as_deref(),
        config.tls_self_signed,
        &reach,
    ) {
        Ok(plan) => plan,
        Err(e) => {
            tracing::error!(error = %e, "invalid TLS configuration");
            std::process::exit(1);
        }
    };

    // Create the storage directory and check that it is writable.
    if let Err(e) = validate_storage_path(&config.storage_path).await {
        tracing::error!(
            error = %e,
            path = %config.storage_path.display(),
            "cannot use storage directory"
        );
        std::process::exit(1);
    }

    // Resolve encryption key and open storage.
    let storage_key = match resolve_storage_key(&config, &config.storage_path).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!(error = %e, "failed to resolve storage encryption key");
            std::process::exit(1);
        }
    };

    let node_storage = Arc::new(open_sqlite_or_exit(&config.storage_path, &storage_key).await);
    let custody_storage =
        open_sqlite_or_exit(&config.storage_path.join("custody"), &storage_key).await;

    let custody = match SqliteKeyCustody::new(custody_storage).await {
        Ok(c) => Arc::new(c),
        Err(e) => {
            tracing::error!(error = %e, "failed to initialize key custody");
            std::process::exit(1);
        }
    };

    // Build the DID method: BEP44 sequence numbers persist in node storage,
    // so DID document updates stay monotonic across restarts.
    let sequence_store: Arc<dyn SequenceStore> =
        Arc::new(StorageSequenceStore::new(Arc::clone(&node_storage)));
    let did_method = match build_production_did_method(
        Arc::clone(&custody),
        Arc::new(DidCache::new()),
        sequence_store,
        &config.dht_gateways,
    ) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "failed to create DHT client");
            std::process::exit(1);
        }
    };

    // Build the blob storage backend (SQLite by default).
    let blob_db_path = config.storage_path.join("blobs.db");
    let blob_storage = BlobStorageBackend::sqlite(&blob_db_path)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "failed to open blob storage");
            std::process::exit(1);
        });

    tracing::info!(
        reach = ?reach,
        bind_addr = %config.bind_addr,
        storage = %config.storage_path.display(),
        "starting personal relay"
    );
    let tls = build_tls_mode(plan, config.acme_email.clone());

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

    let node = match Node::start(node_config).await {
        Ok(n) => n,
        Err(e) => {
            tracing::error!(error = %e, "failed to start application node");
            std::process::exit(1);
        }
    };

    // `Node::start` bootstraps the BEP44 publish-sequence counter before its
    // startup publish, so no sequence initialization is needed here.
    tracing::info!(
        did = %node.identity().did(),
        relay_url = %node.relay_url(),
        relay_internal_addr = %node.relay().bound_addr(),
        "personal relay identity ready -- DID published to DHT"
    );

    if let Err(e) = node.serve(app_router(), shutdown_signal()).await {
        tracing::error!(error = %e, "relay exited with error");
        std::process::exit(1);
    }

    tracing::info!("personal relay stopped");
}

#[cfg(test)]
mod tests {
    use super::{build_tls_mode, plan_tls, TlsConfigError, TlsPlan};
    use scp_node::{Reach, TlsMode};
    use std::path::Path;

    const CERT: &str = "/etc/relay/fullchain.pem";
    const KEY: &str = "/etc/relay/privkey.pem";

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

    fn manual_pem() -> TlsPlan {
        TlsPlan::ManualPem {
            cert_path: CERT.into(),
            key_path: KEY.into(),
        }
    }

    #[test]
    fn manual_pem_pair_without_a_domain_is_refused() {
        for reach in reaches_without_a_domain() {
            assert_eq!(
                plan_tls(Some(Path::new(CERT)), Some(Path::new(KEY)), false, &reach),
                Err(TlsConfigError::RequiresDomain {
                    settings: "SCP_RELAY_TLS_CERT and SCP_RELAY_TLS_KEY",
                }),
                "{reach:?}"
            );
        }
    }

    #[test]
    fn self_signed_without_a_domain_is_refused() {
        for reach in reaches_without_a_domain() {
            assert_eq!(
                plan_tls(None, None, true, &reach),
                Err(TlsConfigError::RequiresDomain {
                    settings: "SCP_RELAY_TLS_SELF_SIGNED",
                }),
                "{reach:?}"
            );
        }
    }

    #[test]
    fn certificate_without_key_is_refused() {
        assert_eq!(
            plan_tls(Some(Path::new(CERT)), None, false, &domain()),
            Err(TlsConfigError::CertificateWithoutKey)
        );
    }

    #[test]
    fn key_without_certificate_is_refused() {
        assert_eq!(
            plan_tls(None, Some(Path::new(KEY)), false, &domain()),
            Err(TlsConfigError::KeyWithoutCertificate)
        );
    }

    #[test]
    fn no_tls_setting_without_a_domain_plans_plaintext() {
        for reach in reaches_without_a_domain() {
            assert_eq!(
                plan_tls(None, None, false, &reach),
                Ok(TlsPlan::Plaintext),
                "{reach:?}"
            );
        }
    }

    #[test]
    fn domain_plans_the_certificate_the_operator_chose() {
        assert_eq!(
            plan_tls(
                Some(Path::new(CERT)),
                Some(Path::new(KEY)),
                false,
                &domain()
            ),
            Ok(manual_pem())
        );
        assert_eq!(
            plan_tls(None, None, true, &domain()),
            Ok(TlsPlan::SelfSigned)
        );
        assert_eq!(plan_tls(None, None, false, &domain()), Ok(TlsPlan::Acme));
    }

    #[test]
    fn manual_pem_outranks_the_self_signed_switch() {
        assert_eq!(
            plan_tls(Some(Path::new(CERT)), Some(Path::new(KEY)), true, &domain()),
            Ok(manual_pem())
        );
    }

    #[test]
    fn each_plan_builds_its_tls_mode() {
        assert!(matches!(
            build_tls_mode(manual_pem(), None),
            TlsMode::Custom(_)
        ));
        assert!(matches!(
            build_tls_mode(TlsPlan::SelfSigned, None),
            TlsMode::SelfSigned
        ));
        assert!(matches!(
            build_tls_mode(TlsPlan::Acme, Some("ops@example.com".to_owned())),
            TlsMode::Acme { email: Some(ref e) } if e == "ops@example.com"
        ));
        assert!(matches!(
            build_tls_mode(TlsPlan::Plaintext, None),
            TlsMode::Plaintext
        ));
    }
}
