//! Minimal SCP relay server.
//!
//! This scaffold demonstrates running a standalone SCP relay using
//! `scp-transport`'s `RelayServer` directly. This is the relay-only mode:
//! no DID identity, no HTTP endpoints, no `.well-known/scp` -- just a
//! WebSocket relay that accepts PUBLISH, SUBSCRIBE, QUERY, and DELETE
//! operations from any SCP client.
//!
//! For a full application node (relay + identity + HTTP), call
//! `scp_node::Node::start(NodeConfig { .. })` instead, the flat config the
//! construction standard names (ADR-052). `templates/personal-relay` and
//! `crates/scp-node/src/main.rs` follow that pattern.

// Links the one `#[global_allocator]`, which wipes every heap block before
// freeing it (09-security-model.md §9.15, freed heap memory).
use scp_alloc as _;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use scp_sqlite_pools::ConnectionFence;
use scp_transport::native::server::{RelayConfig, RelayServer};
use scp_transport::native::storage::BlobStorageBackend;
use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation};
use tracing_subscriber::EnvFilter;

/// Runs the relay through [`scp_sqlite_pools::run_executable`], which builds
/// the runtime and the `SQLCipher` connection fence, shuts the runtime down,
/// and fences before `main` returns, so no blob-store connection is still in
/// use when `SQLCipher` tears down at exit (persistence spec §17.6,
/// Connections at Process Exit). No path calls `std::process::exit`.
fn main() -> ExitCode {
    scp_sqlite_pools::run_executable(|fence| async move {
        match run(&fence).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        }
    })
}

/// Runs the relay until Ctrl+C or SIGTERM, opening its `SQLite` blob store
/// under `fence`.
async fn run(fence: &ConnectionFence) -> Result<(), Box<dyn std::error::Error>> {
    // ── 1. Initialize tracing ────────────────────────────────────
    //
    // Reads RUST_LOG for filter level (e.g., RUST_LOG=debug).
    // Defaults to "info" if unset.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    // ── 2. Configure the relay ───────────────────────────────────
    //
    // Every field but the relay's public URL has a sensible default.
    // Override what you need. See `RelayConfig` docs for the full list of
    // tuning knobs. The URL is the one clients connect to; the relay derives
    // its reserved push routing ID from it (§10.7.1).
    let bind_addr: SocketAddr = "0.0.0.0:9000".parse()?;
    // It has no default: set SCP_RELAY_URL, for example
    // `ws://127.0.0.1:9000/scp/v1` for a local relay.
    let relay_url_text = std::env::var("SCP_RELAY_URL")
        .map_err(|e| format!("SCP_RELAY_URL must be set to the relay's public URL: {e}"))?;
    let relay_url = LiveRelayUrl::new(PushReservation::new(&relay_url_text)?);

    let config = RelayConfig {
        bind_addr,
        // Maximum blob payload size (256 KB default).
        max_blob_size: 262_144,
        // Connection limits.
        max_total_connections: 1_000,
        max_connections_per_ip: 10,
        // Rate limiting: PUBLISH ops per second per IP.
        rate_limit_publishes_per_second: 100,
        ..RelayConfig::defaults(relay_url)
    };

    // ── 3. Choose a blob storage backend ─────────────────────────
    //
    // The relay stores blobs (encrypted message payloads) until they
    // expire or are deleted. Choose one:
    //
    //   In-memory (all data lost on restart):
    //     BlobStorageBackend::in_memory()
    //
    //   SQLite (persistent, single-file, under the executable's fence):
    //     BlobStorageBackend::sqlite(fence, &PathBuf::from("./scp-relay.db")).await?
    //
    //   redb (persistent, embedded):
    //     BlobStorageBackend::redb(&PathBuf::from("./scp-relay.redb")).await?
    //     (requires "redb-blob" feature on scp-transport)
    //
    //   PostgreSQL (requires "postgres-blob" feature):
    //     PostgresBlobStore::open("postgres://...").await?
    //
    //   S3-compatible (requires "s3-blob" feature):
    //     S3BlobStore::open("bucket", "blobs/").await?
    let storage = BlobStorageBackend::sqlite(fence, &PathBuf::from("./scp-relay.db")).await?;

    // ── 4. Start the relay server ────────────────────────────────
    //
    // `RelayServer::new` takes the config and a blob storage backend.
    // `.start()` binds the WebSocket listener and returns a shutdown
    // handle plus the actual bound address (useful when port is 0).
    let server = RelayServer::new(config, Arc::new(storage));

    let (shutdown_handle, local_addr) = server.start().await?;

    tracing::info!(addr = %local_addr, "relay listening");

    // ── 5. Wait for shutdown signal ──────────────────────────────
    //
    // Gracefully stop on Ctrl+C or SIGTERM.
    shutdown_signal().await;

    tracing::info!("shutdown signal received, stopping relay");
    shutdown_handle.shutdown();
    tracing::info!("relay stopped");

    Ok(())
}

// ── TLS configuration (uncomment when certificates are available) ──
//
// The bare `RelayServer` does not handle TLS itself. For production
// deployments, terminate TLS at a reverse proxy (nginx, Caddy, etc.)
// or run a full node through `scp_node::Node::start` with
// `TlsMode::Acme`, which provisions certificates via ACME (Let's Encrypt).
//
// Example nginx config:
//
//   upstream scp_relay {
//       server 127.0.0.1:9000;
//   }
//   server {
//       listen 443 ssl;
//       server_name relay.example.com;
//       ssl_certificate     /etc/letsencrypt/live/relay.example.com/fullchain.pem;
//       ssl_certificate_key /etc/letsencrypt/live/relay.example.com/privkey.pem;
//
//       location /scp/v1 {
//           proxy_pass http://scp_relay;
//           proxy_http_version 1.1;
//           proxy_set_header Upgrade $http_upgrade;
//           proxy_set_header Connection "upgrade";
//           proxy_set_header Host $host;
//       }
//   }

// ── Health check ─────────────────────────────────────────────────
//
// For container orchestrators (Docker, Kubernetes, systemd), probe
// the relay's bind address with a TCP connect:
//
//   curl -sf http://127.0.0.1:9000/ || exit 1
//
// Or use the `--health` flag in the full scp-relay binary:
//
//   scp-relay --health

/// Waits for Ctrl+C or SIGTERM (Unix). Without a SIGTERM handler it waits
/// for Ctrl+C alone.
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
