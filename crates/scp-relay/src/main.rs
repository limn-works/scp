#![doc = include_str!("../README.md")]
#![warn(missing_docs)]
//! Standalone SCP native relay server.
//!
//! Reads configuration from environment variables, starts the relay, and
//! blocks until SIGINT or SIGTERM is received for graceful shutdown.
//!
//! Supports a `--health` flag that probes the relay's bind address via TCP
//! and exits with code 0 (reachable) or 1 (unreachable).
//!
//! ## Storage backend selection
//!
//! The operator names a blob storage backend in the `SCP_RELAY_STORAGE_BACKEND`
//! environment variable. That variable has no default: a relay that reads it
//! unset or empty prints an error naming the valid values and exits 1, as
//! persistence spec §17.7 and §17.17.1 (SCP-CAPSEL-8000, selection is
//! mandatory) require. No config variable in this table has a default either.
//!
//! | Value      | Backend    | Config env vars                               |
//! |------------|------------|-----------------------------------------------|
//! | `sqlite`   | `SQLite`     | `SCP_RELAY_STORAGE_PATH` (required, absolute) |
//! | `redb`     | redb       | `SCP_RELAY_STORAGE_PATH` (required, absolute) |
//! | `postgres` | `PostgreSQL` | `SCP_RELAY_DATABASE_URL` (required)           |
//! | `s3`       | S3-compat  | `SCP_RELAY_S3_BUCKET` (required) + AWS env    |
//! | `memory`   | In-memory  | —                                             |
//!
//! The `postgres` row exists only in a binary whose cargo invocation compiled
//! scp-transport's `postgres-blob` feature, and the `s3` row only with its
//! `s3-blob` feature. This crate's `cloud-blobs` feature enables both, and so
//! does `scp-node/cloud-blobs` in an invocation that builds both packages,
//! because Cargo unifies features across one invocation. A binary whose build
//! did not compile the selected backend exits on that value with an error
//! naming the missing feature.
//!
//! ## Push selection
//!
//! The operator names the push platforms the relay serves in
//! `SCP_RELAY_PUSH_PLATFORMS` (`none`, `apns`, `fcm` or `apns,fcm`), which has
//! no default either: unset or empty exits 1 under SCP-CAPSEL-8000. A list
//! that names `webpush` exits 1 under SCP-CAPSEL-8001: the relay serves no
//! `.well-known/scp` document to publish a VAPID key in, so only an
//! `scp-node` full node with a domain offers `WebPush`. A listed
//! platform needs its push store and credential files, read by
//! [`startup::push_selection_from_env`]; any missing or invalid one exits 1
//! naming its variable. A listed platform opens the SQLite push store at
//! `SCP_RELAY_PUSH_STORE_PATH` and wires the production `KelPushVerifier`; a
//! store that cannot open exits 1 (SCP-CAPSEL-8001).
//!
//! See §10.5 and §10.7.1 of the SCP infrastructure spec.

// Links the one `#[global_allocator]`, which wipes every heap block before
// freeing it (09-security-model.md §9.15, freed heap memory).
use scp_alloc as _;

use std::net::SocketAddr;
use std::process::ExitCode;

use scp_sqlite_pools::ConnectionFence;
use scp_transport::{shutdown, startup};

/// Runs the relay through [`scp_sqlite_pools::run_executable`], which builds
/// the runtime and the connection fence, catches a panic, shuts the runtime
/// down, and fences before `main` returns (spec §17.6, Connections at Process
/// Exit).
///
/// No path in this binary calls `std::process::exit`: a failure returns
/// [`Failed`], so the fence runs on every exit path. A connection still held
/// when the fence's limit passes ends the process with status 70.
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
    // Check for --health before initializing tracing (keep probe quiet).
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--health") {
        let addr: SocketAddr = logged(startup::env_or(
            "SCP_RELAY_BIND_ADDR",
            SocketAddr::from(([127, 0, 0, 1], 9000)),
        ))?;
        return if startup::health_check(addr).await {
            Ok(())
        } else {
            Err(Failed)
        };
    }

    logged(startup::init_tracing())?;

    let backend = logged(startup::backend_choice_from_env("cloud-blobs"))?;
    let shutdown = logged(shutdown::shutdown_signal().map_err(startup::StartupError::from))?;
    let (handle, _local_addr, _storage) =
        logged(startup::start_relay_from_env(fence, backend).await)?;

    // Start Prometheus metrics HTTP server on a separate port (#1467).
    let metrics_port = logged(startup::env_or("SCP_RELAY_METRICS_PORT", 9001u16))?;
    let metrics_addr: SocketAddr = SocketAddr::from(([0, 0, 0, 0], metrics_port));
    let metrics_handle = spawn_metrics_server(metrics_addr).await;

    // Wait for shutdown signal (SIGINT / SIGTERM).
    shutdown.await;

    tracing::info!("shutdown signal received, stopping relay");
    if let Some(h) = metrics_handle {
        h.abort();
    }
    handle.shutdown();
    tracing::info!("relay stopped");
    Ok(())
}

/// A run that stopped on a failure it already printed; [`main`] exits 1 on it.
struct Failed;

/// Returns the value inside `result`, or prints its [`startup::StartupError`]
/// to stderr and returns [`Failed`].
///
/// The `startup` library returns every failure to this binary, and this
/// function is where a failure becomes [`Failed`]. The error goes to stderr
/// because tracing may not be installed yet, or may write elsewhere.
fn logged<T>(result: Result<T, startup::StartupError>) -> Result<T, Failed> {
    result.map_err(|e| {
        eprintln!("error: {e}");
        Failed
    })
}

// ---------------------------------------------------------------------------
// Prometheus metrics (#1467)
// ---------------------------------------------------------------------------

/// Spawns a minimal axum HTTP server serving `/metrics` in Prometheus text
/// format. Returns the task handle so the caller can abort on shutdown.
///
/// Uses `metrics-exporter-prometheus` as the global recorder. If the metrics
/// port cannot be bound, a warning is logged and `None` is returned.
async fn spawn_metrics_server(addr: SocketAddr) -> Option<tokio::task::JoinHandle<()>> {
    use axum::response::IntoResponse;

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _ = metrics::set_global_recorder(recorder);

    let app = axum::Router::new().route(
        "/metrics",
        axum::routing::get(move || {
            let h = handle.clone();
            async move {
                let body = h.render();
                (
                    axum::http::StatusCode::OK,
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4",
                    )],
                    body,
                )
                    .into_response()
            }
        }),
    );

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(
                addr = %addr,
                error = %e,
                "failed to bind metrics server; metrics endpoint unavailable"
            );
            return None;
        }
    };

    let bound_addr = listener.local_addr().unwrap_or(addr);
    tracing::info!(addr = %bound_addr, "metrics server listening");

    Some(tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    }))
}
