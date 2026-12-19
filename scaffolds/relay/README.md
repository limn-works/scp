# SCP Relay Scaffold

Minimal standalone SCP relay server using `scp-transport`'s `RelayServer`. Accepts WebSocket connections from any SCP client and handles PUBLISH, SUBSCRIBE, QUERY, and DELETE operations with SQLite-backed blob storage.

## Prerequisites

- Rust toolchain (see root `rust-toolchain.toml`)
- Clone the SCP repository (this scaffold uses path dependencies)

## Build and Run

The scaffold commits no `Cargo.lock`, so copy the repository's lockfile in first; the build then uses the dependency versions the workspace pins, as CI does. A copy outside the repository resolves its own dependency versions.

```bash
cd scaffolds/relay
cp ../../Cargo.lock .
SCP_RELAY_URL=ws://127.0.0.1:9000/scp/v1 cargo run
```

`SCP_RELAY_URL` is required: it is the relay's public URL, from which the relay derives its reserved push routing ID (spec §10.7.1). Without it the relay exits 1. The relay binds to `0.0.0.0:9000` by default. Override the address in `src/main.rs` or adapt it to read from environment variables.

Set log level via `RUST_LOG`:

```bash
RUST_LOG=debug SCP_RELAY_URL=ws://127.0.0.1:9000/scp/v1 cargo run
```

## What This Does

1. Configures a `RelayConfig` with connection limits, rate limiting, and blob storage parameters
2. Opens a SQLite blob store at `./scp-relay.db` for persistent message storage
3. Starts a WebSocket relay server on the configured bind address
4. Handles graceful shutdown on Ctrl+C or SIGTERM

## Next Steps

- **TLS termination**: Put the relay behind a reverse proxy (nginx, Caddy) with TLS certificates, or run a full node through `scp_node::Node::start(NodeConfig { .. })` with `TlsMode::Acme`, which handles ACME provisioning automatically
- **Monitoring**: Add a health check endpoint by probing the bind address with TCP connect
- **Blob backend**: Switch from SQLite to PostgreSQL (`postgres-blob` feature) or S3 (`s3-blob` feature) for distributed deployments
- **systemd**: Deploy as a systemd service with `Type=notify` and `ExecStop=/bin/kill -SIGTERM $MAINPID`
- **Full node**: For relay + DID identity + HTTP endpoints (`.well-known/scp`, broadcast projection), call `scp_node::Node::start(NodeConfig { .. })` -- see `templates/personal-relay` and `crates/scp-node/src/main.rs` for the full pattern
