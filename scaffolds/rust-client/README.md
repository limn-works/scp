# SCP Rust Client Scaffold

A minimal Rust binary that uses `scp-core` directly, on production components only. Its build enables no `testing` feature and calls no test-only constructor; only its tests do, through a dev-dependency.

## What it does today

The client opens its encrypted storage directory and asks `create_identity` for its participant identity. No build can create an identity today. Creating one needs a pre-rotation custody on a substrate independent of the device's keys, as `09-security-model.md` §9.7.4.1 item 3a requires, and none ships. `create_identity` is therefore a stub that fails closed with `IdentityError::NoIndependentSubstrate`, code `SCP-IDENT-1100` (`03-identity.md` §3.10.10); story SCP-311 ships the production custody it waits on. The client prints the error and exits 1:

```text
error: SCP-IDENT-1100: no substrate satisfies the independent-residence requirement for next-set keys (security model 9.7.4.1 item 3a), so identity creation fails closed
```

`tests/no_identity.rs` runs the built binary and checks the exit code, the `error: SCP-IDENT-1100:` prefix, and an empty stdout.

## What it does once an identity can be created

`run_session` takes the identity as a parameter and:

1. Builds a `Supervisor` through `Supervisor::with_providers_and_journal`. The providers are:
   - MLS through `NodeMlsFactory`.
   - A `RelayTransportProvider` over a connection to `SCP_CLIENT_TRANSPORT_URL`.
   - The Merkle event log and context snapshots over one `ProtocolRepository` on the `mls/` SQLCipher store.
   - The saga journal through `DurableProviders::from_handle` on the same store.
   - The identity's own custody as its wrapping-key source.
   - Governance key resolution over a second connection to the same server and the Mainline DHT.
2. Creates an encrypted context hosted on that server.
3. Signs and sends one message with the `#active` key. The client is the context's only member, and a send into an encrypted context with no other member addresses no one, so the runtime publishes nothing and the send succeeds. The message reaches a member who joins before the send.
4. Tears down on every exit after step 1: flushes every context snapshot, drains the `Supervisor` (ADR-049 Decision 16), and closes the `mls/` store in the drain's after-drain step, which runs only once every task the `Supervisor` tracks has exited. A drain that misses its deadline returns before the store closes. The flush comes first because it reports a snapshot write that did not land; the context's own write as it exits only logs one.

The tests in `src/main.rs` run steps 1, 2 and 4, and step 3's call, against a relay started in the test process, as an identity that a test-only pre-rotation custody creates. Creating the context and sending the message resolve no DID through the DHT, so the tests need no network.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SCP_CLIENT_STORAGE_PATH` | `scp-client-data` | Storage directory. It holds `.key` (the SQLCipher key, unless `SCP_STORAGE_KEY` is set), `custody/` and `mls/`. |
| `SCP_STORAGE_KEY` | none | The SQLCipher key as 64 hex characters. When set, it replaces `.key`; `scp_node::self_host::resolve_storage_key` reads it first. |
| `SCP_CLIENT_TRANSPORT_URL` | none | The `wss://` URL of the server that hosts the context. `ws://` is accepted only for a loopback host (`10-infrastructure-and-self-hosting.md` §10.12.6). The client reads it only once it has an identity. |

## Build and run

Clone the SCP repository; this scaffold uses path dependencies. It commits no `Cargo.lock`, so copy the repository's lockfile in first; the build then uses the dependency versions the workspace pins, as CI does. A copy outside the repository resolves its own dependency versions.

```bash
cd scaffolds/rust-client
cp ../../Cargo.lock .
cargo run
cargo test
```

The storage helpers (`validate_storage_path`, `resolve_storage_key`, `open_sqlite`, `build_pkarr_client`, `colocated_document_vm_key_resolver`) come from `scp_node::self_host`.
