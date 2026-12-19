# SCP Rust Client Scaffold

A minimal Rust binary that uses `scp-core` directly, on production components only. It enables no `testing` feature and calls no test-only constructor.

## What it does today

The client opens its encrypted storage directory and looks for a stored identity. No build can create an identity today. Creating one needs a substrate that holds the next-set keys apart from the device, as `09-security-model.md` §9.7.4.1 item 3a requires, and none ships. So every production creation path fails closed with `IdentityError::NoIndependentSubstrate`, code `SCP-IDENT-1100` (`03-identity.md` §3.10.10). The client reaches the same refusal, prints it, and exits 1:

```text
error: SCP-IDENT-1100: no substrate satisfies the independent-residence requirement for next-set keys (security model 9.7.4.1 item 3a), so identity creation fails closed. This storage directory holds no identity, and creating one is the step that fails closed (03-identity.md 3.10.10)
```

`tests/no_identity.rs` runs the built binary on an empty directory and checks that exit code and that line.

## What it does once an identity can be created

When an identity is stored under the directory's `scp/identity` key (`17-persistence-and-storage.md` §17.3), the client:

1. Loads the record. It refuses a record that does not decode or whose DID document names another DID. It also refuses a `#0`, `#active` or `#agent` key that custody lacks, a DID that does not derive from the `#0` key, and a document whose verification method is missing or carries another key.
2. Builds a `Supervisor` through `Supervisor::with_providers_and_journal`. The providers are:
   - MLS through `NodeMlsFactory`.
   - A `RelayTransportProvider` over a connection to `SCP_CLIENT_TRANSPORT_URL`.
   - The Merkle event log and context snapshots over the `mls/` SQLCipher store.
   - The saga journal through `DurableProviders::from_handle`.
   - The identity's own custody as its wrapping-key source.
   - Governance key resolution over a second connection to the same server and the Mainline DHT.
3. Creates an encrypted context hosted on that server.
4. Signs and sends one message with the `#active` key.

The unit tests in `src/main.rs` cover each refusal of step 1 and two failures of step 2: an unset URL and a refused connection. They also cover a plaintext URL to a non-loopback host, which the transport refuses (`10-infrastructure-and-self-hosting.md` §10.12.6).

The record format is the one `scp-node` writes for its own identity. Main exposes no public function that loads it: `scp-node` keeps its loader inside the crate, and the SDK bridges load identities through their own registries. So `load_identity` in `src/main.rs` is new code written for this scaffold.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SCP_CLIENT_STORAGE_PATH` | `scp-client-data` | Storage directory. It holds `.key` (the SQLCipher key), the root database with `scp/identity`, `custody/` and `mls/`. |
| `SCP_CLIENT_TRANSPORT_URL` | none | The `wss://` URL of the server that hosts the context. `ws://` is accepted only for a loopback host. The client reads it only after an identity loads. |

## Build and run

Clone the SCP repository; this scaffold uses path dependencies.

```bash
cd scaffolds/rust-client
cargo run
cargo test
```

The storage helpers (`validate_storage_path`, `resolve_storage_key_file`, `open_sqlite`, `build_pkarr_client`, `colocated_document_vm_key_resolver`) come from `scp_node::self_host`.
