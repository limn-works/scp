# Rust Standards

Rust coding standards, safety rules, linting, formatting, testing, and CI for the SCP core crates. For workspace layout, dependency map, and error type definitions, see `.docs/scaffold/rust.md`. References `sdk-common.md` for cross-language invariants and `conventions.md` for git/branch conventions.

## Toolchain

| Tool | Version | Purpose |
|------|---------|---------|
| Rust edition | 2024 | Language edition (all crates) |
| rustc, cargo, clippy, rustfmt | the `channel` in `rust-toolchain.toml` | Compiler, build system, linter, formatter |
| cargo-deny | latest | Dependency license/advisory audit |
| cargo-nextest | latest | Test runner (parallel, better output) |

**`rust-toolchain.toml` is the one place this repository names a Rust version, and this
table names none.** A version written here would be a second declaration that could
disagree with the pin, which is the defect the single-source design removes. Every consumer
derives the version from that file:

| Consumer | How it reads the pin |
|----------|----------------------|
| `cargo`, `rustup` | natively, for any command run inside the repository; rustup installs the `channel`, `components`, and `targets` the file names on first use |
| `Dockerfile` | copies the file into the builder image before the first cargo command; the base tag names a Debian release only |
| `templates/personal-relay/README.md` | its `COPY . .` brings the file into the image, for the same reason |

`fuzz/rust-toolchain.toml` names the nightly the standalone fuzz crate needs, because
cargo-fuzz does not run on stable. rustup applies the toolchain file of the directory a
command runs in, so every documented fuzz command runs from inside `fuzz/` and names no
channel; the fuzz check in `.github/workflows/ci.yml` does the same with
`working-directory: fuzz`. `.github/workflows/fuzz.yml` runs `cargo fuzz --fuzz-dir fuzz`
from the repository root so its corpus-cache paths and its command paths agree, so it reads
the channel out of the file in one job and passes that output to the others.

**mise names no Rust version and installs no Rust toolchain.** mise exports one
`RUSTUP_TOOLCHAIN` for every command it runs, computed from the directory the shell sat in,
and that variable overrides a toolchain file entirely — channel, components, and targets
alike. This repository resolves two compilers by directory, so one exported value cannot
serve both: a mise Rust version source puts every command in `fuzz/` on the workspace's
stable pin, where cargo-fuzz's `-Z` flags are rejected. rustup resolves both with no
variable involved, `README.md` lists rustup among the prerequisites, and
`scripts/check-toolchain-wiring.sh` fails when `.mise.toml` names a Rust version source
again. A `RUSTUP_TOOLCHAIN` exported from anywhere else still overrides both files:
`scripts/check-resolved-rustc.sh` compares `rustc --version` against the workspace pin, and
`scripts/check-toolchain-wiring.sh`, `scripts/hooks/pre-commit`, and
`scripts/setup-toolchain.sh` each run it; `fuzz/build.rs` fails the fuzz build when that
crate resolves a compiler `fuzz/rust-toolchain.toml` does not name.

To raise the version: edit `channel` in `rust-toolchain.toml`, run the CI clippy command,
and fix everything the new release reports in that same pull request. rustup downloads the
new toolchain the first time a cargo command runs in the repository. Never lower the pin to
make a new lint disappear.

Before the pin existed, every CI workflow installed `dtolnay/rust-toolchain@stable`, which
resolves to whichever stable release exists on the morning a job runs. Rust 1.98.0 shipped
on 2026-08-20 with two new lints — one warn-by-default `style` lint and one `pedantic` lint,
so no group setting would have avoided it — and the `Rust / clippy` required check failed on
every branch overnight while local runs on 1.97.1 reported a clean pass. See
`.docs/lessons/pin-the-rust-toolchain-or-ci-drifts-from-local.md`.

`scripts/check-toolchain-wiring.sh` checks the four properties the derivation cannot
supply.

First, that every file Docker builds from a `rust` base image carries the ASSERT-PINNED-RUSTC
block: the base tag names a Debian release and no compiler, so the copied-in file is what
selects the version, and those three lines make the build compare the compiler it resolved
against the channel that file names. A container build without them compiles on whatever
the image ships and succeeds.

The gate decides which files Docker builds by path, through two rules. A basename Docker
builds is one: `Dockerfile`, `Dockerfile.<suffix>`, `<prefix>.Dockerfile`, and the three
`Containerfile` spellings. Prose the gate's own BUILT_FROM_DOCUMENTATION list names is the
other, and `templates/personal-relay/README.md` is the entry there, because that document
tells an operator to save its container block and build it. Prose that only quotes a
container build carries no assertion; when such a document holds a `FROM` line naming a
rust image, its author lists it in the gate's QUOTES_A_CONTAINER_BUILD instead, and the gate
fails on a file neither list names. Writing a container build under a name outside the first
rule is therefore still caught, and quoting a Dockerfile in an architecture decision record
or a runbook no longer forces the author to break the quotation.

That classification search matches a whole `FROM` instruction, written to Dockerfile's
grammar for it: an optional flag, an image reference, an optional tag or digest, an
optional `AS <name>`, and then the end of the line. The end-of-line anchor keeps English
prose out. Docker permits nothing after the image reference but `AS <name>`, so a Markdown
line reading "from rust sources by uniffi." cannot be a FROM instruction, and an earlier
expression that stopped at the image reference failed the gate on exactly that sentence.

Second, that every workflow whose jobs a paths filter guards routes a change to the jobs
that build from it. Each job that compiles a crate of this workspace is guarded by
`if: needs.changes.outputs.<lane> == 'true'`, and a skipped job reports success rather than
absence: the `ci` job that aggregates every other job's result counts a skip as a pass, and
so does branch protection. An unrouted change therefore merges with every job that reads it
skipped. In `.github/workflows/ci.yml` the pin decides seven lanes, not one:

| Lane | The jobs it guards whose behaviour the pin decides |
|--------|----------------------------------------------------|
| `rust` | `rust-fmt`, `rust-clippy`, `rust-test`, `rust-test-optional-features`, `rust-test-macos`, `rust-test-napi-production`, `rust-shipped-napi-addon`, `rust-build-pyo3-production`, `rust-test-pyo3-production`, `rust-build-pyo3-wheel-features`, `rust-build-uniffi-production`, `rust-build-uniffi-library`, `rust-doc`, `rust-doctest`, `rust-deny`, and `docker-image` |
| `python` | `pyo3-module` runs `maturin develop --profile ci-bridge`, `pyo3-module-macos` runs `scripts/macos-python-module.sh compile`, `napi-addon` runs `cargo build -p scp-ffi-napi --profile ci-bridge`, `xcframework` runs `bindings/swift/build-xcframework.sh --dev --profile ci-bridge`, and `uniffi-cdylib-linux` runs `cargo rustc -p scp-ffi-uniffi --lib --crate-type cdylib --features testing`; `python-test`, `bridge-parity`, `kotlin-test`, `kotlin-release-jars`, `bridge-parity-kotlin` and `bridge-parity-swift` download what those producers upload; `rust-build-pyo3-wheel-features` (also on the `rust` lane) builds `scp-ffi` with the wheel's `[tool.maturin] features` |
| `typescript` | `napi-addon` runs `cargo build -p scp-ffi-napi --profile ci-bridge` and `pyo3-module` runs `maturin develop --profile ci-bridge`; `typescript-check` downloads the NAPI addon and `bridge-parity` downloads both |
| `typescript-wasm` | `typescript-wasm-check` runs `wasm-pack build` from the repository root |
| `scaffold-typescript-web` | `scaffold-typescript-web-check` builds `bindings/typescript-wasm`, which runs that same `wasm-pack build` |
| `kotlin` | `uniffi-cdylib-linux` runs `cargo rustc -p scp-ffi-uniffi --lib --crate-type cdylib --features testing` and `pyo3-module` runs `maturin develop --profile ci-bridge`; `kotlin-test` and `kotlin-release-jars` download the first upload and `bridge-parity-kotlin` downloads both |
| `swift` | `xcframework` runs `bindings/swift/build-xcframework.sh --dev --profile ci-bridge`, which calls `cargo rustc`, and `pyo3-module-macos` runs `scripts/macos-python-module.sh compile`, which does too; `swift-build-test` downloads the XCFramework and `bridge-parity-swift` downloads both |

Rather than list the pin in seven filters, the `changes` job declares one `toolchain`
filter and ORs it into every lane's output, so the workflow names each file that filter
holds once. That filter holds two: `rust-toolchain.toml`, and `.cargo/**`, because cargo
reads a `.cargo/config.toml` out of every ancestor of the directory a command runs in, and
this repository's root one sets the rustflag that selects getrandom's wasm backend. The
gate reads the set of outputs out of the workflow, so a lane added later without the OR
fails it.

`.github/workflows/docs.yml` carries the same two pieces for the same reason: its
`rust-docs` job runs `cargo doc --workspace --document-private-items`, which compiles every
crate on the pinned compiler, and it runs rustdoc over the whole workspace while the root
`Cargo.toml` forbids `rustdoc::broken_intra_doc_links` in every member (job `rust-doc` in
`.github/workflows/ci.yml` runs the same command and is the one a merge waits on). The
gate enumerates the workflows it checks from the tree — each tracked file under
`.github/workflows/` whose extension GitHub Actions runs and that declares a
`dorny/paths-filter` step — so a paths-filtered workflow added later is covered without
anyone editing the gate. A workflow that narrows itself with `on: pull_request: paths:`
instead needs no `toolchain` filter: a required check whose workflow never starts stays
pending and blocks the merge, so that mechanism fails closed on its own.

The gate also enumerates two populations of file and requires each member to be routed by
an entry of the `rust` or `toolchain` filter, or declared in the gate's own list of files
no compile reads: every root-level file, and — derived from cargo's documented
configuration discovery — every `.cargo/config.toml` and `.cargo/config` in the tree at any
depth. Both populations share the criterion that a pull request editing one member and
nothing else is rare, so an omitted entry stays invisible. A file added to either
population fails the gate until someone classifies it. The `fuzz` lane is exempt from the
pin: `fuzz-build` runs `cargo check` with `working-directory: fuzz`, where rustup resolves
`fuzz/rust-toolchain.toml`, and the `fuzz` filter's `fuzz/**` entry covers that file.

Third, that `.mise.toml` names no Rust version source, for the reason the mise paragraph
above states. The gate parses that file with `tomllib` and asks whether the `tools` table
holds a `rust` key, rather than matching a line: TOML reaches one key many ways, and mise
2026.2.22 resolves `rust` to the same version through all eight of `rust = "…"`,
`rust = { version = "…" }`, `"rust" = "…"`, `[tools.rust]`, `[tools."rust"]`,
`tools.rust = "…"`, `rust.version = "…"`, and `rust = ["…"]`. The line matcher the check ran
before read four of the eight and reported OK for the other four.

Fourth, that the compiler this shell resolves is the version the pin names. The first three
checks read files, and `RUSTUP_TOOLCHAIN` lives in the environment, so a shell carrying it
passes all three while every local `cargo clippy` runs on a compiler this repository does
not name. `scripts/check-resolved-rustc.sh` holds that comparison, and
`scripts/hooks/pre-commit` and `scripts/setup-toolchain.sh` run the same file, so one place
states the criterion. It fails on the variable holding any value, because rustup applies the
variable in place of the whole toolchain file and `RUSTUP_TOOLCHAIN=1.98.0` therefore drops
the 13 targets the file lists while resolving the pinned version. It then compares
`rustc --version` against the channel.

rustup's shim installs the toolchain a directory selects the first time a compiler runs
there, and installing this pin's 13 targets downloads about 2 GB, so the script skips that
comparison in the one state where running `rustc` triggers the download — which is also the
one state where no compiler has answered in the directory and none can disagree. It proves
that state from five facts, each read out of rustup's own directory or off disk: `rustup`
answers on PATH; `rustc` answers on PATH, reads the same bytes as `rustup`, and the symlink
chain from the `rustup` on PATH ends on a file named `rustup`, which is how rustup installs
its proxies and how no other dispatcher installs its shims; `RUSTUP_TOOLCHAIN` holds
nothing; `rustup override list` exits 0 and names no directory holding this one; and
`rustup toolchain list` exits 0 and holds no entry for the channel. When any one of the five
fails, running `rustc` reports a version and downloads nothing, so the script runs it and
compares.
Four of the five close a fail-open an earlier revision shipped: `rustup override set`
selects a toolchain for a directory and its children ahead of the toolchain file; a `rustc`
some other installer put ahead of `~/.cargo/bin` on PATH never consults rustup at all; a
mise shim links both names to the `mise` binary, which reads mise's configuration files
each time the shim runs and exports `RUSTUP_TOOLCHAIN` into the compiler it executes, an
environment the script's own read of the variable never sees; and a rustup whose
subcommands exit 1 printing nothing — every shimmed command in a directory whose
`.mise.toml` mise has not trusted, which is where a fresh `git worktree add` starts —
satisfies an "empty list" read through the emptiness of its failure. In each state a
compiler the pin does not name answers, or no compiler can answer at all, while rustup's
toolchain list shows no pinned entry. The script prints whether it compared or skipped.

mise is one source of that variable and not the only one. **Every agent worktree under
`.claude/worktrees/` sits inside the repository root, and mise loads a configuration file
from every ancestor directory, so a `.mise.toml` in the shared checkout that names a Rust
version re-exports `RUSTUP_TOOLCHAIN` into every worktree beneath it — including worktrees
whose own `.mise.toml` names none.** `mise tool rust` prints the file a value came from
under `Config Source`.

The `Dockerfile` base tag selects a Debian release, so keep the builder stage and the
runtime stage on the same one. The builder reads `rust:slim-bookworm` and the runtime reads
`debian:bookworm-slim`, which are both Debian 12. Writing `rust:slim` instead would select
Debian 13, and because glibc is backward compatible only, a binary the builder linked
against that release's glibc 2.41 fails to exec against Debian 12's glibc 2.36.

## Safety Rules

```rust
#![forbid(unsafe_code)]
```

Every crate sets `#![forbid(unsafe_code)]` at the crate root. Unsafe code is forbidden across the entire workspace, with three exceptions, and each exception documents every `unsafe` block with a `// SAFETY:` comment explaining the invariant:
- an FFI bridge crate that requires unsafe (e.g., cbindgen C ABI);
- `crates/scp-alloc`, the wiping global allocator, whose crate root sets `#![deny(unsafe_code)]` and allows unsafe only on its `GlobalAlloc` implementation and on the wipe routine that implementation calls;
- `crates/scp-sqlite-pools`, which turns SQLite's page-cache bulk block and lookaside pool off, and checks that no page-cache buffer slot has held a page, for every SQLCipher connection SCP's Rust crates open on a database SCP stores data in (§17.6 of the persistence spec), whose crate root sets `#![deny(unsafe_code)]` and allows unsafe only on its calls into SQLite's C API (`sqlite3_config`, `sqlite3_db_config`, `sqlite3_db_status`, `sqlite3_status64`) and on the C library calls of its exit fence (§17.6 of the persistence spec, Connections at Process Exit): `__cxa_atexit`, `dladdr`, `dlopen`, `dl_iterate_phdr`, `_dyld_get_image_header`, `getpid`, `syscall(SYS_gettid)`, `pthread_threadid_np`, `write`, and `_exit`; on libcrypto's `OPENSSL_init_crypto`, which the fence's constructor calls with `OPENSSL_INIT_NO_ATEXIT` on every target other than Apple (§17.6 of the persistence spec, Connections at Process Exit); on the weak reference to the fence state that `__cxa_atexit` hands back to the exit handler, which the handler upgrades, and its reclaim when the registration is refused; and on `ConnectionGuard`'s dereference of its pointer to the connection inside the slot mutex it holds, because `MutexGuard::filter_map` is unstable on the pinned toolchain.

`crates/scp-alloc/src/lib.rs` holds the workspace's one `#[global_allocator]` static. The crate root of each shipped binary and cdylib (`scp-node`, `scp-relay`, `scp-ffi`, `scp-ffi-napi`, `scp-ffi-uniffi`, and `scp-client-wasm`) links that static with `use scp_alloc as _;` and defines no global allocator of its own, because §9.15 of the security-model spec (freed heap memory) requires every shipped artifact to wipe each heap block before freeing it. The relay template `templates/personal-relay` and the relay scaffold `scaffolds/relay` link it the same way.

Additional enforced rules:
- No `unwrap()` or `expect()` in library code — use `?` with typed errors
- No `panic!()` in library code — return `Result` instead
- No `println!()` — use `tracing` for all output
- No `std::sync::Mutex` — use `tokio::sync::Mutex` for async contexts
- No blocking I/O in async functions — use `tokio::fs`, `tokio::net`, etc.

## Error Types

Every crate defines errors via `thiserror`, following the hierarchy in `sdk-common.md`. See `.docs/scaffold/rust.md` for the full enum definition and variant structure.

## Clippy Configuration

`.clippy.toml` at workspace root sets the thresholds (`cognitive-complexity-threshold = 25`, plus the stack-size and future-size thresholds) and the workspace `disallowed-methods` bans.

Clippy reads only the nearest configuration file. A crate-level `clippy.toml` therefore replaces the workspace file for that crate and repeats every workspace entry it keeps, as `crates/scp-runtime-core/clippy.toml` does; every runtime crate carries a byte-identical copy, which `scripts/check-runtime-clippy-config.sh` enforces. An exemption from a workspace ban is a crate-level `clippy.toml`, never an `#[allow]`.

P-256 arithmetic is confined by `deny.toml`, not by clippy: its `[bans]` table lets only `scp-crypto` and the upstream wrapper crates depend on `p256`, `elliptic-curve` and `primeorder`, so no other workspace crate can name a P-256 point, scalar or ECDH item. Every P-256 scalar multiplication on a peer point goes through `scp_crypto::p256::ecdh_p256`, whose peer is a `P256PublicKey`; the one constructor that takes bytes is `from_sec1`, which applies the `09-security-model.md` §9.5 point validation.

`Cargo.toml` workspace-level lint configuration:

```toml
[workspace.lints.clippy]
all = "warn"
pedantic = "warn"
nursery = "warn"
cargo = "warn"
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
todo = "deny"
unimplemented = "deny"
```

## Rustfmt Configuration

`rustfmt.toml` at workspace root:

```toml
edition = "2024"
max_width = 100
tab_spaces = 4
use_field_init_shorthand = true
use_try_shorthand = true
# imports_granularity = "Crate"      # Requires nightly rustfmt
# group_imports = "StdExternalCrate" # Requires nightly rustfmt
```

`imports_granularity` and `group_imports` are the desired import style but require nightly rustfmt. They are commented out in `rustfmt.toml` and enforced by convention and code review until stabilized. Follow the grouping order from `conventions.md` manually: std, external, local.

## Testing

### Unit tests

- Tests live in `#[cfg(test)] mod tests { }` blocks within source files
- Use `proptest` for property-based testing on all crypto operations
- Use `tokio::test` for async test functions

### Integration tests

- Live in `tests/` directory at crate root
- One file per integration scenario
- Phase integration tests (see ADR phase documents) live in `tests/integration/`

### Property-based testing (proptest)

Required for:
- All crypto operations (MLS encrypt/decrypt roundtrip, signature verify, HKDF derivation)
- Envelope serialization/deserialization roundtrip
- Event log Merkle proof verification
- UCAN attenuation chain validation
- Bucket padding roundtrip

```rust
use proptest::prelude::*;

proptest! {
    #[test]
    #[allow(clippy::unwrap_used)]  // proptest requires infallible runtime setup
    fn encrypt_decrypt_roundtrip(plaintext in any::<Vec<u8>>()) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let group = create_test_group().await;
            let ciphertext = encrypt(&group, &plaintext).await.unwrap();
            let decrypted = decrypt(&group, &ciphertext).await.unwrap();
            prop_assert_eq!(plaintext, decrypted);
            Ok(())
        })?;
    }
}
```

### Fuzzing (cargo-fuzz)

SCP uses cargo-fuzz (libFuzzer) for parser safety and security invariant testing at trust
boundaries. The fuzz crate lives at `fuzz/` (repo root) — a **standalone crate, not a
workspace member**. Every `cargo fuzz` command runs from inside `fuzz/`, on the dated nightly
that `fuzz/rust-toolchain.toml` pins, because some nightlies reject openmls 0.9.0's prelude
glob re-export (E0365). The exception is `.github/workflows/fuzz.yml`, whose `cargo fuzz`
commands run from the repository root with `--fuzz-dir fuzz` and name that same nightly
explicitly as `cargo +<channel>`, the channel its `toolchain` job reads from
`fuzz/rust-toolchain.toml`:

```sh
cd fuzz && cargo fuzz list          # list all 43 targets
cd fuzz && cargo fuzz run <target> \
  -- -dict=fuzz/dicts/<dict> -max_total_time=60    # run one target locally
cd fuzz && cargo check              # compile-check (no fuzzing)
```

**Tier strategy** (ADR-045):

| Tier | Focus | Input strategy | CI |
|------|-------|----------------|-----|
| T1 — Wire parsers | B1 relay wire, B2 post-MLS | Raw bytes + dictionary | Nightly, 15 min |
| T2 — Content trust | B2 content, B3 resolution | Raw bytes + dictionary | Nightly, 5 min |
| T3 — Invariants | Security properties, roundtrips | Raw bytes or `Arbitrary` | Local/manual |
| T4 — Deep validation | Paths requiring semantic validity | `Arbitrary` + real crypto | Local/manual |

**When to add a new fuzz target:**

1. A new type has a `from_bytes` or `from_str` entry point at a trust boundary (B1/B2/B3).
   → Add a Tier 1 or Tier 2 raw-bytes target.
2. A security invariant (I1–I10 in `fuzz/README.md`) is not yet covered by any target.
   → Add a Tier 3 or Tier 4 target.
3. A new enum variant or struct field is added to a fuzzed type.
   → Update the corresponding dictionary in `fuzz/dicts/`.

**Do NOT use `Arbitrary` for parser targets (T1/T2).** Raw bytes give libFuzzer direct
mutation-coverage feedback. `Arbitrary` wrappers cause the fuzzer to mutate the Arbitrary
encoding rather than the parser input, breaking coverage guidance. See ADR-045, the
fuzzing infrastructure decision (`.docs/adrs/phase-6.md`).

**Do NOT replicate private production functions in fuzz targets.** Replicas drift silently.
Prefer promoting the function to `#[doc(hidden)] pub` so the fuzz target calls the real
implementation. See `.docs/lessons/fuzz-replica-production-type-drift.md`.

**Size-gate before deserialization.** Any `from_bytes` function on a type with
`#[serde(flatten)]` fields MUST check `data.len() > MAX_SIZE` before calling
`rmp_serde::from_slice`. See `.docs/lessons/serde-flatten-rmpv-value-buffering.md`.

See `fuzz/README.md` for the full target inventory, crash workflow, and corpus management.
See `fuzz/AGENTS.md` for agent-facing conventions.

### Test naming

```rust
#[test]
fn create_group_returns_group_with_one_member() { }

#[test]
fn encrypt_rejects_empty_plaintext() { }

#[test]
fn remove_member_advances_epoch() { }
```

Format: `{action}_{condition_or_expected_result}`.

## Async Patterns

- All I/O-bound operations are `async`
- Use `tokio::spawn` for concurrent tasks
- Use `tokio::select!` for racing futures
- Use `futures::StreamExt` for stream operations
- Cancellation safety: all async functions must be cancellation-safe or documented as not
- Blocking file work runs on the blocking pool. An async function that opens, reads, writes or syncs a file, or runs a key derivation, hands that work to `spawn_blocking` and awaits it, because inline it stalls every task scheduled on the same worker thread for as long as the call takes. A type whose construction blocks exposes the async open and keeps the synchronous body private, so no async caller can reach the blocking body (`FileKeyCustody::open`). A loader that reads files on behalf of an async caller is itself async and does the reads on the pool (`BlobStorageBackend::sqlite`, `startup::push_selection_from_env`). A type that keeps a runtime for later blocking work takes its `tokio::runtime::Handle` as a constructor argument instead of reading `Handle::current()` (ADR-052).
- A future dropped while its blocking task runs leaves that task running. A blocking task that mints state only its caller would own, such as a key whose handle the caller returns, undoes that state when the caller is gone (`FileKeyCustody::generate`).

## Documentation

- All public items have `///` doc comments
- Crate-level docs in `src/lib.rs` with `//!`
- Module-level docs in `mod.rs` with `//!`
- Examples in doc comments use ```` ```rust ```` blocks that compile (`cargo test --doc`)
- Cross-reference ADRs in doc comments: `/// See ADR-001 for MLS wrapper design.`

## CI Commands

```bash
# Format check
cargo fmt --all -- --check

# Lint
cargo clippy --workspace --all-targets --features scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime/saga-witness-test-mint,scp-ffi/outlet-capability-test-grant,scp-ffi-napi/outlet-capability-test-grant,scp-ffi-uniffi/outlet-capability-test-grant -- -D warnings

# Lint the optional network transports, which --workspace leaves off.
cargo clippy -p scp-transport --features quic,http3,udp,coap,nostr,webrtc --all-targets -- -D warnings
cargo clippy -p scp-node --features quic,http3,upnp,testing --all-targets -- -D warnings

# Lint scp-platform's and scp-testing's optional features.
cargo clippy -p scp-platform --features apple,sync,sqlite,filesystem,file,encrypting,testing --all-targets -- -D warnings
cargo clippy -p scp-testing --features sync,combined --all-targets -- -D warnings

# Lint the PostgreSQL and S3 blob backends. scp-node and scp-relay compile them
# only under their off-by-default `cloud-blobs` feature, so the --workspace
# command above compiles neither `crates/scp-transport/src/native/postgres_blob.rs`
# nor `s3_blob.rs`. Each binary gets its own command because cargo unifies
# scp-transport's features across every package one invocation builds.
cargo clippy -p scp-transport --features sqlite-blob,redb-blob,postgres-blob,s3-blob,startup --all-targets -- -D warnings
cargo clippy -p scp-node --features cloud-blobs,testing --all-targets -- -D warnings
cargo clippy -p scp-relay --features cloud-blobs --all-targets -- -D warnings

# Lint scp-transport's push, cache, SQLCipher, relay-persistence and UPnP
# stores, which compile only under their own features.
cargo clippy -p scp-transport --features push-store --all-targets -- -D warnings
cargo clippy -p scp-transport --features push-store,testing --all-targets -- -D warnings
cargo clippy -p scp-transport --features combined,local-cache,push-store,relay-persistence,testing,upnp --all-targets -- -D warnings

# Lint scp-node's library without its default `node-bin` feature, the build
# each FFI bridge and scp-testing resolves: no Prometheus exporter, no startup
# utilities, no redb backend, and no binary.
cargo clippy -p scp-node --no-default-features --lib -- -D warnings
cargo clippy -p scp-node --no-default-features --features testing --all-targets -- -D warnings

# Build (all crates)
cargo build --workspace

# Test (all crates)
cargo nextest run --workspace

# Test the backend selection of each binary's `cloud-blobs` build, and the
# scp-transport startup tests with every blob backend compiled. The --workspace
# command above compiles neither cloud backend. scp-node's command adds
# `testing`, the only build that compiles `--ephemeral`.
cargo nextest run --no-tests=fail -p scp-node --features cloud-blobs,testing --test storage_backend_selection
cargo nextest run --no-tests=fail -p scp-relay --features cloud-blobs --test storage_backend
cargo nextest run --no-tests=fail -p scp-transport --features sqlite-blob,redb-blob,postgres-blob,s3-blob,startup --lib startup::tests

# Doc tests. The `--features` list is `DOC_FEATURES` of job `rust-doctest`; without
# the two `cloud-blobs` features, the command compiles no doctest in
# `postgres_blob.rs` or `s3_blob.rs`.
cargo test --workspace --doc \
  --features scp-runtime-core/context-store,scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime/saga-witness-test-mint,scp-ffi/outlet-capability-test-grant,scp-ffi-napi/outlet-capability-test-grant,scp-ffi-uniffi/outlet-capability-test-grant,scp-node/cloud-blobs,scp-relay/cloud-blobs

# Dependency audit
cargo deny check

# Generate docs. `--document-private-items` makes rustdoc resolve an intra-doc
# link inside a private module, and `[workspace.lints.rustdoc]` in the root
# Cargo.toml, which every member inherits through `[lints] workspace = true`,
# turns an unresolved one into an error in every crate. Job `rust-doc` in
# `.github/workflows/ci.yml` omitted the flag, so three broken links in the
# private module `crates/scp-runtime/src/context/outlets_helpers.rs` (the
# pre-ADR-070 path; it is now in `crates/scp-runtime-outlets/src/`) rode `main`
# for ten days under a green required check; and until the workspace table
# existed, `crates/scp-runtime/src/lib.rs` alone declared the lint, so that
# same job exited 0 over 271 unresolved links in the other crate directories.
# The `--features` list is the one job `rust-doc` passes: four intra-doc links
# in `crates/scp-node` name items that exist only under those features, so a run
# omitting the list exits 101 on an unmodified `main`. The two `cloud-blobs`
# features compile the PostgreSQL and S3 blob backends in `crates/scp-transport`,
# whose intra-doc links rustdoc reads under no other feature in the list.
cargo doc --workspace --no-deps --document-private-items \
  --features scp-runtime-core/context-store,scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime/saga-witness-test-mint,scp-ffi/outlet-capability-test-grant,scp-ffi-napi/outlet-capability-test-grant,scp-ffi-uniffi/outlet-capability-test-grant,scp-node/cloud-blobs,scp-relay/cloud-blobs
```

## Clearing a Security Advisory

When a RUSTSEC advisory names a workspace dependency, bump the dependency. Add a
`deny.toml` ignore entry only when no released version clears the advisory, or when a
dependency this workspace does not control blocks the upgrade. State that blocking
upgrade in the entry's comment, and delete the entry in the same change that takes the
fix — an ignore entry for a patched advisory is a false record.

**Choosing the version.** Take the newest release whose dependency floors this workspace
already satisfies. Reject a newer release that raises a floor on a native-code dependency
to supply a capability the workspace does not use, because recompiling a vendored C
library across every cross-compiled target adds build risk and no security. The case that
produced this rule: rustls-webpki 0.103.14 raised its `aws-lc-rs` floor from 1.14 to 1.18
to expose ML-DSA. At the time the workspace compiled `aws-lc-sys`, so taking it would have
moved `aws-lc-sys` 0.39.0 to 0.44.0 and its vendored AWS-LC 1.71.0 to 5.5.0 across CI's
cross-compiled targets, for an algorithm this workspace never asserts, while 0.103.13
cleared the same three advisories and moved nothing. The workspace has since dropped
`aws-lc-sys` altogether and resolves a later rustls-webpki, so the example is history; the
rule still applies to the next native-code floor.
Establish that by evidence: `diff` the candidate's `Cargo.toml` against the current one,
and read the upstream release notes for every version in between.

**Applying the bump.** Use `cargo update -p <crate> --precise <version>`. A bare
`cargo update -p <crate>` re-resolves unrelated edges, so read the whole `Cargo.lock` diff
and revert every change the advisory did not require, except a move off a yanked version,
which `cargo update -p <crate>@<new> --precise <old>` reports as `was yanked`; name each
kept change in the pull request. spin 0.9.9 is the case: 0.9.8 is yanked, and 0.9.9 fixes
unsoundness in three `Once` into-inner methods. When `--precise` fails with a
version conflict, read whether the conflicting requirement is `locked to` a version: a
lockfile pin is not a blocker, so unlock that crate first with
`cargo update -p <crate>@<locked version>` and retry. aws-sdk-s3 1.144.0 is the first
release that requires the patched `lru ^0.18.2`, which clears RUSTSEC-2026-0253.
1.119.0 requires `lru ^0.12.2`, which also falls under RUSTSEC-2026-0002 (patched at
0.16.3); 1.120.0 through 1.143.0 require `lru ^0.16.3`, which clears RUSTSEC-2026-0002
but not RUSTSEC-2026-0253. `--precise`
refused 1.144.0 only because `Cargo.lock` held `sha2 0.11.0-rc.5`, which mainline's
`ed25519-dalek 3.0.0-pre.6` accepts at 0.11.0 too.
Prove the result resolves with `cargo metadata --locked --all-features`.

**Verifying.** Run the cargo-deny version CI runs, not whatever `cargo install` left on
the machine. Jobs `rust-deny` and `rust-deny-fuzz` in `.github/workflows/ci.yml` install
a pinned cargo-deny release through `taiki-e/install-action` (the `tool: cargo-deny@<version>`
line), so install that version locally. CI's verdict is the one that gates the merge,
so a local run only predicts CI when the binary matches. `.mise.toml` declares
`"cargo:cargo-deny" = "latest"`, which pins nothing and drifts, so check the installed
version rather than assuming the toolchain manifest supplied the one CI runs. Two
diagnostics decide the outcome and both are version-sensitive: an `error` fails the run,
and an `advisory-not-detected` warning marks an ignore entry as unnecessary. Do not delete
an entry on an `advisory-not-detected` from a binary whose version differs from CI's. Count every copy of the crate in
`Cargo.lock` and in `fuzz/Cargo.lock` before calling an advisory cleared: a bump that adds
a patched version on top of unpatched duplicates leaves the unpatched ones compiling into
the shipped artifact. `fuzz/` is a standalone crate whose own lockfile resolves the
workspace crates through path dependencies, and job `rust-deny-fuzz` in
`.github/workflows/ci.yml` runs `cargo deny check advisories bans sources` against it, so
repeat every lock-only fix there with `cd fuzz && cargo update -p <crate> --precise <version>`.
cargo-deny reports a vulnerability advisory against every affected copy, but its
`[advisories] unsound` key decides which copies an `unsound` informational advisory
reaches. Its default, `"workspace"`, reports only a crate a workspace member names
directly: cargo-deny reported the `lru` advisory RUSTSEC-2026-0253 against `lru 0.16.3`
alone while `lru 0.12.5` also compiled in, and raising the direct dependency to 0.18.2
turned the check green with both affected copies still in the build. `deny.toml`
therefore sets `unsound = "all"`, which reports every copy in the graph. Never lower
that key. Clear a transitive copy by bumping the crate that pins it; an `ignore` entry
for it follows the rule at the head of this section, and its comment names the pinning
crate, shows that no release of it takes the patched version, and says why the
advisory's trigger cannot occur.

## CI Matrix

Tests are organized into three tiers. See `specs/16-test-infrastructure.md` §16.15 for the full tier definitions, §16.13 test assignments, and feature flag conventions.

### Tier 1 — PR Checks

Every push to a PR branch. Target: at most 2 minutes 30 seconds.

| Job | Runs on | Command |
|-----|---------|---------|
| fmt | ubuntu-latest | `cargo fmt --all -- --check` |
| clippy | ubuntu-latest | The five `cargo clippy` commands the CI Commands section above gives: the workspace sweep, the optional-transport lint, and the three commands that lint the PostgreSQL and S3 blob backends. Job `rust-clippy` runs the workspace sweep in four package shards, which `scripts/check-test-shard-features.py` checks as it checks job `rust-test`'s |
| test | ubuntu-latest | Job `rust-test` in `.github/workflows/ci.yml` runs `cargo nextest run --no-tests=fail` on a pull request and in the merge queue, one package shard, or half of one shard's tests, per matrix leg; the job's `Run ...` steps name each leg's packages. The legs compile on the nightly `.github/ci-nightly/rust-toolchain.toml` pins, and each restores the crates `.github/workflows/crate-snapshot.yml` compiled for it, or for the other leg of its pair, in an earlier merge-queue run. `scripts/check-test-shard-features.py` fails when a member is in no shard or in two, or when a selected package resolves to features other than its `cargo nextest run --workspace --features $TEST_FEATURES` resolution. Job `rust-test-optional-features` in `.github/workflows/ci.yml` runs the three `cloud-blobs` test commands the CI Commands section above gives, among its other optional-feature commands. That job splits its commands into matrix groups: of those three commands, `transport-blob` runs the scp-transport one, `node-cloud` the scp-node one and `relay-cloud` the scp-relay one, and no other group runs any of them. |
| test (macOS) | macos-latest | Job `rust-test-macos` in `.github/workflows/ci.yml` tests scp-transport and scp-platform. On a pull request and in the merge queue it splits its commands into matrix legs: `transport-network` runs the network transports, and `platform` the scp-platform `apple` feature set. Job `rust-test-macos-prebuilt` runs two more sets of scp-transport tests, which job `mac-test-programs` compiles on Linux: `transport-local` the local features, and `transport-backends` the storage features scp-node and scp-relay turn on. `.github/workflows/cache-warm.yml` writes the rust-cache entry the legs restore. |
| build-release | ubuntu-latest, macos-latest, windows-latest | `cargo build --workspace --release` |
| doc | ubuntu-latest | The `cargo test --workspace --doc` and the `cargo doc` that the CI Commands section above gives. Job `rust-doctest` in `.github/workflows/ci.yml` runs the first in three package shards, which `scripts/check-test-shard-features.py` checks as it checks job `rust-test`'s, and job `rust-doc` runs the second. A table cell holds no fenced block, and `scripts/tests/ci-gate/ci_gate_selftest.py` compares a documented `cargo doc` against job `rust-doc` in `.github/workflows/ci.yml` only where a shell block encloses it, so this row names that command rather than repeating its flags. |
| deny | ubuntu-latest | `cargo deny check` |

A pull request that changes only prose (`.docs/**`, `.claude/**`, a root-level `*.md`, or `docs/guides/**/*.md`) skips every job the `code` output of job `changes` in `.github/workflows/ci.yml` guards, which CODE_JOBS in `scripts/tests/ci-gate/ci_gate_selftest.py` names. Job ci-workflow-selftest runs `scripts/tests/ci-gate/run-tests.sh --group rest`; job docs-checks runs `--group docs`, the self-test checks that read tracked prose, on every pull request, and `--group paths`, those that list tracked paths, unless the change edits prose alone and adds or deletes no file. `.docs/lessons/route-a-changed-file-to-every-lane-it-decides.md` states the routing rules, and `scripts/tests/ci-gate/ci_gate_selftest.py` fails when a tracked path is neither prose nor selected by that output, and when the `docs`, `paths` and `rest` groups do not split its checks between them.

GitHub allows the tokens of this repository's workflows 15,000 REST API requests an hour in total, across every run, and answers 403 to the rest until the hour ends. A job that needs an artifact of its own run waits for it with `scripts/ci-await-artifact.py` and the outputs of `./.github/actions/artifact-service`, whose requests do not count. What every job of a run needs from the API, one job asks for and passes on, as job `changes` in `.github/workflows/ci.yml` does.

Unit tests and conformance macro suites (`transport_conformance!()`, `storage_conformance!()`, etc.) run as part of `cargo nextest run --workspace` against in-memory implementations.

### Tier 2 — Merge Gate

Merge queue entry. Target: at most 2 minutes 30 seconds. Required to merge.

| Job | Runs on | Command |
|-----|---------|---------|
| All Tier 1 jobs | (same as above) | (same as above) |
| harness meta-tests | ubuntu-latest, macos-latest | `cargo nextest run --workspace --features scp-testing/ci-tier2` |
| phase integration | ubuntu-latest | `cargo nextest run --workspace --features scp-testing/ci-tier2 -E 'test(phase_integration)'` |

Harness meta-tests cover §16.13.1–10: InMemoryRelay, InMemoryTransport, SimulatedClock, NetworkTopology, ScenarioBuilder, determinism, ProtocolRepository, assertion library, and preset scenario validation. Phase integration runs the current phase's end-to-end test (P1 in Phase 1, P2 in Phase 2, etc.).

### Tier 3 — Nightly / Pre-Release

Scheduled (nightly) or manual trigger. Uncapped duration. Failures create issues but do not block merges.

| Job | Runs on | Command |
|-----|---------|---------|
| All Tier 2 jobs | (same as above) | (same as above) |
| proptest extended | ubuntu-latest | `cargo nextest run --workspace --features scp-testing/ci-tier3 -E 'test(proptest)'` |
| N-party simulation (multi-seed) | ubuntu-latest | `cargo nextest run --workspace --features scp-testing/ci-tier3 -E 'test(preset_.*_all_seeds)'` |
| persistent backend conformance | ubuntu-latest | `cargo nextest run --workspace --features scp-testing/ci-tier3 -E 'test(conformance.*sqlite\|conformance.*redb)'` |
| load testing | ubuntu-latest | `cargo nextest run --workspace --features scp-testing/ci-tier3 -E 'test(load_test)'` (Phase 6) |

`deny` also runs weekly on a schedule independent of all tiers.
