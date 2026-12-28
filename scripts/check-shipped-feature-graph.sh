#!/usr/bin/env bash
#
# G1 — Shipped-feature-graph prove-absence gate (ADR-062 §Decision 6 / §Enforcement,
# spec §17.17 SCP-CAPSEL-8000/8001/8002 + §17.17.2 durability-vs-nullifier).
#
# WHAT THIS PROVES
# ----------------
# For every shipped artifact (the three FFI bridges plus the scp-node and
# scp-relay binaries), the COMPLETE resolved feature set of the SCP
# workspace crates is a SUBSET of a single explicit permitted-production allowlist
# (one superset list covering all five artifacts) permitting durability-only +
# real-backend features and ZERO nullifier features. Absence from this list means
# one thing: no shipped build may resolve that feature. Absence does not say why
# the list leaves a feature out. The features it leaves out include every
# nullifier; the real-backend features `scp-transport/postgres-blob` and
# `scp-transport/s3-blob`, which every shipped artifact is built without; the
# `scp-node/cloud-blobs` and `scp-relay/cloud-blobs` features, the off-by-default
# features that compile those two backends (ADR-062, capability injection,
# §Enforcement G1); and optional transport features that no shipped build enables,
# such as `scp-node/quic`, `scp-node/upnp`, `scp-transport/quic` and
# `scp-transport/upnp`. Any resolved SCP-crate
# feature that is NOT on this allowlist — named or novel, present or future —
# FAILS this gate. This gate's soundness invariant — shipped-graph
# feature-absence ≡ nullifier-type absence — holds for every `testing`-gated
# nullifier double (`InMemoryKeyCustody` / `InMemoryDeviceAttestation` /
# `InMemoryPreRotationCustody` / `InMemoryDhtClient` and a `did:key` test
# method, each gated behind a `testing` feature of scp-platform / scp-dht /
# scp-did / scp-core / scp-protocol / scp-runtime / scp-mls or behind an
# `scp-testing` crate, none of which this whitelist admits — so an absent gating
# feature means a nullifier cannot be compiled in), and it holds equally for
# `allow_unencrypted_storage`, which gates
# `ProtocolRepository::new_for_testing` (a constructor accepting any `Storage`,
# unsealing an `EncryptedStorage` bound that `ProtocolRepository::new` requires).
# Three `scp-*/allow_unencrypted_storage` rows sat on this allowlist until four
# shipped FFI-bridge `scp-node` dependency edges that resolved them were removed;
# `NULLIFIER_CONTROL_FEATURES` now names all three, the (soundness) fixtures
# reject each of them against the allowlist, and `registry_classification_offenders`
# admits a PERMITTED_FEATURE_REGISTRY row only under a `durability-only` or
# `real-backend` classification.
#
# A SECOND DIMENSION: THE LOCAL CRATES EACH ARTIFACT REACHES
# ----------------------------------------------------------
# For every ARTIFACTS entry, the set of crates its non-dev graph resolves from a
# LOCAL PATH source is also a SUBSET of a closed list, PERMITTED_CRATES. A local
# crate the list does not name FAILS this gate until a human adds it. The same
# check runs, under default features, on every package a SHIPPING_FILES line
# builds or publishes (`packages_built_by_shipping_files`) that has no
# default-feature ARTIFACTS entry, so a package the drift check admits as a
# default-members node still gets its crate set checked.
#
# Why the feature dimension alone cannot see such a crate: it compares FEATURE
# rows, and a crate contributes no row when no feature of it is enabled. A crate
# that declares no `[features]` table never contributes one, and neither does a
# crate whose table holds only off-by-default features, which is `scp-relay` on
# this tree (its table holds only `cloud-blobs`). Cargo also renders no edge for a
# tree's own root. So a new local crate carrying an always-succeeds verifier and
# declaring no feature would ship under a green feature dimension.
#
# CRITERION: provenance. A crate counts when the WHOLE `cargo tree` node line
# carries a local-path source token, ` (/…)`. Cargo prints a path proc-macro as
# `name v1.0 (proc-macro) (/path)`, marker first, so the line is searched for the
# token rather than the token being anchored after the version. This covers a
# workspace member, a `vendor/` crate that declares its own `[workspace]` table
# (repo-authored, NOT a workspace member), and a path dependency outside the
# repository. A registry crate, a vendored registry crate (cargo prints a crate
# served through a `directory` source replacement exactly as it prints a
# crates.io crate, with no source token; measured with cargo 1.97.1), and a git
# crate carry no local-path token and are not this dimension's subject;
# `cargo deny` and the reviewed `Cargo.lock` govern them.
# INDICATOR, NOT CRITERION: the `scp-` name prefix. It appears only in this
# gate's messages, as a label on each offender, and decides nothing.
#
# The dimension reads BOTH renderings the feature dimension reads (the
# `-e features,no-dev` tree and the `-e no-dev --format '{f}|{p}'` tree, each
# with `--target all`) and checks their union, for the same reason: a cargo
# release that changes one rendering must not empty the check.
#
# WHY A CLOSED ⊆-WHITELIST, NOT A DENYLIST
# ----------------------------------------
# A denylist ("fail if `scp-platform/testing` appears") is FAIL-OPEN: a fourth
# nullifier feature, a renamed one, or the transitive `scp-protocol/Cargo.toml`
# `testing = ["scp-did/testing", …]` did:key edge would bypass it. A positive ⊆
# whitelist is CLOSED BY CONSTRUCTION: anything not explicitly permitted fails,
# so novel/future nullifier features are caught without ever being named here.
# The nullifier feature names in NULLIFIER_CONTROL_FEATURES appear ONLY as
# POSITIVE-CONTROL INPUTS the whitelist must reject — never as the mechanism.
#
# CRITICAL: DEV-DEPENDENCIES ARE EXCLUDED (`no-dev`)
# --------------------------------------------------
# A shipped artifact is built WITHOUT dev-dependencies. `cargo tree` includes
# dev-deps by default (and feature-unifies their `testing` edges into the graph),
# which does NOT reflect what ships. The `no-dev` edge kind restricts the graph to
# the normal + build dependencies that actually compile into the artifact.
#
# CRITICAL: TWO RENDERINGS, BECAUSE `-e features` IS BLIND AT THE ROOT
# -------------------------------------------------------------------
# `cargo tree -e features` prints a `<crate> feature "<name>"` line for a feature
# a DEPENDENCY declaration activates. It prints NO such line for a feature the
# ROOT package of the invocation activates through that package's own
# `[features]` table, because the root's feature nodes sit above the node cargo
# prints as the tree root. The `scp-node` and `scp-relay` entries in ARTIFACTS
# make the root package the artifact itself and pass an EMPTY feature-arg string,
# so their whole nullifier exposure runs through that blind class.
#
# Measured on this workspace with cargo 1.98.0: the feature-edge extraction over
# `-p scp-node` and over `-p scp-node --features testing` produces a
# byte-identical 25-row set, and the whole `--features testing` tree prints the
# string `testing` zero times, although `crates/scp-node/Cargo.toml` declares
# `testing = ["scp-dht/testing", "scp-platform/testing",
# "allow_unencrypted_storage"]`. Cargo does apply the flag — `--features quic`
# pulls `quinn` into the crate graph — so the RESOLUTION is right and only the
# RENDERING omits the root's own activations.
#
# So every resolution below reads TWO renderings of the same non-dev graph and
# checks their UNION (see resolve_feature_set):
#   1. `-e features,no-dev` — feature EDGES. Names an `X/default` edge for a
#      dependency taken with `default-features = true` even when `X` declares no
#      `default` feature (`scp-core` on this tree), which rendering 2 omits.
#   2. `-e no-dev --prefix none --format '{f}|{p}'` — the ENABLED feature set
#      cargo RESOLVED per package, the root included. Names every
#      root-`[features]`-table activation, at any depth.
# Neither rendering contains the other, so the gate reads both. run_gate drives
# two live positive controls over the union, so a cargo release that changes
# either rendering fails this gate instead of quietly emptying it.
#
# CRITICAL: EVERY SHIPPED TARGET TRIPLE IS RESOLVED (`--target all`)
# -----------------------------------------------------------------
# Without `--target`, cargo evaluates every `[target.'cfg(…)'.dependencies]`
# table against the triple the runner happens to compile for, and DISCARDS every
# edge whose cfg is false there. This job runs on `ubuntu-latest`, which resolves
# x86_64-unknown-linux-gnu, while `.github/workflows/build-matrix.yml` builds the
# three gated bridges for aarch64-apple-ios, aarch64-apple-ios-sim,
# x86_64-apple-ios, aarch64-apple-darwin, x86_64-apple-darwin,
# x86_64-pc-windows-msvc and aarch64-unknown-linux-gnu, and
# `.github/workflows/release.yml` Authenticode-signs the Windows DLL and
# Apple-signs the iOS/macOS framework. A `[target.'cfg(target_os = "ios")'
# .dependencies]` table naming `scp-platform = { features = ["testing"] }` is
# therefore invisible to a host-triple resolution and compiles three §17.17.2
# security nullifiers into a signed xcframework. Four workspace crates already
# carry such a table — scp-protocol, scp-mls, scp-client and scp-client-wasm, all
# on `cfg(target_arch = "wasm32")` — so the construct is in use here today.
# `--target all` resolves the UNION over every triple rather than an enumeration
# of the triples anyone remembered to list, so a triple a build matrix adds
# tomorrow is covered without editing this gate. Measured on this tree, the union
# and the host resolution agree row for row on every artifact, so `--target all`
# costs no false rejection. `assert_every_cargo_tree_resolves_every_target`
# asserts that flag across every shell script under scripts/.
#
# Usage:
#   scripts/check-shipped-feature-graph.sh            # gate the real workspace
#   scripts/check-shipped-feature-graph.sh --self-test # run the fixture harness only
#   scripts/check-shipped-feature-graph.sh --print-artifacts
#       # write the ARTIFACTS array, one entry per line, and run no check
#   scripts/check-shipped-feature-graph.sh --print-wheel-entries
#       # write one `<maturin project file><TAB><ARTIFACTS entry>` line per
#       # MATURIN_PROJECT_FILES entry, and run no check
#   scripts/check-shipped-feature-graph.sh --print-permitted-features
#       # write PERMITTED_ALLOWLIST, one `crate/feature` per line, and run no check
#   scripts/check-shipped-feature-graph.sh --print-permitted-crates
#       # write PERMITTED_CRATES, one crate per line, and run no check
#       # (`scripts/check-standalone-crates.sh` holds the standalone crates under
#       # templates/ and scaffolds/ to these two sets)
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# This file's absolute path, fixed before the cd below: a relative
# BASH_SOURCE stops resolving once the working directory moves to the root,
# and the fixtures that read or re-run this file would then read nothing.
GATE_SELF="$REPO_ROOT/scripts/$(basename "${BASH_SOURCE[0]}")"
cd "$REPO_ROOT"

# ---------------------------------------------------------------------------
# Single permitted-production allowlist (EXPLICIT — the whitelist).
#
# Durability-only (SCP-CAPSEL-8010/8011) + real-backend features. ZERO nullifier
# features is a design mandate (ADR-062 §Decision 6; PR #2132), and this list now
# carries zero — no exceptions, no disclosed residue.
#
# THE REGISTRY IS THE LIST. Each PERMITTED_FEATURE_REGISTRY row is
# `<crate>/<feature><TAB><classification><TAB><reason>`, and PERMITTED_ALLOWLIST
# is derived from its first column. The classification vocabulary is closed:
# `durability-only` (SCP-CAPSEL-8010) or `real-backend`. The vocabulary holds no
# nullifier class, so a nullifier row has to be written under a classification
# its reason contradicts. The (soundness) fixtures and the positive control still
# reject each named nullifier feature against PERMITTED_ALLOWLIST.
# `registry_classification_offenders` fails the real gate (run_gate) and the
# fixture harness on any row with a field count other than three, a
# classification outside that vocabulary, a first field that is not
# `scp-<crate>/<feature>`, an empty reason, or a first field an earlier row
# already names. The reason states what the row compiles.
#
# `scp-platform/filesystem` was a row here until three FFI bridges stopped
# depending on it: `start_node_local` no longer opens a plaintext
# `FilesystemStorage` under its data directory, so no shipped artifact resolves
# that feature. Its row is dropped rather than kept, because keeping it would let
# a future dependency edge pull plaintext key-per-file storage back into a
# shipped graph with no gate failure to announce it.
#
# FIFTEEN ROWS NAME A FEATURE A ROOT PACKAGE ACTIVATES THROUGH ITS OWN `[features]`
# TABLE. `cargo tree -e features` renders no feature EDGE for any of them (see
# "TWO RENDERINGS" in the header), so this gate could not observe one until it
# began reading the per-package resolved-feature rendering. Their classification:
#   - `scp-ffi/server`, `scp-ffi-napi/server`, `scp-ffi-uniffi/server` — the
#     production feature each bridge ARTIFACTS entry passes as
#     `--features server`. Each expands to `["scp-ffi-common/server",
#     "dep:scp-node"]`, the real node/relay startup path.
#   - `scp-ffi-common/server` — what those three activate on the shared bridge
#     crate. It pulls the real transport, node, platform and identity crates plus
#     three `scp-platform` rows this list already carries: the durability-only
#     `in-memory-storage`, and the real backends `file` (`FileKeyCustody`) and
#     `encrypting` (`EncryptingAdapter`, which ADR-062 §Enforcement names as a
#     real-backend feature).
#   - `scp-ffi/default`, `scp-ffi-napi/default`, `scp-ffi-uniffi/default` — each
#     is `["server"]`, which a bare `cargo build` at this root and the three
#     default-feature bridge ARTIFACTS entries resolve.
#   - `scp-ffi/extension-module` — `["pyo3/extension-module"]`, which tells pyo3
#     to leave the Python symbols to the interpreter that loads the cdylib. It
#     activates no SCP-crate feature and no dependency edge.
#   - `scp-ffi/vendored-openssl`, `scp-ffi-napi/vendored-openssl`,
#     `scp-ffi-uniffi/vendored-openssl` — each `["scp-platform/vendored-openssl"]`,
#     which the PyPI wheel, the npm addon, and the uniffi client artifacts (the
#     Android AAR's `.so` files, the XCFramework, the C ABI library) select so that
#     each carries the OpenSSL it was built with.
#   - `scp-platform/vendored-openssl` — what those three activate on the platform
#     crate. It is
#     `["libsqlite3-sys?/bundled-sqlcipher-vendored-openssl"]`, on an edge the
#     crate declares for non-Apple targets only. For a Linux or Windows target it
#     compiles the same SQLCipher against an OpenSSL this build produces instead
#     of the host's libcrypto; for an Apple target it activates nothing, so
#     SQLCipher built on an Apple host stays on CommonCrypto unless OPENSSL_DIR (or
#     OPENSSL_LIB_DIR plus OPENSSL_INCLUDE_DIR), bare or prefixed with the target
#     triple, is set; and it activates nothing when `sqlite` is off.
#   - `scp-client-wasm/default` — an EMPTY feature list. Cargo reports `default`
#     as enabled on that default member and it activates nothing.
#   - `scp-node/node-bin` — one of the two features `scp-node/default` expands to, which the
#     default-feature `scp-node` ARTIFACTS entry resolves. It is
#     `["dep:metrics", "dep:metrics-exporter-prometheus",
#     "scp-transport/startup", "scp-transport/redb-blob"]`: the binary's
#     Prometheus exporter, startup utilities and redb blob backend, all real
#     production backends, and `[[bin]]` requires it. The three bridges and
#     `scp-testing` take scp-node with `default-features = false`, so no bridge
#     ARTIFACTS entry resolves it.
#   - `scp-node/acme` — the other feature `scp-node/default` expands to, now
#     `["node-bin", "acme"]`, and the one `scp-ffi-common/server` forwards to
#     every bridge. It is `["dep:instant-acme"]`, the ACME client behind
#     `TlsMode::Acme` on a `Reach::Domain`, a real production backend; a build
#     without it refuses `TlsMode::Acme` at start (SCP-CAPSEL-8001). The
#     project owner approved the `scp-node/acme` registry row on 2026-12-27.
# The `scp-ffi|--features extension-module,vendored-openssl` ARTIFACTS entry, the
# PyPI wheel's configuration read from `[tool.maturin]`, resolves the two
# `scp-ffi` rows above that no other entry reaches. This gate does not read which
# artifacts reach `openssl-src`; see `scripts/check-vendored-openssl-scope.sh`.
# None of the fifteen forwards a `testing` edge or an `allow_unencrypted_storage`
# edge. The reader reports cargo's RESOLVED list, so every feature a `default`
# row expands to appears as its own row and meets this ⊆ check on its own —
# permitting a `default` row therefore admits nothing beyond that row.
# NULLIFIER_CONTROL_FEATURES names all five bridge/binary `testing` features, and
# `registry_classification_offenders` rejects a row added here without a
# `durability-only` or `real-backend` classification.
#
# Twelve artifact configurations are gated: the three shipped FFI bridges under
# `--no-default-features --features server`, the same three under their DEFAULT
# features, `scp-core`, the scp-node and scp-relay binaries (built with DEFAULT
# features — neither binary has a `server` feature), the PyPI wheel under
# `--features extension-module,vendored-openssl`, and the npm addon and the uniffi
# client artifacts under `--features vendored-openssl`. Each artifact's resolved set is
# the UNION of the two renderings the header describes. This single allowlist is a
# SUPERSET covering all twelve plus the bare default-members build — one list
# suffices. `cargo tree` DERIVES each artifact's resolved set (never a hand-list);
# this allowlist is the hand-maintained set of what is PERMITTED.
# ---------------------------------------------------------------------------
PERMITTED_FEATURE_REGISTRY="$(cat <<'EOF'
scp-alloc/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-client-wasm/default	real-backend	an empty `default` list; it compiles nothing
scp-client/default	real-backend	an empty `default` list; it compiles nothing
scp-clock/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-core/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-crypto/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-dht/default	real-backend	an empty `default` list; it compiles nothing
scp-dht/production-dht	real-backend	the mainline DHT client: `dep:mainline`, `dep:reqwest`, `dep:z-base-32`, `dep:tracing`
scp-did/default	real-backend	an empty `default` list; it compiles nothing
scp-event-log/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-ffi-common/custody	real-backend	callback-custody byte and string parsing helpers and the custody_file module, which opens the `encrypted_file` custody key file through the production `FileKeyCustody`; forwards `scp-platform/file`
scp-ffi-common/default	real-backend	`["resolvers"]`; expands only to rows this registry lists
scp-ffi-common/resolvers	real-backend	the full DID resolver implementations (`BridgeDidResolver`, `IdentityBackedDidResolver`) over scp-core, scp-identity, scp-event-log, scp-transport, scp-platform and scp-mcp
scp-ffi-common/server	real-backend	the shared relay and node startup path for the bridges: scp-node, scp-transport with its `sqlite-blob` arm, scp-identity, and the scp-platform rows `in-memory-storage` (durability-only), `file` and `encrypting` (real-backend); forwards no `testing` edge
scp-ffi-napi/default	real-backend	`["server"]`; expands only to rows this registry lists
scp-ffi-napi/server	real-backend	`["scp-ffi-common/server", "dep:scp-node"]`, the real node and relay startup path of the npm addon
scp-ffi-napi/vendored-openssl	real-backend	forwards `scp-platform/vendored-openssl` for the npm addon
scp-ffi-uniffi/default	real-backend	`["server"]`; expands only to rows this registry lists
scp-ffi-uniffi/server	real-backend	`["scp-ffi-common/server", "dep:scp-node"]`, the real node and relay startup path of the uniffi client artifacts
scp-ffi-uniffi/vendored-openssl	real-backend	forwards `scp-platform/vendored-openssl` for the Android AAR, the XCFramework and the C ABI library
scp-ffi/default	real-backend	`["server"]`; expands only to rows this registry lists
scp-ffi/extension-module	real-backend	`["pyo3/extension-module"]`, the pyo3 link mode; activates no SCP-crate feature and no dependency edge
scp-ffi/server	real-backend	`["scp-ffi-common/server", "dep:scp-node"]`, the real node and relay startup path of the Python wheel
scp-ffi/vendored-openssl	real-backend	forwards `scp-platform/vendored-openssl` for the PyPI wheel and sdist
scp-identity/default	real-backend	an empty `default` list; it compiles nothing
scp-identity/production-dht	real-backend	forwards `scp-dht/production-dht`
scp-kel/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-mcp/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-media/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-mls/default	real-backend	an empty `default` list; it compiles nothing
scp-node/acme	real-backend	instant-acme ACME client for Reach::Domain TlsMode::Acme; default on
scp-node/default	real-backend	`["node-bin", "acme"]`; expands only to rows this registry lists
scp-node/node-bin	real-backend	Prometheus exporter, startup utilities, redb blob backend; [[bin]] requires it
scp-participant/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-platform/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-platform/encrypting	real-backend	`EncryptingAdapter`, AES-256-GCM per-value encryption around any Storage backend, which satisfies the sealed `EncryptedStorage` bound
scp-platform/file	real-backend	`FileKeyCustody`, encrypted file-backed key custody (Argon2id and AES-256-GCM); forwards `software_platform`
scp-platform/in-memory-storage	durability-only	`InMemoryStorage`, which loses state on restart and nullifies no security property (SCP-CAPSEL-8010), selected only explicitly (SCP-CAPSEL-8011); pulls no dependency
scp-platform/software_platform	real-backend	software crypto primitives (ed25519-dalek, rand, hmac, sha2, subtle, uuid) and aes-gcm, argon2 and unicode-normalization for the headless next-set custody's encrypted offline backup
scp-platform/sqlite	real-backend	the SQLCipher storage adapter through scp-sqlite-pools, with argon2 and rand for passphrase key derivation
scp-platform/vendored-openssl	real-backend	builds SQLCipher against an OpenSSL compiled from source on a non-Apple target; activates nothing on an Apple target or without `sqlite`
scp-protocol/default	real-backend	an empty `default` list; it compiles nothing
scp-relay-client/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-broadcast/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-core/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-economy/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-governance/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-lifecycle-control/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-lifecycle/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-messaging/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-outlets/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-push/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-queries/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-saga/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-standing/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-trust-recovery/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-ttl-close/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime-types/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-runtime/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-sqlite-pools/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-transport-api/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-transport/default	real-backend	the crate declares no `default` feature; cargo names this edge for a dependency taken with default features, and it compiles nothing
scp-transport/push-store	real-backend	the relay push registration store, whose one shipped arm is SQLite through scp-sqlite-pools (spec 10 §10.7.1)
scp-transport/redb-blob	real-backend	the redb relay blob backend (`dep:redb`)
scp-transport/sqlite-blob	real-backend	the SQLite relay blob backend through scp-sqlite-pools
scp-transport/startup	real-backend	the relay and node binaries' startup utilities (env_or, config_from_env, storage_from_env, init_tracing, health_check) and tracing-subscriber; forwards `push-store`
scp-transport/webpush	real-backend	the `WebPush` sender, `PushRole::start_with_webpush` and the full-node push loader; forwards `push-store`
EOF
)"
PERMITTED_ALLOWLIST="$(printf '%s\n' "$PERMITTED_FEATURE_REGISTRY" | cut -f1)"

# ---------------------------------------------------------------------------
# Per-artifact exclusions: `<package>|<crate/feature>` rows. Every ARTIFACTS
# entry of <package> must resolve a feature set WITHOUT <crate/feature>, even
# when the permitted-production allowlist above admits that feature for
# another artifact.
#
#   - `scp-relay|scp-transport/webpush` — the `WebPush` sender,
#     `PushRole::start_with_webpush` and the full-node push loader compile only
#     under `scp-transport/webpush`. Only a relay that publishes its VAPID key
#     in a `.well-known/scp` document may wake browsers (ADR-004 **VAPID key
#     publication**); `scp-relay` serves no such document, so its build must
#     not be able to construct a `WebPush` sender (PUSH-023). `scp-node`
#     enables the feature, which is why the allowlist carries it.
# ---------------------------------------------------------------------------
ARTIFACT_EXCLUDED_FEATURES=(
  "scp-relay|scp-transport/webpush"
)

# ---------------------------------------------------------------------------
# artifact_excluded_offenders <package> <resolved-lines> <exclusion-rows>
#   Pure. Prints every `<crate/feature>` that an exclusion row names for
#   <package> and that <resolved-lines> contains. Returns 0 when it prints
#   nothing, 1 otherwise. The fixture harness drives it with synthetic inputs.
# ---------------------------------------------------------------------------
artifact_excluded_offenders() {
  local package="$1" resolved="$2" rows="$3" row feature offenders=""
  while IFS= read -r row; do
    [[ -z "$row" ]] && continue
    [[ "${row%%|*}" == "$package" ]] || continue
    feature="${row#*|}"
    if printf '%s\n' "$resolved" | grep -xF -- "$feature" >/dev/null; then
      offenders+="$feature"$'\n'
    fi
  done <<< "$rows"
  if [[ -n "$offenders" ]]; then
    printf '%s' "$offenders"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Permitted-production CRATE list (EXPLICIT, closed): the whitelist for the
# crate dimension the header describes.
#
# Every crate an ARTIFACTS graph, or the graph of a package a shipping file
# builds, resolves from a local path source must appear here. `cargo tree`
# DERIVES each graph's reached set; this list is the hand-maintained set of what
# is PERMITTED. It is one SUPERSET list covering every checked graph, and
# run_gate fails on an entry no checked graph reaches, so the list cannot drift
# into naming crates that do not ship.
# NULLIFIER_CONTROL_FEATURES's bare crate entry (`scp-testing`) may never appear
# here; assert_permitted_crates_have_no_nullifier_crate enforces that.
#
# ADDING AN ENTRY IS THE REVIEWABLE ACT. A crate reaches a shipped binary only by
# being named here, so read what it implements before adding it.
#
# `openmls_traits` is SCP's copy of upstream openmls_traits 0.6.0 with one added
# suite and signature scheme (ADR-073 decision 10; `vendor/openmls_traits/SCP-COPY.md`),
# which every Cargo root patches in by path. The owner approved the entry on 2026-12-28.
# ---------------------------------------------------------------------------
PERMITTED_CRATES="$(cat <<'EOF'
openmls_traits
scp-alloc
scp-client
scp-clock
scp-core
scp-crypto
scp-dht
scp-did
scp-event-log
scp-ffi
scp-ffi-common
scp-ffi-napi
scp-ffi-uniffi
scp-identity
scp-kel
scp-mcp
scp-media
scp-mls
scp-node
scp-participant
scp-platform
scp-protocol
scp-relay
scp-relay-client
scp-runtime
scp-runtime-broadcast
scp-runtime-core
scp-runtime-economy
scp-runtime-governance
scp-runtime-lifecycle
scp-runtime-lifecycle-control
scp-runtime-messaging
scp-runtime-outlets
scp-runtime-push
scp-runtime-queries
scp-runtime-saga
scp-runtime-standing
scp-runtime-trust-recovery
scp-runtime-ttl-close
scp-runtime-types
scp-sqlite-pools
scp-transport
scp-transport-api
EOF
)"

# Shipped artifacts and their exact PRODUCTION build invocation. Two distinct
# shipped configurations, gated exactly as they ship:
#   - FFI bridges (scp-ffi / -napi / -uniffi): built `--no-default-features
#     --features server` — their production bridge configuration.
#   - Binaries (scp-node / scp-relay): built with DEFAULT features, so the
#     feature-arg string is EMPTY. This matches the Dockerfile
#     `cargo build --release --offline -p scp-relay` and `-p scp-node` lines and the `cargo publish`
#     shipping config. NEITHER binary has a `server` feature (scp-node's
#     `default` block is `["node-bin"]` and wires none; scp-relay's `[features]` table holds only the off-by-default `cloud-blobs`),
#     so passing `--features server` here would ERROR — they are correctly gated
#     with an empty feature-arg string, not with `--features server`.
#
# DRIFT, NOW ASSERTED RATHER THAN CAVEATED: each entry's build-invocation string
# above must stay in lockstep with the actual shipped build config, and
# `assert_shipping_invocations_are_gated` reads the three files that carry those
# commands and fails when they drift. The paragraph below names what those files
# build — the Dockerfile
# `cargo build --release --offline -p scp-relay` and `-p scp-node` lines, a
# `.github/workflows/release.yml` `cargo publish` step, `maturin`'s
# `working-directory: bindings/python` wheel build, and the
# `.github/workflows/build-matrix.yml` bridge builds, each of which builds one
# package per invocation so its uploaded library resolves the per-package set an
# entry names. Three
# mechanisms keep that lockstep rather than a reader's diligence: a
# `default-members` check in `run_gate` resolves a bare `cargo build` at this
# root, so a member that unifies a nullifier into its siblings fails whether or
# not anyone updates this comment; `assert_shipping_invocations_are_gated` fails
# when a shipping file names a package this gate resolves in no configuration,
# or carries a feature-selection flag nobody declared; and
# `assert_wheel_feature_selection_is_gated` reads the `[tool.maturin]` table of
# every pyproject.toml maturin builds the wheel from (MATURIN_PROJECT_FILES),
# because the maturin step in build-matrix.yml passes no `--features` and
# maturin takes the wheel's cargo feature list from that table, and fails
# unless ARTIFACTS carries the exact configuration that table selects. Today
# that table selects `extension-module`, a pyo3-only feature that changes no
# SCP-crate edge, and `vendored-openssl`, which reaches
# `scp-platform/vendored-openssl` and from there, on a non-Apple target, adds
# `libsqlite3-sys/bundled-sqlcipher-vendored-openssl`. Neither nullifies a
# security property: the first selects a Python linkage, and the second compiles
# the same SQLCipher against an OpenSSL this build produced instead of the host's
# libcrypto on Linux and Windows, and activates nothing on an Apple target. The
# `scp-ffi|--features extension-module,vendored-openssl` entry below is the
# wheel's configuration.
#
# `scripts/check-vendored-openssl-scope.sh` reads this array through
# `--print-artifacts` and the wheel entry through `--print-wheel-entries`, so an
# entry added here reaches that gate on the same commit.
#
# uniffi-bindgen (the third workspace `[[bin]]`, in `crates/scp-ffi/uniffi`) is
# deliberately NOT a separate ARTIFACTS entry: it is a build-time code-generation
# tool, not a shipped runtime artifact, and its dependencies are already covered
# transitively by the `scp-ffi-uniffi` package entry above.
#
# The four DEFAULT-feature entries below gate each package's DEFAULT feature set,
# a different resolution from the `--no-default-features --features server` one
# the three bridge entries above gate. A shipping step of
# `.github/workflows/build-matrix.yml` once built and uploaded these four
# configurations; job rust-build now builds the two Windows DLLs release.yml signs with
# `--features vendored-openssl`, the entries further down, and no shipping file
# builds a default-feature bridge. The entries stay, so a default feature set that
# reaches a nullifier still fails this gate, and `scripts/check-vendored-openssl-scope.sh`
# still holds each of them free of openssl-src.
ARTIFACTS=(
  "scp-ffi|--no-default-features --features server"
  "scp-ffi-napi|--no-default-features --features server"
  "scp-ffi-uniffi|--no-default-features --features server"
  "scp-ffi|"
  "scp-ffi-napi|"
  "scp-ffi-uniffi|"
  "scp-core|"
  "scp-node|"
  "scp-relay|"
  # The PyPI wheel. `maturin_artifact_entry` derives this exact string from the
  # `[tool.maturin]` table of each MATURIN_PROJECT_FILES file, and
  # `assert_wheel_feature_selection_is_gated` fails when the string it derives
  # is not in this list, so an edit to that table changes what this gate
  # resolves or fails the gate.
  "scp-ffi|--features extension-module,vendored-openssl"
  # The client artifacts `.github/workflows/build-matrix.yml` builds with
  # `--features vendored-openssl`: the npm addon (job typescript-napi), and the
  # Android AAR's `.so` files, the XCFramework and the C ABI library (jobs
  # kotlin-aar, swift-xcframework, cbindgen), and the two Windows DLLs job
  # rust-build uploads for release.yml to sign. Half 2 of
  # assert_shipping_invocations_are_gated accepts an undeclared shipping-file
  # command that selects features only when the command belongs to the
  # cargo-command grammar and cargo_line_artifact_entry derives one of these
  # strings from it exactly, so a command that changes its feature selection
  # fails this gate until the configuration it builds is resolved here.
  "scp-ffi-napi|--features vendored-openssl"
  "scp-ffi-uniffi|--features vendored-openssl"
)

# ---------------------------------------------------------------------------
# Shipping files: the three files whose cargo invocations compile or publish a
# shipped artifact. assert_shipping_invocations_are_gated reads exactly these.
# ---------------------------------------------------------------------------
SHIPPING_FILES=(
  "Dockerfile"
  ".github/workflows/build-matrix.yml"
  ".github/workflows/release.yml"
)

# ---------------------------------------------------------------------------
# Maturin project files: every pyproject.toml whose `[tool.maturin]` table
# maturin can read when a shipping file runs it. maturin reads the pyproject.toml
# of its working directory when one exists, and otherwise the one beside the
# Cargo.toml its `--manifest-path` names. build-matrix.yml runs maturin with
# `working-directory: bindings/python` and passes no `--manifest-path`, because
# `bindings/python/pyproject.toml` carries a `[tool.maturin] manifest-path` key,
# so that one file is the wheel build's only input. A shipping line that runs
# maturin fails `assert_maturin_project_files_are_complete` when the
# pyproject.toml it reaches exists and this list omits it. A line whose
# pyproject.toml does not exist, such as a `--manifest-path
# crates/scp-ffi/Cargo.toml` argument, reaches no `[tool.maturin]` table, adds no
# feature selection, and passes. The listed table's `features`, `all-features`,
# and `no-default-features` keys select the wheel's cargo features, and the
# maturin step passes no `--features` of its own, so a `testing` entry added to
# that table compiles `scp-platform/testing`, `scp-dht/testing`, and
# `scp-testing` into a published wheel while every line of SHIPPING_FILES stays
# unchanged.
#
# `assert_wheel_feature_selection_is_gated` derives the cargo configuration each
# file selects and fails unless ARTIFACTS carries it verbatim, and
# `assert_maturin_project_files_are_complete` fails when a `--manifest-path` or
# a `working-directory:` line in a shipping file reaches a pyproject.toml this
# list omits, or when this list names a file no shipping line reaches.
# ---------------------------------------------------------------------------
MATURIN_PROJECT_FILES=(
  "bindings/python/pyproject.toml"
)

# Every command of a SHIPPING_FILES file that lines_carrying_cargo_feature_selection
# reads as carrying a cargo feature-selection flag (`--features`, `-F`,
# `--all-features`, `--no-default-features`, in every spelling cargo's option
# grammar admits), as `<shipping file><TAB><command>`, the command written as
# shipping_commands writes it.
#
# assert_shipping_invocations_are_gated compares the shipping files' commands
# against this list and FAILS on any difference, in either direction. An entry
# exempts its command in the file it names only: declaration_placement_failures
# FAILS the gate when that file runs the command a number of times other than
# its entries count, and when another shipping file runs it with no entry
# naming that file. The two `cargo test` commands below compile no shipped
# artifact, so neither one changes what ARTIFACTS must gate. Both are test runs,
# and every feature they select is a test feature; both name the feature list
# of ci.yml's workspace clippy legs. The two PowerShell commands below carry no
# cargo flag at all: a PowerShell parameter is one dash plus a name
# (`-FilePath`, `-Force`), which is the same token as cargo's `-F` with an
# attached value, and the reader cannot tell a PowerShell command from a cargo
# command without a denylist of command words, so it reads the command and a
# human declares here that it selects no feature. A new or edited command the
# reader reports in any shipping file fails this gate until whoever wrote it
# either declares it here or adds the configuration it selects to ARTIFACTS.
#
# `read -d ''` fills the variable; it returns 1 at end of input, hence
# `|| true` under `set -e`.
IFS= read -r -d '' DECLARED_SHIPPING_FEATURE_FLAG_LINES <<'EOF' || true
.github/workflows/build-matrix.yml	cargo test --workspace --release --target ${{ matrix.target }} --features scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime/saga-witness-test-mint,scp-ffi/testing,scp-ffi/outlet-capability-test-grant,scp-ffi-napi/testing,scp-ffi-napi/outlet-capability-test-grant,scp-ffi-uniffi/testing,scp-ffi-uniffi/outlet-capability-test-grant
.github/workflows/release.yml	cargo test --workspace --release --features scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime/saga-witness-test-mint,scp-ffi/testing,scp-ffi/outlet-capability-test-grant,scp-ffi-napi/testing,scp-ffi-napi/outlet-capability-test-grant,scp-ffi-uniffi/testing,scp-ffi-uniffi/outlet-capability-test-grant
.github/workflows/release.yml	$cert = Import-PfxCertificate -FilePath $certPath -CertStoreLocation Cert:\CurrentUser\My -Password (ConvertTo-SecureString -String $env:WINDOWS_SIGN_PWD -AsPlainText -Force)
.github/workflows/build-matrix.yml	New-Item -ItemType Directory -Force napi-out
EOF

# Every cargo command of a SHIPPING_FILES file that compiles no shipped artifact
# and either names an SCP package after `-p` or is one the closed grammar above
# cargo_line_verdict rejects, as `<shipping file><TAB><command>`, the command
# written as shipping_commands writes it.
#
# assert_shipping_invocations_are_gated drops these commands before it reads
# package names and before it judges commands, and FAILS when the file an entry
# names runs its command a number of times other than its entries count, or
# when another shipping file runs it with no entry naming that file
# (declaration_placement_failures). The first command below runs the
# conformance suite as a release precondition: `cargo nextest run` compiles a
# test binary,
# `.github/workflows/release.yml` publishes no `scp-testing` crate and uploads
# no artifact built from that command, so the package it names needs no
# ARTIFACTS entry. `scp-testing` is the test-harness crate itself — root
# `Cargo.toml` omits it from `default-members` precisely so its nullifier
# features never unify into a shipped build — so gating it as a shipped artifact
# would assert the opposite of what this gate exists to prove. The second command
# is the "Build all crates" step of `.github/workflows/build-matrix.yml`, which
# compiles every `default-members` package for one target as compile coverage;
# it is the last step of its job, after the job's only upload, so nothing it
# writes is uploaded, and the grammar rejects it because it names no package. A
# `-p` command this list does not carry fails the gate until whoever wrote it
# either adds the configuration it builds to ARTIFACTS or declares here why that
# command ships nothing, and so does a compiling command that names no package.
DECLARED_NON_SHIPPING_PACKAGE_LINES="$(cat <<'EOF'
.github/workflows/release.yml	cargo nextest run --no-tests=fail --release -p scp-testing -E 'test(conformance)'
.github/workflows/build-matrix.yml	cargo build --release --target ${{ matrix.target }}
EOF
)"

# Every command of a SHIPPING_FILES file whose command word is neither `cargo`
# nor in NO_BUILD_COMMAND_WORDS, and that neither other declaration list names,
# as `<shipping file><TAB><command>`, the command written as shipping_commands
# writes it, one entry per occurrence. The gate cannot read what each of these
# runs; each passes because an entry here names it, and the reasons below say
# why none builds a shipped cargo artifact this gate does not already gate.
# declaration_placement_failures FAILS the gate when a file runs one of them a
# number of times other than its entries count, or another shipping file runs
# it with no entry naming that file.
# `rustc --version` and `rustc --print sysroot` print the compiler's version
# and its sysroot path. The two `rustup` commands install the compiler
# rust-toolchain.toml names and select it for the image's source directory.
# `cargo-fetch.sh` (the Dockerfile's fetch script) runs `cargo fetch`, which
# downloads crates and compiles nothing; `assert-nonempty-signing-set.sh` fails
# when a signing step would find no file to sign.
# `command -v` prints a path; `command grep` runs grep past a shell function of
# that name; `env` with no argument prints the environment.
# `sudo` runs apt-get, which installs system packages, and rm, as root.
# apt-get installs the Dockerfile's system packages; no `-o` option.
# Each `cd` changes into a directory of the repository in a step that runs no
# cargo command after it; the `cd` entries of build-matrix.yml and the
# `bindings/kotlin` ones of release.yml are the `working-directory:` keys of
# their steps, which the reader writes as a `cd` before the step's commands.
# maturin builds the PyPI wheel and its sdist, and the `docker` commands pull
# the manylinux image and run maturin in it; the wheel's cargo configuration is
# gated through MATURIN_PROJECT_FILES (assert_wheel_feature_selection_is_gated),
# and an sdist compiles nothing.
# `xcodebuild -create-xcframework` packs built libraries into the XCFramework,
# and `swift package generate-documentation` builds the Swift SDK's DocC
# archive; neither compiles Rust.
# Gradle builds and publishes the Kotlin AAR and JAR from the uniffi libraries
# earlier steps built, and runs cargo only as `cargo metadata`;
# `uniffi-bindgen.sh` builds the uniffi-bindgen tool from tools/uniffi-bindgen,
# a workspace of its own that ships nothing, and generates Kotlin sources.
# bun installs the TypeScript SDK's dependencies and runs tsup; `node -e`
# rewrites package.json versions; npm publishes the packages (package.json
# holds no prepublish script).
# `publish-swift-package.sh` copies the Swift sources, a manifest and the license into a
# limn-works/scp-swift checkout and pushes it with git; it compiles nothing.
# `check-release-pointer.sh` runs one test of scp-protocol, `cargo test --locked -p
# scp-protocol --test release_pointer`, to judge NODE_LIST_POINTER; a test target
# ships in no artifact.
# git reads and writes the repository and its tags, and gh creates the release;
# none of these passes an alias, a `-c` option or an exec option.
# awk prints fields and the release notes, sed prints a version, tar and zip
# pack and unpack archives, and sort sorts lines; none passes an option or a
# program that runs a command.
# security makes and unlocks the signing keychain, gpg imports the key and
# signs files, gpgconf reloads its agent, and openssl prints random bytes.
# The PowerShell commands of build-matrix.yml stage the Windows wheel and
# index.node, and those of release.yml load the signing certificate and run
# signtool on the DLLs.
DECLARED_UNREAD_COMMANDS="$(cat <<'EOF'
Dockerfile	rustc --version
Dockerfile	rustup toolchain install --no-self-update --profile minimal "$pin"
Dockerfile	rustup override set "$pin"
.github/workflows/build-matrix.yml	rustc --print sysroot
Dockerfile	GITHUB_ENV="$(mktemp)" GITHUB_OUTPUT="$(mktemp)" bash /usr/local/bin/cargo-fetch.sh /app
.github/workflows/release.yml	bash repo/scripts/assert-nonempty-signing-set.sh --name '*.a' xcframework
.github/workflows/release.yml	bash repo/scripts/assert-nonempty-signing-set.sh --name '*.dll' windows-artifacts windows-cbindgen
.github/workflows/release.yml	bash repo/scripts/assert-nonempty-signing-set.sh --name '*.aar' --name '*.jar' maven-artifacts
.github/workflows/build-matrix.yml	command -v maturin
.github/workflows/build-matrix.yml	env
.github/workflows/build-matrix.yml	command grep -E '^(CARGO_|RUSTFLAGS=)'
.github/workflows/build-matrix.yml	command grep -v '^CARGO_HOME=' > "$RUNNER_TEMP/cargo.env"
.github/workflows/build-matrix.yml	sudo apt-get update
.github/workflows/build-matrix.yml	sudo apt-get install -y gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
.github/workflows/build-matrix.yml	sudo apt-get update
.github/workflows/build-matrix.yml	sudo apt-get install -y gcc-aarch64-linux-gnu g++-aarch64-linux-gnu
.github/workflows/release.yml	sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /opt/hostedtoolcache/CodeQL
Dockerfile	apt-get update
Dockerfile	apt-get install -y --no-install-recommends cmake git perl pkg-config libssl-dev
Dockerfile	apt-get update
Dockerfile	apt-get install -y --no-install-recommends ca-certificates libssl3
.github/workflows/build-matrix.yml	cd bindings/python
.github/workflows/build-matrix.yml	cd bindings/python
.github/workflows/build-matrix.yml	cd bindings/swift
.github/workflows/build-matrix.yml	cd bindings/kotlin
.github/workflows/build-matrix.yml	cd bindings/kotlin
.github/workflows/release.yml	cd bindings/typescript
.github/workflows/release.yml	cd bindings/typescript
.github/workflows/release.yml	cd bindings/kotlin
.github/workflows/release.yml	cd bindings/kotlin
.github/workflows/release.yml	cd mirror
.github/workflows/release.yml	bash ../scripts/publish-swift-package.sh ../swift-sources/swift-sources.tar.gz
.github/workflows/release.yml	bash scripts/check-release-pointer.sh
.github/workflows/release.yml	cd xcframework-signed
.github/workflows/release.yml	cd ..
.github/workflows/release.yml	cd release-artifacts
.github/workflows/build-matrix.yml	docker run --rm -v "$GITHUB_WORKSPACE:/io" -w /io/bindings/python -v "$sysroot:/opt/rust:ro" -v "$maturin:/usr/local/bin/maturin:ro" -v "$CARGO_HOME_ON_RUNNER/registry:/root/.cargo/registry:ro" -v "$CARGO_HOME_ON_RUNNER/git:/root/.cargo/git:ro" --env-file "$RUNNER_TEMP/cargo.env" -e IN_CONTAINER "$IMAGE" bash -euo pipefail -c "$IN_CONTAINER"
.github/workflows/build-matrix.yml	docker run --rm -v "$GITHUB_WORKSPACE:/io:ro" -w /io/bindings/python -e IN_CONTAINER "$IMAGE" bash -euo pipefail -c "$IN_CONTAINER"
.github/workflows/build-matrix.yml	maturin sdist --out dist
.github/workflows/build-matrix.yml	xcodebuild -create-xcframework -library target/universal-macos/release/libscp_ffi_uniffi.a -headers bindings/swift/Headers -library target/aarch64-apple-ios/release/libscp_ffi_uniffi.a -headers bindings/swift/Headers -library target/universal-ios-sim/release/libscp_ffi_uniffi.a -headers bindings/swift/Headers -output bindings/swift/ScpFFI.xcframework
.github/workflows/build-matrix.yml	swift package --allow-writing-to-directory docs generate-documentation --target SCP --output-path docs
.github/workflows/build-matrix.yml	./scripts/uniffi-bindgen.sh generate --library target/x86_64-linux-android/release/libscp_ffi_uniffi.so --language kotlin --out-dir bindings/kotlin/src/main/kotlin
.github/workflows/build-matrix.yml	./gradlew :scp-kt-android:assembleRelease
.github/workflows/build-matrix.yml	./gradlew :scp-kt:jar
.github/workflows/release.yml	./gradlew :scp-kt:publishMavenJavaPublicationToSonatypeStagingRepository -PscpVersion=${{ env.VERSION }}
.github/workflows/release.yml	./gradlew :scp-kt-android:publishReleasePublicationToSonatypeStagingRepository -PscpVersion=${{ env.VERSION }}
.github/workflows/release.yml	bun install --frozen-lockfile
.github/workflows/release.yml	bun run build
.github/workflows/release.yml	node -e "\n const fs = require('fs');\n const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));\n pkg.version = '${{ env.VERSION }}';\n for (const k of Object.keys(pkg.optionalDependencies || {})) {\n pkg.optionalDependencies[k] = '${{ env.VERSION }}';\n }\n fs.writeFileSync('package.json', JSON.stringify(pkg, null, 2) + '\n');\n"
.github/workflows/release.yml	npm publish bindings/typescript --access public
.github/workflows/release.yml	npm publish "$pkg_dir" --access public
.github/workflows/release.yml	git rev-parse "$tag" >/dev/null 2>&1
.github/workflows/release.yml	git tag -a "$tag" -m "Release $tag"
.github/workflows/release.yml	git push origin --tags
.github/workflows/release.yml	git tag --list 'scp-core@*' --sort=-version:refname
.github/workflows/release.yml	git log "${PREV_TAG}..HEAD" --pretty=format:"- %s (%h)" --no-merges >> release-notes.md
.github/workflows/release.yml	git log --pretty=format:"- %s (%h)" --no-merges -50 >> release-notes.md
.github/workflows/release.yml	gh release create "scp-core@${{ env.VERSION }}" --title "SCP ${{ env.VERSION }}" --notes-file release-notes.md --verify-tag release-artifacts/SHA256SUMS release-artifacts/ScpFFI-${{ env.VERSION }}.xcframework.zip release-artifacts/python-wheel-*/*.whl release-artifacts/python-sdist/*.tar.gz
Dockerfile	sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' rust-toolchain.toml
Dockerfile	sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' rust-toolchain.toml
.github/workflows/build-matrix.yml	tar -czf swift-docs.tar.gz -C bindings/swift/docs .
.github/workflows/build-matrix.yml	tar -czf swift-sources.tar.gz -C bindings/swift/Sources SCP
.github/workflows/build-matrix.yml	sort
.github/workflows/release.yml	sed 's/.*"\(.*\)".*/\1/'
.github/workflows/release.yml	awk '{print $1}'
.github/workflows/release.yml	awk '{print $2}'
.github/workflows/release.yml	awk '{print $3}'
.github/workflows/release.yml	zip -r "../$ZIP" ScpFFI.xcframework
.github/workflows/release.yml	awk '{print $1}'
.github/workflows/release.yml	awk "/^## \[?v?${{ env.VERSION }}\]?/{flag=1; next} /^## /{flag=0} flag" "$CHANGELOG_FILE"
.github/workflows/release.yml	sort
.github/workflows/release.yml	sort
.github/workflows/release.yml	openssl rand -base64 32
.github/workflows/release.yml	security create-keychain -p "$KEYCHAIN_PWD" "$KEYCHAIN_PATH"
.github/workflows/release.yml	security set-keychain-settings -lut 21600 "$KEYCHAIN_PATH"
.github/workflows/release.yml	security unlock-keychain -p "$KEYCHAIN_PWD" "$KEYCHAIN_PATH"
.github/workflows/release.yml	security import "$CERT_PATH" -P "$APPLE_CERTIFICATE_PWD" -A -t cert -f pkcs12 -k "$KEYCHAIN_PATH"
.github/workflows/release.yml	security list-keychain -d user -s "$KEYCHAIN_PATH"
.github/workflows/release.yml	gpg --batch --import
.github/workflows/release.yml	gpgconf --reload gpg-agent
.github/workflows/release.yml	gpg --batch --yes --passphrase "$GPG_PASSPHRASE" --pinentry-mode loopback --armor --detach-sign "$file"
.github/workflows/build-matrix.yml	maturin build --release --out dist --target $env:TARGET -i python3.10 python3.11 python3.12 python3.13
.github/workflows/build-matrix.yml	Out-Null
.github/workflows/build-matrix.yml	Copy-Item "target/${{ matrix.target }}/release/scp_ffi_napi.dll" napi-out/index.node
.github/workflows/release.yml	$certBytes = [Convert]::FromBase64String($env:WINDOWS_SIGN_CERT)
.github/workflows/release.yml	$certPath = Join-Path $env:RUNNER_TEMP "certificate.pfx"
.github/workflows/release.yml	[IO.File]::WriteAllBytes($certPath, $certBytes)
.github/workflows/release.yml	echo "SIGN_THUMBPRINT=$($cert.Thumbprint)" >> $env:GITHUB_ENV
.github/workflows/release.yml	$dlls = @(Get-ChildItem -Recurse -Include *.dll windows-artifacts/, windows-cbindgen/)
.github/workflows/release.yml	Write-Host "Signing $($dlls.Count) DLL(s)"
.github/workflows/release.yml	foreach ($dll in $dlls) {
.github/workflows/release.yml	& signtool sign /sha1 $env:SIGN_THUMBPRINT /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $dll.FullName
.github/workflows/release.yml	($LASTEXITCODE -ne 0) {
.github/workflows/release.yml	Write-Error "signtool exited $LASTEXITCODE for $($dll.FullName)"
.github/workflows/release.yml	exit $LASTEXITCODE
.github/workflows/release.yml	Write-Host "Signed: $($dll.FullName)"
EOF
)"

# The declared lines alone, for the readers that drop a declared line from what
# they read; declaration_placement_failures confines each entry to its file.
DECLARED_SHIPPING_FEATURE_FLAG_TEXTS="$(printf '%s\n' "$DECLARED_SHIPPING_FEATURE_FLAG_LINES" | cut -f2-)"
DECLARED_NON_SHIPPING_PACKAGE_TEXTS="$(printf '%s\n' "$DECLARED_NON_SHIPPING_PACKAGE_LINES" | cut -f2-)"

# Nullifier features / crates used ONLY as positive-control fixture inputs and by
# the allowlist-hygiene self-test. NEVER the gate mechanism.
NULLIFIER_CONTROL_FEATURES=(
  "scp-platform/testing"
  "scp-platform/in-memory-custody"
  "scp-platform/in-memory-attestation"
  "scp-platform/in-memory-pre-rotation"
  "scp-dht/testing"
  "scp-did/testing"
  "scp-core/testing"
  "scp-protocol/testing"
  "scp-runtime/testing"
  # ADR-070 split scp-runtime into types, core and 13 domain crates; each
  # declares `testing`, and the assembly crate's `testing` forwards to all 15.
  "scp-runtime-types/testing"
  "scp-runtime-core/testing"
  "scp-runtime-broadcast/testing"
  "scp-runtime-economy/testing"
  "scp-runtime-governance/testing"
  "scp-runtime-lifecycle/testing"
  "scp-runtime-lifecycle-control/testing"
  "scp-runtime-messaging/testing"
  "scp-runtime-outlets/testing"
  "scp-runtime-push/testing"
  "scp-runtime-queries/testing"
  "scp-runtime-saga/testing"
  "scp-runtime-standing/testing"
  "scp-runtime-trust-recovery/testing"
  "scp-runtime-ttl-close/testing"
  "scp-mls/testing"
  "scp-client/testing"
  "scp-client-wasm/testing"
  "scp-event-log/testing"
  "scp-identity/testing"
  # `fence_for_testing` fences a connection fence while the process continues,
  # which leaks every connection the fence tracks with its key in memory; spec
  # §17.6 (Connections at Process Exit) allows a fence to fence only at exit.
  "scp-sqlite-pools/testing"
  "scp-testing"
  # A root package's own `testing` feature. The feature-EDGE rendering never
  # names one (see "TWO RENDERINGS" in the header), so until the per-package
  # rendering landed no gate run could produce these names and nobody could
  # allowlist one. The per-package rendering produces them, so name them here.
  # Each bridge `testing` feature folds in `scp-platform/testing` +
  # `scp-dht/testing` + `dep:scp-testing`, and `scp-node/testing` folds in
  # `scp-dht/testing` + `scp-platform/testing` + `allow_unencrypted_storage`.
  "scp-ffi/testing"
  "scp-ffi-common/testing"
  "scp-ffi-napi/testing"
  "scp-ffi-uniffi/testing"
  "scp-node/testing"
  # `outlet-capability-test-grant` mints an outlet capability a real
  # authorization path would have to issue, and `saga-witness-test-mint` mints a
  # saga witness the same way. Each returns success for work it did not do, so
  # each is a nullifier (spec §17.17.2). Every crate that re-exports one gate
  # down a dependency chain is named, for the reason the
  # `allow_unencrypted_storage` block below gives.
  "scp-core/outlet-capability-test-grant"
  "scp-runtime/outlet-capability-test-grant"
  "scp-runtime-core/outlet-capability-test-grant"
  "scp-runtime-messaging/outlet-capability-test-grant"
  "scp-ffi/outlet-capability-test-grant"
  "scp-ffi-napi/outlet-capability-test-grant"
  "scp-ffi-uniffi/outlet-capability-test-grant"
  "scp-runtime/saga-witness-test-mint"
  "scp-runtime-core/saga-witness-test-mint"
  # `allow_unencrypted_storage` gates `ProtocolRepository::new_for_testing`,
  # which takes any `Storage` where `ProtocolRepository::new` demands a sealed
  # `EncryptedStorage` bound, so this feature unseals encryption at rest — a
  # confidentiality nullifier, not a durability-only capability (spec §17.17.2).
  # Each of four crates re-exports one gate down one dependency chain
  # (scp-core → scp-runtime → scp-runtime-core; scp-node → scp-core), so all
  # four names appear.
  "scp-core/allow_unencrypted_storage"
  "scp-node/allow_unencrypted_storage"
  "scp-runtime/allow_unencrypted_storage"
  "scp-runtime-core/allow_unencrypted_storage"
)

# ---------------------------------------------------------------------------
# extract_feature_edges <feature-edge-tree>
#   Pure. Emit one `crate/feature` line per FEATURE EDGE that
#   `cargo tree -e features` renders — a line of the form
#   `scp-<crate> feature "<name>"` — sorted-unique.
#
#   WHAT THIS RENDERING CANNOT SEE: cargo renders a feature node for a feature a
#   DEPENDENCY declaration activated, and none for a feature the tree's ROOT
#   package activates through that package's own `[features]` table. Running
#   `cargo tree -e features,no-dev --target all -p scp-node --features testing`
#   on this workspace prints the string `testing` zero times, and the set this
#   function extracts from that tree is byte-identical to the set it extracts
#   without `--features testing`. extract_package_features reads the second
#   rendering, which does carry those features, and merge_resolved_feature_sets
#   unions the two.
#
#   WHAT ONLY THIS RENDERING SEES: cargo renders an `X feature "default"` edge
#   for a dependency taken with `default-features = true` even when `X` declares
#   no `default` feature — `scp-core` on this tree — and the per-package
#   rendering then lists nothing for `X`. Neither rendering contains the other.
# ---------------------------------------------------------------------------
#   grep exits 0 on a match, 1 on no match, and 2 or higher on its own error.
#   Returning a grep error unchanged would make it read as "this rendering names
#   no feature", which drops half of a resolved set while the ⊆ check still
#   prints OK — the same FAIL-OPEN verdict the SIGPIPE comment above
#   tree_names_scp_testing_crate describes. A status above 1 therefore aborts
#   this gate, and a status of 1 prints nothing and returns 0, which
#   merge_resolved_feature_sets then rejects as an empty half.
extract_feature_edges() {
  local matches rc=0
  matches="$(printf '%s\n' "$1" | grep -oE 'scp-[a-z0-9-]+ feature "[^"]+"')" || rc=$?
  if [[ "$rc" -gt 1 ]]; then
    echo "grep failed with status $rc while extracting feature edges from a cargo tree" >&2
    exit 1
  fi
  [[ -z "$matches" ]] && return 0
  printf '%s\n' "$matches" \
    | sed -E 's/ feature "/\//; s/"$//' \
    | sort -u
}

# ---------------------------------------------------------------------------
# extract_package_features <per-package-tree>
#   Pure. Emit one `crate/feature` line per feature cargo ENABLED on every SCP
#   workspace package the tree names, THE ROOT PACKAGE INCLUDED, sorted-unique.
#
#   Input is what `cargo tree --prefix none --format '{f}|{p}'` prints: one line
#   per node, reading `<f1>,<f2>,…|<name> v<version> (<path>)`, where the
#   left-hand list is that package's RESOLVED enabled feature set rather than an
#   edge its parent declared. That is the only cargo rendering in which an
#   artifact's OWN `testing` / `allow_unencrypted_storage` activation appears.
#
#   `{f}` sits BEFORE `{p}` because a feature name never contains `|` while a
#   package's filesystem path may, so splitting on the FIRST `|` is correct by
#   construction. `--prefix none` strips cargo's tree-drawing characters, so
#   every node starts at column 0 and the `^scp-` anchor on the package field
#   rejects an indented line. The ` v` in that anchor separates a package name
#   from a package whose name merely ends in one: `my-scp-node v0.1.0` does not
#   match `^scp-[a-z0-9-]+ v[0-9]`. Cargo appends ` (*)` to a node whose subtree
#   it already printed, and the `sed` below strips that marker before the parse.
#   A package whose resolved list is empty prints a leading `|` and contributes
#   no line.
#
#   The comma list is split in a bash `while` loop rather than in a pipe into
#   `awk`, because `assert_every_pipeline_reader_consumes_its_input` decides its
#   criterion by enumerating the commands this file pipes into, and a bash loop
#   reads its whole input by construction, so splitting here adds no command to
#   that enumeration. The `sed` stage and the closing `sort -u` each read to end
#   of file.
#
#   Fail-closed on a format change: if cargo stops printing this shape, no line
#   matches, the extracted set is EMPTY, and merge_resolved_feature_sets rejects
#   it rather than handing run_gate half a union.
# ---------------------------------------------------------------------------
extract_package_features() {
  local line feats rest name feature
  printf '%s\n' "$1" \
    | sed -E 's/ \(\*\)[[:space:]]*$//' \
    | while IFS= read -r line; do
        [[ "$line" == *"|"* ]] || continue
        feats="${line%%|*}"
        rest="${line#*|}"
        [[ "$rest" =~ ^(scp-[a-z0-9-]+)\ v[0-9] ]] || continue
        name="${BASH_REMATCH[1]}"
        while [[ -n "$feats" ]]; do
          feature="${feats%%,*}"
          if [[ "$feats" == *,* ]]; then feats="${feats#*,}"; else feats=""; fi
          [[ -n "$feature" ]] && printf '%s/%s\n' "$name" "$feature"
        done
      done \
    | sort -u
}

# ---------------------------------------------------------------------------
# merge_resolved_feature_sets <feature-edge-tree> <per-package-tree>
#   Pure. Emit the UNION of both renderings, sorted-unique — one artifact's
#   complete resolved SCP-crate feature set.
#
#   Returns 1 when EITHER rendering yields an empty set. Both legitimately yield
#   a non-empty set for every artifact this gate checks and for a bare
#   default-members build, so an empty one means cargo resolved nothing or a
#   rendering changed shape. Either way the caller fails loud rather than accept
#   a half-empty union that the ⊆ check would still green.
# ---------------------------------------------------------------------------
merge_resolved_feature_sets() {
  local edge_tree="$1" package_tree="$2" edges pkgs
  edges="$(extract_feature_edges "$edge_tree")"
  pkgs="$(extract_package_features "$package_tree")"
  if [[ -z "$edges" ]]; then
    echo "no scp-* feature EDGE appears in a cargo tree this gate resolved" >&2
    return 1
  fi
  if [[ -z "$pkgs" ]]; then
    echo "no scp-* PER-PACKAGE feature list appears in a cargo tree this gate resolved" >&2
    return 1
  fi
  printf '%s\n%s\n' "$edges" "$pkgs" | sort -u
}

# ---------------------------------------------------------------------------
# resolve_feature_set <cargo-tree-args...>
#   Run both renderings of one cargo resolution and emit their union.
#   resolve_scp_features and resolve_default_members_features both call this, so
#   the per-artifact path and the default-members path cannot drift apart in
#   what they observe.
#
#   Capture stdout+stderr and the exit status of each rendering. Do NOT swallow
#   a cargo failure silently: if resolution fails (e.g. the feature args name a
#   feature this artifact lacks), surface the cargo error and return non-zero so
#   the caller fails loud instead of proceeding with an empty
#   (vacuously-passing) set.
# ---------------------------------------------------------------------------
resolve_feature_set() {
  local edge_tree package_tree rc
  edge_tree="$(cargo tree -e features,no-dev --target all "$@" 2>&1)"; rc=$?
  if [[ "$rc" -ne 0 ]]; then
    { echo "cargo tree (feature edges) failed for: cargo tree -e features,no-dev --target all $*"
      printf '%s\n' "$edge_tree"; } >&2
    return 1
  fi
  package_tree="$(cargo tree -e no-dev --target all --prefix none --format '{f}|{p}' "$@" 2>&1)"; rc=$?
  if [[ "$rc" -ne 0 ]]; then
    { echo "cargo tree (per-package feature lists) failed for: cargo tree -e no-dev --target all --prefix none --format '{f}|{p}' $*"
      printf '%s\n' "$package_tree"; } >&2
    return 1
  fi
  merge_resolved_feature_sets "$edge_tree" "$package_tree"
}

# ---------------------------------------------------------------------------
# resolve_scp_features <crate> <features...>
#   Emit the COMPLETE resolved SCP-crate feature set of the shipped artifact,
#   one `crate/feature` per line, sorted-unique. Excludes dev-dependencies.
#
#   DELIBERATE SPLIT from resolve_scp_testing_crate (NOT a redundant twin): this
#   reports FEATURES, whereas resolve_scp_testing_crate probes CRATE-NODE
#   presence (`scp-testing v…`) in the `-e no-dev` tree. A `scp-testing` pulled
#   with `default-features = false` and no features enabled contributes no
#   feature edge and an EMPTY resolved feature list here, so neither rendering
#   names it, yet it still appears as a crate node — the two checks catch
#   distinct cases and are both load-bearing.
# ---------------------------------------------------------------------------
resolve_scp_features() {
  local crate="$1"; shift
  local features="$1"
  # shellcheck disable=SC2086
  resolve_feature_set -p "$crate" $features
}

# resolve_scp_testing_crate <crate> <features...>
#   Emit "scp-testing" iff the full-stack test-harness crate is in the shipped
#   (no-dev) dependency graph. Its mere presence is a nullifier and FAILS.
#   DELIBERATE SPLIT from resolve_scp_features (NOT a redundant twin): this probes
#   CRATE-NODE presence (`scp-testing v…`), which catches a `scp-testing` pulled
#   with no enabled features — a case the feature-edge grep in resolve_scp_features
#   would miss. Both checks are load-bearing; keep them separate.
#   Fails LOUD on a cargo error, mirroring resolve_scp_features: a swallowed
#   `2>/dev/null` failure produces no output, which the grep would read as
#   "scp-testing absent" — a FAIL-OPEN read that lets a cargo resolution error
#   masquerade as nullifier-crate absence. Capture stdout+stderr and the exit
#   status; on a cargo error, surface it and return non-zero so the caller fails
#   loud instead of silently concluding the test-harness crate is not present.
resolve_scp_testing_crate() {
  local crate="$1"; shift
  local features="$1"
  local raw rc
  # shellcheck disable=SC2086
  raw="$(cargo tree -e no-dev --target all -p "$crate" $features 2>&1)"; rc=$?
  if [[ "$rc" -ne 0 ]]; then
    { echo "cargo tree (scp-testing probe) failed for '$crate' (feature args: '$features'):"
      printf '%s\n' "$raw"; } >&2
    return 1
  fi
  if tree_names_scp_testing_crate "$raw"; then
    echo "scp-testing"
  fi
}

# tree_names_scp_testing_crate <cargo-tree-output>
#   Return 0 when a tree carries a `scp-testing v…` crate node, 1 when it does
#   not. Extracted from resolve_scp_testing_crate so run_fixtures can drive it
#   with synthetic input, and written WITHOUT `grep -q`.
#
#   `set -o pipefail` (line 48) makes a pipeline report a last non-zero exit
#   status any stage returned. `grep -q` stops reading at its first match and
#   exits, which closes a pipe while `printf` is still writing; `printf` then
#   dies of SIGPIPE and returns 141, and pipefail hands 141 to `if`, which takes
#   its else branch. This probe reported "scp-testing absent" on exactly the
#   trees that carry it near a top — a FAIL-OPEN read on a gate whose whole
#   claim is ZERO nullifiers. Measured on this tree: `cargo tree -e no-dev -p
#   scp-node` prints 96,898 bytes, past a 64 KB pipe buffer, and a
#   `scp-testing v0.1.0` line prepended to it read as ABSENT under `grep -q`
#   and as PRESENT under `grep … >/dev/null`. scripts/check-cross-layer.sh
#   carried an identical construct, and the pull request that made a `ci` gate
#   enforce what it claims, #2361, fixed it there.
#
#   `grep -E … >/dev/null` reads its whole input, so `printf` never receives
#   SIGPIPE and a pipeline reports grep's own verdict.
#
#   grep exits 0 on a match, 1 on no match, and 2 or higher on its own error.
#   Returning that status unchanged would make a grep error read as "no match",
#   which is the same FAIL-OPEN verdict SIGPIPE produced, so a status above 1
#   aborts this gate instead.
tree_names_scp_testing_crate() {
  local raw="$1" rc=0
  printf '%s\n' "$raw" | grep -E '(^|[^a-z-])scp-testing v' >/dev/null || rc=$?
  if [[ "$rc" -gt 1 ]]; then
    echo "grep failed with status $rc while probing a tree for a scp-testing crate node" >&2
    exit 1
  fi
  return "$rc"
}

# ---------------------------------------------------------------------------
# local_crate_names <node-lines>
#   Pure. Emit, sorted-unique, the name of every crate node in <node-lines> whose
#   WHOLE line carries a local-path source token ` (/`. A node line begins at
#   column 0 with `<name> v<digit>`, which `--prefix none` guarantees.
#
#   STEP 1 selects node lines. cargo's own status output ("Blocking waiting for
#   file lock on package cache", "Locking 2 packages", "Adding foo v0.1.0
#   (/path)") is INDENTED, and an error line begins `error:`, so the column-0
#   `<name> v<digit>` anchor admits no line cargo writes to stderr. The resolver
#   also keeps stderr out of the parsed text; either measure alone suffices.
#   STEP 2 tests the whole selected line for the source token, never its
#   position, because cargo prints `name v1.0 (proc-macro) (/path)` with the
#   marker FIRST, and a draft that anchored the source right after the version
#   dropped every repo-authored proc-macro crate.
#
#   A bash loop reads to end of input, so this adds no command to the set
#   assert_every_pipeline_reader_consumes_its_input enumerates.
# ---------------------------------------------------------------------------
local_crate_names() {
  local line
  while IFS= read -r line; do
    [[ "$line" =~ ^([A-Za-z0-9_-]+)\ v[0-9] ]] || continue
    [[ "$line" == *" (/"* ]] && printf '%s\n' "${BASH_REMATCH[1]}"
  done <<<"$1" | sort -u
}

# ---------------------------------------------------------------------------
# package_tree_node_lines <per-package-tree>
#   Pure. Strip the `<features>|` field from each line of a
#   `--format '{f}|{p}'` tree, leaving the `{p}` node text local_crate_names
#   reads. The split is at the FIRST `|`, which is correct by construction
#   because a feature name never contains `|` while a path may. A line carrying
#   no `|` is not a node of this rendering and is dropped. The edge rendering
#   needs no such step, and must not get one, because its node lines carry no
#   feature field and a path holding `|` would lose its name.
# ---------------------------------------------------------------------------
package_tree_node_lines() {
  local line
  while IFS= read -r line; do
    [[ "$line" == *"|"* ]] && printf '%s\n' "${line#*|}"
  done <<<"$1"
}

# ---------------------------------------------------------------------------
# merge_resolved_crate_sets <edge-tree> <per-package-tree>
#   Pure. Emit the UNION of the local crates both renderings name. Returns 1
#   when EITHER yields an empty set: every artifact reaches at least itself from
#   a local path, so an empty half means cargo resolved nothing or a rendering
#   changed shape, and the caller fails loud instead of accepting half a union.
# ---------------------------------------------------------------------------
merge_resolved_crate_sets() {
  local edge_crates pkg_crates
  edge_crates="$(local_crate_names "$1")"
  pkg_crates="$(local_crate_names "$(package_tree_node_lines "$2")")"
  if [[ -z "$edge_crates" ]]; then
    echo "no local-path crate node appears in the feature-edge rendering this gate resolved" >&2
    return 1
  fi
  if [[ -z "$pkg_crates" ]]; then
    echo "no local-path crate node appears in the per-package rendering this gate resolved" >&2
    return 1
  fi
  printf '%s\n%s\n' "$edge_crates" "$pkg_crates" | sort -u
}

# ---------------------------------------------------------------------------
# resolve_crate_set <cargo-tree-args...>
#   Run both renderings of one non-dev, every-triple resolution and emit the
#   union of the local crates they name. stderr goes to a file this function
#   prints only when cargo FAILED: cargo writes progress to stderr on a
#   successful run, and folding it into the parsed text once produced a crate
#   named `Blocking`. A cargo failure returns non-zero with cargo's message, so
#   it can never read as "no local crate reached".
# ---------------------------------------------------------------------------
resolve_crate_set() {
  local edge_tree package_tree rc err
  err="$(mktemp)"
  edge_tree="$(cargo tree -e features,no-dev --target all --prefix none "$@" 2>"$err")"; rc=$?
  if [[ "$rc" -ne 0 ]]; then
    { echo "cargo tree (crate nodes, feature-edge rendering) failed for: cargo tree -e features,no-dev --target all --prefix none $*"
      cat "$err"; } >&2
    rm -f "$err"
    return 1
  fi
  package_tree="$(cargo tree -e no-dev --target all --prefix none --format '{f}|{p}' "$@" 2>"$err")"; rc=$?
  if [[ "$rc" -ne 0 ]]; then
    { echo "cargo tree (crate nodes, per-package rendering) failed for: cargo tree -e no-dev --target all --prefix none --format '{f}|{p}' $*"
      cat "$err"; } >&2
    rm -f "$err"
    return 1
  fi
  rm -f "$err"
  merge_resolved_crate_sets "$edge_tree" "$package_tree"
}

# ---------------------------------------------------------------------------
# assert_crates_permitted <reached-crates> <permitted-list>
#   Pure. The crate dimension's verdict for one artifact: require the local
#   crates its graph reaches ⊆ <permitted-list>. Prints one OK or FAIL verdict;
#   returns 0 on OK, 1 on FAIL. An empty <reached-crates> FAILS, because every
#   artifact reaches at least itself from a local path. Both inputs are
#   parameters so the fixture harness drives this exact function with the real
#   workspace's resolution and a list that must reject it.
#
#   Each offender's `scp-` prefix, or its absence, is printed as a labelled
#   INDICATOR. The prefix decided nothing: the offender failed because cargo
#   resolved it from a local path and the list does not name it.
# ---------------------------------------------------------------------------
assert_crates_permitted() {
  local reached="$1" permitted="$2" offenders name
  if ! resolution_is_nonempty "$reached"; then
    echo "   FAIL — the local crate set this artifact reaches is EMPTY. Every"
    echo "          artifact reaches at least itself from a local path; refusing"
    echo "          to treat that as 'empty ⊆ PERMITTED_CRATES'."
    return 1
  fi
  if offenders="$(check_subset "$reached" "$permitted")"; then
    echo "   OK — local crates reached ⊆ PERMITTED_CRATES ($(printf '%s\n' "$reached" | grep -c .) crates)"
    return 0
  fi
  echo "   FAIL — local-path crates in the shipped graph that PERMITTED_CRATES does not name:"
  while IFS= read -r name; do
    if [[ "$name" == scp-* ]]; then
      echo "       ✗ $name   (indicator: carries the scp- prefix; the prefix decided nothing)"
    else
      echo "       ✗ $name   (indicator: no scp- prefix; the prefix decided nothing)"
    fi
  done <<<"$offenders"
  echo "   Each crate above was resolved from a local path source. Sever the edge"
  echo "   that pulls it in, or read what it implements and then add it to"
  echo "   PERMITTED_CRATES; a crate enabling no feature is invisible to the"
  echo "   feature check below."
  return 1
}

# ---------------------------------------------------------------------------
# assert_every_permitted_crate_is_reached <reached-union> <permitted-list>
#   Pure. Require <permitted-list> ⊆ <reached-union>, the union of every
#   artifact's reached set. An entry no artifact reaches is a permission nothing
#   uses, and a later edge to that crate would ship without anyone reading it.
#   An EMPTY union FAILS: every artifact's resolution failed, which run_gate has
#   already counted, and this check must not then report the list as tidy.
# ---------------------------------------------------------------------------
assert_every_permitted_crate_is_reached() {
  local union="$1" permitted="$2" unreached
  if ! resolution_is_nonempty "$(printf '%s' "$union" | sed '/^$/d')"; then
    echo "   FAIL — no artifact's local crate set resolved, so no PERMITTED_CRATES"
    echo "          entry can be shown to ship."
    return 1
  fi
  if unreached="$(check_subset "$permitted" "$(printf '%s' "$union" | sed '/^$/d')")"; then
    echo "   OK — every PERMITTED_CRATES entry is reached by a checked graph"
    return 0
  fi
  echo "   FAIL — PERMITTED_CRATES names crates no checked graph reaches:"
  printf '%s\n' "$unreached" | sed 's/^/       ✗ /'
  echo "   Remove each entry above, or add the artifact that ships it to ARTIFACTS."
  return 1
}

# ---------------------------------------------------------------------------
# check_subset <resolved-lines> <allowlist-lines>
#   Pure ⊆ check: prints every resolved entry NOT on the allowlist. Returns 0 if
#   resolved ⊆ allowlist (no output), 1 otherwise. This function is the sole
#   decision procedure; the fixture harness drives it with synthetic inputs.
# ---------------------------------------------------------------------------
check_subset() {
  local resolved="$1" allowlist="$2" offenders
  offenders="$(comm -23 <(printf '%s\n' "$resolved" | sort -u) \
                        <(printf '%s\n' "$allowlist" | sort -u))"
  if [[ -n "$offenders" ]]; then
    printf '%s\n' "$offenders"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# resolution_is_nonempty <resolved-lines>
#   Guards the VACUOUS-PASS hazard. The ⊆ check treats "empty ⊆ allowlist" as a
#   PASS — so an empty resolved set would silently green while checking nothing.
#   Every shipped artifact legitimately resolves a NON-EMPTY SCP-crate feature
#   set (the three bridges, plus scp-node ~25 and scp-relay ~19 feature edges),
#   so an empty result means cargo resolution failed or the feature args are
#   wrong. Returns 0 if the resolved set is non-empty, 1 if empty. Factored out
#   as a pure predicate so the fixture harness can drive it directly.
# ---------------------------------------------------------------------------
resolution_is_nonempty() {
  [[ -n "$1" ]]
}

# ---------------------------------------------------------------------------
# resolve_default_members_features
#   Emit a COMPLETE resolved SCP-crate feature set for a bare `cargo build` at
#   this workspace root — no `-p`, so cargo resolves `[workspace] default-members`
#   and unifies normal-dependency features across every package on that list.
#
#   WHY THIS EXISTS SEPARATELY FROM resolve_scp_features
#   ---------------------------------------------------
#   Every per-artifact entry above models `cargo build -p <package>`. Resolver 2
#   unifies normal-dependency features per INVOCATION, not per package, so a
#   command that builds several members at once resolves a UNION none of those
#   per-package checks sees. `.github/workflows/build-matrix.yml` runs exactly
#   such a bare `cargo build --release --target <triple>` and uploads each FFI
#   bridge cdylib it produces, and `.github/workflows/release.yml`
#   Authenticode-signs those DLLs — so a member carrying a test-harness feature
#   on a normal dependency edge would ship a nullifier through a signed binary
#   while all five per-artifact checks stayed green.
#
#   `crates/scp-testing` is such a member: its `helpers.rs` names in-memory
#   doubles at lib level, so `scp-core/testing`, `scp-platform/testing`,
#   `scp-dht/testing`, and `allow_unencrypted_storage` sit on its NORMAL edges.
#   Root `Cargo.toml` therefore omits it from `default-members`, and this check
#   is what keeps that omission true.
#
#   EVERY DEFAULT MEMBER IS A ROOT PACKAGE of this resolution, so the
#   feature-edge rendering alone omits every feature each member activates
#   through its own `[features]` table. A member that ANOTHER member depends on
#   escaped that blindness incidentally — `crates/scp-ffi` depends on scp-node,
#   so scp-node's feature nodes render inside scp-ffi's subtree — while a member
#   nothing depends on stayed a display root of its own, and `crates/scp-relay`
#   is such a member. This function therefore reads both renderings through
#   resolve_feature_set, the same helper resolve_scp_features calls, so the two
#   paths cannot drift apart in what they observe.
# ---------------------------------------------------------------------------
resolve_default_members_features() {
  resolve_feature_set
}

# resolve_default_members_testing_crate
#   Emit "scp-testing" iff a bare default-members build pulls that crate. Mirrors
#   resolve_scp_testing_crate, which probes CRATE-NODE presence rather than
#   feature edges, and catches a `scp-testing` pulled with no enabled features.
#   Reads its tree through tree_names_scp_testing_crate, the single probe the
#   fixture harness drives, so this function cannot carry the `grep -q` SIGPIPE
#   fail-open that function's comment describes. `cargo tree -e no-dev` over
#   every default member prints a superset of the 96,898-byte tree that comment
#   measured, so a `grep -q` here would have read a scp-testing node near a top
#   of that tree as ABSENT.
resolve_default_members_testing_crate() {
  local raw rc
  raw="$(cargo tree -e no-dev --target all 2>&1)"; rc=$?
  if [[ "$rc" -ne 0 ]]; then
    { echo "cargo tree (scp-testing probe) failed for a bare default-members resolution:"
      printf '%s\n' "$raw"; } >&2
    return 1
  fi
  if tree_names_scp_testing_crate "$raw"; then
    echo "scp-testing"
  fi
}

# ---------------------------------------------------------------------------
# assert_resolver_sees_own_feature_table_activation
#   Positive control on the RESOLVER, not on the ⊆ decision procedure. Returns 0
#   when the resolver reports the witness row, 1 when it does not.
#
#   CRITERION: the resolver reports a feature that a shipped artifact's OWN
#   `[features]` table activates on one of that artifact's dependencies. A
#   resolver that reads only the `cargo tree -e features` edge rendering reports
#   nothing for that class, and the two binaries in ARTIFACTS carry an empty
#   feature-arg string, so their entire nullifier exposure runs through it.
#
#   WITNESS: `crates/scp-ffi/Cargo.toml` declares
#   `server = ["scp-ffi-common/server", "dep:scp-node"]`, and this gate builds
#   scp-ffi with `--no-default-features --features server`, so a correct resolver
#   reports `scp-ffi-common/server`. Measured against the edge-only reader this
#   gate used before: `cargo tree -e features,no-dev -p scp-ffi
#   --no-default-features --features server` printed no
#   `scp-ffi-common feature "server"` line at all.
#
#   This control runs BEFORE the artifact loop, so a resolver that has gone blind
#   cannot print ten OK lines ahead of its own failure. Renaming that feature
#   must break this control loudly; re-point the witness at another own-table
#   activation rather than deleting the control.
# ---------------------------------------------------------------------------
assert_resolver_sees_own_feature_table_activation() {
  local witness_crate="scp-ffi"
  local witness_features="--no-default-features --features server"
  local witness_entry="scp-ffi-common/server"
  local resolved rc=0
  echo ">> positive control: the resolver reports a feature an artifact's own [features] table activates on a dependency"
  if ! resolved="$(resolve_scp_features "$witness_crate" "$witness_features")"; then
    echo "   FAIL — the positive-control resolution itself failed for '$witness_crate'."
    return 1
  fi
  printf '%s\n' "$resolved" | grep -xF "$witness_entry" >/dev/null || rc=$?
  if [[ "$rc" -gt 1 ]]; then
    echo "grep failed with status $rc while probing a resolved feature set for '$witness_entry'" >&2
    exit 1
  fi
  if [[ "$rc" -eq 0 ]]; then
    echo "   OK — '$witness_entry' is reported for \`$witness_crate $witness_features\`"
    return 0
  fi
  echo "   FAIL — the resolver did NOT report '$witness_entry' for"
  echo "          \`cargo tree -p $witness_crate $witness_features\`, although"
  echo "          crates/scp-ffi/Cargo.toml declares"
  echo "          server = [\"scp-ffi-common/server\", \"dep:scp-node\"]."
  echo "          A resolver blind to a package's own [features] table cannot see"
  echo "          a nullifier that scp-node or scp-relay enables through its own"
  echo "          manifest — both are gated here with an EMPTY feature-arg string."
  echo "          Read cargo's resolved feature list (--format '{f}|{p}'); do NOT"
  echo "          go back to reading the \`-e features\` edge rendering alone."
  return 1
}

# ---------------------------------------------------------------------------
# assert_positive_control_rejects_nullifier_build
#   REAL-TREE positive control on the whole gate: resolve
#   `scp-node --features testing` through the same union path run_gate uses for a
#   shipped artifact, and require the ⊆ check to REJECT it. Returns 0 on
#   rejection, 1 when that resolution passes the ⊆ check.
#
#   WHY A REAL-TREE CONTROL AND NOT ONLY A SYNTHETIC FIXTURE
#   -------------------------------------------------------
#   The fixture harness drives check_subset with hand-written strings, so it
#   proves the DECISION PROCEDURE rejects a nullifier row. It cannot prove the
#   RESOLUTION produces that row from a real workspace, and that is exactly what
#   broke: `cargo tree -e features,no-dev -p scp-node --features testing`
#   extracted a set byte-identical to the clean resolve, so every synthetic
#   fixture stayed green while the gate could not fail on the regression the
#   scp-node and scp-relay ARTIFACTS entries exist to catch.
#
#   `crates/scp-node/Cargo.toml` declares `testing = ["scp-dht/testing",
#   "scp-platform/testing", "allow_unencrypted_storage"]`, none of which this
#   allowlist admits, so a working gate MUST reject this resolution. A cargo
#   failure here — scp-node losing its `testing` feature — fails the control
#   rather than passing it: an unresolvable control proves nothing.
# ---------------------------------------------------------------------------
assert_positive_control_rejects_nullifier_build() {
  local control_resolved control_offenders
  if ! control_resolved="$(resolve_scp_features scp-node "--features testing")"; then
    echo "   FAIL — the positive control did not resolve. Does 'scp-node' still"
    echo "          declare a 'testing' feature? A control that cannot resolve"
    echo "          proves nothing about whether this gate can fail."
    return 1
  fi
  if control_offenders="$(check_subset "$control_resolved" "$PERMITTED_ALLOWLIST")"; then
    echo "   FAIL — a scp-node build with --features testing passed the ⊆ check."
    echo "          That build compiles InMemoryDhtClient, DhtMode::Memory,"
    echo "          build_memory_did_method and ProtocolRepository::new_for_testing."
    echo "          This gate cannot fail on the regression it exists to catch, so"
    echo "          its OK lines above are a false guarantee. Fix the resolution —"
    echo "          do NOT delete this control."
    return 1
  fi
  echo "   OK — rejected, on $(printf '%s\n' "$control_offenders" | grep -c .) non-allowlisted feature(s):"
  printf '%s\n' "$control_offenders" | sed 's/^/       ✗ /'
  return 0
}

# ---------------------------------------------------------------------------
# Real gate.
# ---------------------------------------------------------------------------
run_gate() {
  local failures=0
  echo "G1 shipped-feature-graph gate (ADR-062 §Decision 6) — dev-deps EXCLUDED"
  echo "-------------------------------------------------------------------------"
  # The allowlist every ⊆ check below reads is the registry's first column, so
  # the registry's rows are checked before any artifact is.
  echo ">> every PERMITTED_FEATURE_REGISTRY row is classified durability-only or real-backend"
  local registry_offenders
  if registry_offenders="$(registry_classification_offenders "$PERMITTED_FEATURE_REGISTRY")"; then
    echo "   ok   — $(printf '%s\n' "$PERMITTED_FEATURE_REGISTRY" | wc -l | tr -d ' ') rows, each with one classification and a reason"
  else
    echo "   FAIL — PERMITTED_FEATURE_REGISTRY row(s) carry no admissible classification:"
    printf '%s\n' "$registry_offenders" | sed 's/^/       ✗ /'
    failures=$((failures + 1))
  fi
  echo
  # Prove the resolver still sees the activation class the edge rendering misses
  # BEFORE reading any artifact, so a blind resolver cannot print a run of OK
  # lines ahead of its own failure.
  assert_resolver_sees_own_feature_table_activation || failures=$((failures + 1))
  echo
  echo ">> every scp-runtime* gating feature is a NULLIFIER_CONTROL_FEATURES entry"
  local runtime_meta unlisted unlisted_rc
  if ! runtime_meta="$(cargo metadata --no-deps --format-version 1 2>/dev/null)"; then
    echo "   FAIL — cargo metadata failed"
    failures=$((failures + 1))
  else
    unlisted_rc=0
    unlisted="$(runtime_gating_features_unlisted "$runtime_meta")" || unlisted_rc=$?
    case "$unlisted_rc" in
      0)
        echo "   ok   — each scp-runtime* testing / allow_unencrypted_storage / saga-witness-test-mint / outlet-capability-test-grant feature is listed"
        ;;
      1)
        echo "   FAIL — scp-runtime* gating feature(s) missing from NULLIFIER_CONTROL_FEATURES:"
        printf '          %s\n' "$unlisted"
        failures=$((failures + 1))
        ;;
      *)
        echo "   FAIL — the gating-feature check did not run (helper exit $unlisted_rc), so no feature was checked"
        failures=$((failures + 1))
        ;;
    esac
  fi
  echo
  local reached_union=""
  for spec in "${ARTIFACTS[@]}"; do
    local crate="${spec%%|*}" features="${spec#*|}"
    echo ">> $crate  ($features)"

    # Crate dimension FIRST, so a feature-dimension `continue` below cannot skip
    # it. A resolution failure FAILS LOUD and contributes nothing to the union.
    local reached
    # shellcheck disable=SC2086
    if reached="$(resolve_crate_set -p "$crate" $features)"; then
      assert_crates_permitted "$reached" "$PERMITTED_CRATES" || failures=$((failures + 1))
      reached_union="$(printf '%s\n%s' "$reached_union" "$reached")"
    else
      echo "   FAIL — the local crate set this artifact reaches did not resolve"
      echo "          (cargo failed or a rendering yielded no local crate node)."
      failures=$((failures + 1))
    fi

    local resolved offenders
    # resolve_scp_features returns non-zero (and surfaces cargo's stderr) if
    # either rendering fails to resolve or yields an empty extraction; the
    # non-empty guard additionally rejects an empty union from any cause. Either
    # way the artifact FAILS LOUD — an empty set must NEVER be accepted as a
    # vacuous "empty ⊆ allowlist" pass.
    if ! resolved="$(resolve_scp_features "$crate" "$features")" \
        || ! resolution_is_nonempty "$resolved"; then
      echo "   FAIL — resolved SCP-crate feature set is EMPTY (cargo resolution"
      echo "          failed, one of the two renderings changed shape, or the"
      echo "          feature args are wrong — e.g. '$features' names a feature"
      echo "          '$crate' does not have). Every gated artifact"
      echo "          configuration legitimately resolves a NON-EMPTY set under"
      echo "          both renderings; refusing to treat an empty resolution as"
      echo "          'empty ⊆ allowlist' PASS."
      failures=$((failures + 1))
      continue
    fi
    # A present scp-testing crate is itself a nullifier — fold it into the set so
    # the ⊆ check rejects it (it is never on the allowlist). The probe fails loud
    # (non-zero) on a cargo error; refuse to read a probe failure as "no
    # test-harness crate present" (that would be fail-open).
    local testing_crate
    if ! testing_crate="$(resolve_scp_testing_crate "$crate" "$features")"; then
      echo "   FAIL — scp-testing presence probe failed (cargo resolution error);"
      echo "          refusing to read a probe failure as 'no nullifier crate present'."
      failures=$((failures + 1))
      continue
    fi
    [[ -n "$testing_crate" ]] && resolved="$(printf '%s\n%s' "$resolved" "$testing_crate")"

    if offenders="$(check_subset "$resolved" "$PERMITTED_ALLOWLIST")"; then
      echo "   OK — resolved SCP-crate feature set ⊆ permitted-production allowlist"
    else
      echo "   FAIL — resolved features NOT on the permitted-production allowlist:"
      printf '%s\n' "$offenders" | sed 's/^/       ✗ /'
      echo "   The allowlist leaves each of these out, so no shipped artifact may"
      echo "   resolve it. The features the allowlist leaves out include every"
      echo "   test-harness / nullifier feature; scp-transport/postgres-blob and"
      echo "   scp-transport/s3-blob; scp-node/cloud-blobs and scp-relay/cloud-blobs,"
      echo "   the off-by-default features that compile those two backends; and"
      echo "   optional transport features such as scp-node/quic and scp-node/upnp"
      echo "   (ADR-062 §Decision 6 and §Enforcement G1; ZERO-nullifier mandate,"
      echo "   zero nullifier exceptions)."
      failures=$((failures + 1))
    fi

    local excluded
    if excluded="$(artifact_excluded_offenders "$crate" "$resolved" \
        "$(printf '%s\n' "${ARTIFACT_EXCLUDED_FEATURES[@]}")")"; then
      echo "   OK — resolves no feature ARTIFACT_EXCLUDED_FEATURES excludes for $crate"
    else
      echo "   FAIL — resolves a feature ARTIFACT_EXCLUDED_FEATURES excludes for $crate:"
      printf '%s\n' "$excluded" | sed 's/^/       ✗ /'
      echo "   Remove the dependency edge that enables it; the comment above"
      echo "   ARTIFACT_EXCLUDED_FEATURES says why this artifact must not build it."
      failures=$((failures + 1))
    fi
  done

  # Crate dimension for every package a shipping file builds that no
  # default-feature ARTIFACTS entry already resolved. The drift check admits a
  # default-members node as gated, so without this a package built by `-p` from
  # that set would ship with no crate check.
  local shipped_roots root reached
  if ! shipped_roots="$(packages_built_by_shipping_files)"; then
    echo ">> packages built by a shipping file"
    echo "   FAIL — the shipping files could not be read, so the packages they build"
    echo "          got no crate check."
    failures=$((failures + 1))
  else
    for root in $(packages_without_default_artifact_entry "$shipped_roots" "$(printf '%s\n' "${ARTIFACTS[@]}")"); do
      echo ">> $root  (default features; built by a shipping file, no default-feature ARTIFACTS entry)"
      if reached="$(resolve_crate_set -p "$root")"; then
        assert_crates_permitted "$reached" "$PERMITTED_CRATES" || failures=$((failures + 1))
        reached_union="$(printf '%s\n%s' "$reached_union" "$reached")"
      else
        echo "   FAIL — the local crate set this package reaches did not resolve"
        echo "          (cargo failed or a rendering yielded no local crate node)."
        failures=$((failures + 1))
      fi
    done
  fi

  echo ">> PERMITTED_CRATES hygiene  (every entry reached by at least one checked graph)"
  assert_every_permitted_crate_is_reached "$reached_union" "$PERMITTED_CRATES" \
    || failures=$((failures + 1))

  # The union a bare `cargo build` at the workspace root compiles. Resolver 2
  # unifies normal-dependency features across every default member, so this
  # union can carry a nullifier no per-artifact check above would see. The only
  # such command in a shipping file is the "Build all crates" compile-coverage
  # step of `.github/workflows/build-matrix.yml`, which
  # DECLARED_NON_SHIPPING_PACKAGE_LINES declares; that step uploads nothing. Half 2
  # of assert_shipping_invocations_are_gated fails every other bare build a
  # shipping-file command spells with the command word `cargo`, and every
  # command whose word is neither `cargo`, a NO_BUILD_COMMAND_WORDS word nor a
  # declared command; it does not see what a script or an action a shipping file
  # calls goes on to run.
  echo ">> default-members  (bare \`cargo build\` at this workspace root)"
  local dm_resolved dm_offenders dm_testing
  if ! dm_resolved="$(resolve_default_members_features)" \
      || ! resolution_is_nonempty "$dm_resolved"; then
    echo "   FAIL — resolved SCP-crate feature set is EMPTY (cargo resolution"
    echo "          failed). A default-members build legitimately resolves a"
    echo "          NON-EMPTY set; refusing to treat an empty resolution as"
    echo "          'empty ⊆ allowlist' PASS."
    failures=$((failures + 1))
  elif ! dm_testing="$(resolve_default_members_testing_crate)"; then
    echo "   FAIL — scp-testing presence probe failed (cargo resolution error);"
    echo "          refusing to read a probe failure as 'no nullifier crate present'."
    failures=$((failures + 1))
  else
    [[ -n "$dm_testing" ]] && dm_resolved="$(printf '%s\n%s' "$dm_resolved" "$dm_testing")"
    if dm_offenders="$(check_subset "$dm_resolved" "$PERMITTED_ALLOWLIST")"; then
      echo "   OK — resolved SCP-crate feature set ⊆ permitted-production allowlist"
    else
      echo "   FAIL — a bare workspace build resolves features NOT on a"
      echo "   permitted-production allowlist:"
      printf '%s\n' "$dm_offenders" | sed 's/^/       ✗ /'
      echo "   Resolver 2 unified them from a default member's NORMAL dependency"
      echo "   edge. Move that edge to [dev-dependencies], or drop that member"
      echo "   from \`default-members\` in a root Cargo.toml — do NOT add that"
      echo "   feature to this allowlist."
      failures=$((failures + 1))
    fi
  fi

  # Real-tree positive control — proves the resolution above can actually go red
  # on the workspace this run reads, not only on a synthetic fixture.
  echo ">> positive control  (scp-node --features testing MUST be rejected)"
  assert_positive_control_rejects_nullifier_build || failures=$((failures + 1))

  return "$failures"
}

# ---------------------------------------------------------------------------
# Self-test / fixture harness (AC7 + AC8 behavioral proofs).
# ---------------------------------------------------------------------------
fixture_failures=0
same_string() { # <actual> <expected> — exit 0 iff equal, so a caller reads a command status
  [[ "$1" == "$2" ]]
}
contains_text() { # <text> <fragment> — exit 0 iff <text> contains <fragment>, read as a command status
  [[ "$1" == *"$2"* ]]
}
expect() { # <label> <expected: PASS|FAIL> <actual-rc>
  local label="$1" expected="$2" rc="$3" actual
  [[ "$rc" -eq 0 ]] && actual="PASS" || actual="FAIL"
  if [[ "$actual" == "$expected" ]]; then
    echo "   ok   — $label (expected $expected)"
  else
    echo "   FAIL — $label (expected $expected, got $actual)"
    fixture_failures=$((fixture_failures + 1))
  fi
}

# assert_every_pipeline_reader_consumes_its_input
#   Structural proof that no pipeline in THIS FILE can repeat the SIGPIPE
#   fail-open that tree_names_scp_testing_crate's comment describes.
#
#   The four (SIGPIPE) fixtures below drive tree_names_scp_testing_crate with
#   synthetic trees, so they prove that ONE probe reads its whole input. They
#   cannot see a second probe written elsewhere in this file, and
#   resolve_default_members_testing_crate carried exactly such a second probe:
#   `printf | grep -qE` over the tree `cargo tree -e no-dev` prints for every
#   default member. This fixture closes that gap over the whole file.
#
#   CRITERION: every stage this file pipes into reads its input to end of file.
#   A stage that exits before its writer finishes kills that writer with SIGPIPE,
#   `set -o pipefail` reports 141, and an `if` on that pipeline takes its else
#   branch — the fail-open verdict on a ZERO-nullifier gate.
#
#   The criterion is decidable over this file because the commands this file
#   pipes into are `grep`, `sed`, `sort`, `comm`, `tr`, and a bash `while` loop,
#   and only `grep` among them offers an early exit: `-q`/`--quiet`/`--silent`
#   stops at a first match, and `-m N`/`--max-count=N` stops at an Nth one.
#   `sed`, `sort`, `comm`, and `tr` read to end of file under every invocation
#   this file writes, and a bash loop reads to end of file by construction.
#
#   `awk` is the one command in that neighbourhood that can stop early on its own
#   program's `exit`, and deciding whether a given awk program reaches `exit`
#   means reading a program that spans lines, which a line-matching grep cannot
#   do. `extract_package_features` therefore splits its comma list in a bash
#   loop, and this fixture rejects a pipe into `awk` outright rather than
#   inspecting one. Rejecting a pipe into `awk` or into `head`, plus those two
#   grep options, decides the criterion rather than sampling spellings of it.
#   Anyone who wants awk here has to state, in this comment, why the program they
#   wrote reads to end of file — and then this fixture needs a rule that reads
#   that program, not this one.
assert_every_pipeline_reader_consumes_its_input() {
  echo ">> fixture: every stage this gate pipes into reads its whole input, so no probe can report SIGPIPE (141) as a verdict"
  local self offenders
  self="$GATE_SELF"
  expect "(sigpipe) the file this fixture scans is this gate, by an absolute path" "PASS" \
    "$([[ "$self" == /* && -r "$self" && "${self##*/}" == "${BASH_SOURCE[0]##*/}" ]] && echo 0 || echo 1)"
  offenders="$(grep -nE '\|[[:space:]]*(head[[:space:]]|awk[[:space:]]|grep[[:space:]]+(-[a-zA-Z]*q|--quiet|--silent|-m[[:space:]]|--max-count))' "$self" \
    | grep -vE '^[0-9]+:[[:space:]]*#' || true)"
  if [[ -n "$offenders" ]]; then
    echo "   FAIL — a pipeline stage below can stop before its writer finishes, so pipefail"
    echo "          reports 141 and the enclosing test reads a match as a NON-match:"
    printf '%s\n' "$offenders" | sed 's/^/       x /'
    echo "          Write 'grep -E ... >/dev/null' and read grep's own status instead."
    echo "          Split a list in a bash loop rather than in a pipe into awk, whose"
    echo "          program can carry an 'exit' that this line-matching check cannot read."
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  echo "   ok   — no pipeline in this gate feeds a reader that can stop early"
}

# assert_every_cargo_tree_resolves_every_target
#   Structural proof that no dependency-graph absence proof under scripts/ reads
#   one host triple.
#
#   CRITERION: every `cargo tree` invocation in every shell script under
#   scripts/ names `--target all`. Without it cargo evaluates each
#   `[target.'cfg(…)'.dependencies]` table against the triple the runner
#   compiles for and DISCARDS every edge whose cfg is false there, so a
#   dependency added under `cfg(target_os = "ios")` is absent from a graph
#   resolved on ubuntu-latest while `.github/workflows/build-matrix.yml` compiles
#   it into a signed xcframework.
#
#   The criterion is decidable over these files because bash starts a command
#   word at a line start, or after `$(`, an unescaped backtick, `|`, `;`, or `&`,
#   and this fixture matches `cargo` at each of those positions. A `\`` sequence
#   is a literal backtick and starts no command, so the `sed` stage below deletes
#   every escaped backtick before the match; it runs line for line, so grep's
#   line numbers still name the source line. Without that stage a prose line
#   quoting a cargo command inside an escaped-backtick pair read as an
#   invocation. It covers scripts/check-protocol-deps.sh as well as this file:
#   that gate proves scp-protocol depends on no tokio / scp-platform / openmls,
#   and crates/scp-protocol/Cargo.toml already carries a
#   `[target.'cfg(target_arch = "wasm32")'.dependencies]` table, so the same
#   host-triple blindness would hide a banned crate declared under a cfg.
assert_every_cargo_tree_resolves_every_target() {
  echo ">> fixture: every cargo tree invocation under scripts/ names --target all, so no cfg-gated dependency edge is invisible to an absence proof"
  local script offenders all_offenders="" cmd_word
  cmd_word='(^|[`;&|]|\$\()[[:space:]]*cargo[[:space:]]+tree[[:space:]]'
  while IFS= read -r script; do
    offenders="$(sed -E 's/\\`//g' "$script" \
      | grep -nE "$cmd_word" \
      | grep -vE '^[0-9]+:[[:space:]]*#' \
      | grep -vF -e '--target all' || true)"
    if [[ -n "$offenders" ]]; then
      all_offenders="$all_offenders$(printf '%s\n' "$offenders" | sed "s|^|${script}:|")
"
    fi
  done < <(find scripts -type f -name '*.sh' | sort)
  if [[ -n "${all_offenders//[[:space:]]/}" ]]; then
    echo "   FAIL — a cargo tree invocation below resolves only the runner's host"
    echo "          triple, so every cfg-gated dependency edge that is false there"
    echo "          is absent from a graph this repository reads as proof:"
    printf '%s\n' "$all_offenders" | sed -E '/^$/d; s/^/       x /'
    echo "          Add '--target all' so cargo resolves the union over every triple."
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  echo "   ok   — every cargo tree invocation under scripts/ resolves every target triple"
}

# assert_permitted_print_modes_emit_the_lists
#   CRITERION: `--print-permitted-features` writes PERMITTED_ALLOWLIST and
#   `--print-permitted-crates` writes PERMITTED_CRATES, each exactly as this gate
#   holds it and with no other line, and each exits non-zero, writing nothing to
#   stdout, when its list is empty. `scripts/check-standalone-crates.sh` reads the
#   two lists through these modes, so a standalone crate is held to the sets a
#   shipped artifact is held to.
assert_permitted_print_modes_emit_the_lists() {
  echo ">> fixture: --print-permitted-features and --print-permitted-crates write the lists this gate holds"
  local self printed rc plant_dir copy mode list
  self="$GATE_SELF"
  for mode in features crates; do
    if [[ $mode == features ]]; then list="$PERMITTED_ALLOWLIST"; else list="$PERMITTED_CRATES"; fi
    printed="$(bash "$self" --print-permitted-$mode)"; rc=$?
    expect "(print-permitted) --print-permitted-$mode exits 0" "PASS" "$rc"
    same_string "$printed" "$list"; rc=$?
    expect "(print-permitted) --print-permitted-$mode writes its list and no other line" "PASS" "$rc"
  done
  plant_dir="$(mktemp -d)"
  copy="$plant_dir/${self##*/}"
  sed '$d' "$self" > "$copy"
  printf '%s\n' 'PERMITTED_ALLOWLIST=""' 'PERMITTED_CRATES=""' 'main "$@"' >> "$copy"
  for mode in features crates; do
    printed="$(bash "$copy" --print-permitted-$mode 2>/dev/null)"; rc=$?
    expect "(print-permitted) a copy whose list is empty FAILS --print-permitted-$mode" "FAIL" "$rc"
    same_string "$printed" ""; rc=$?
    expect "(print-permitted) that copy writes nothing to stdout for --print-permitted-$mode" "PASS" "$rc"
  done
  rm -rf "$plant_dir"
}

# assert_print_modes_emit_what_this_gate_holds
#   CRITERION: `--print-artifacts` writes the ARTIFACTS array as bash holds it
#   when main runs, one entry per line and nothing else, and
#   `--print-wheel-entries` writes the entry `maturin_artifact_entry` derives for
#   each MATURIN_PROJECT_FILES file, beside that file's path, and
#   `--print-shipping-entries` writes the set shipping_build_entries derives
#   from SHIPPING_FILES. Each mode exits non-zero, writing no line, when its
#   array is empty, and `--print-shipping-entries` also when a shipping file is
#   missing or no shipping line builds a package.
#
#   Bash expands every spelling of an assignment before either mode writes a
#   line, so a copy of this file carrying an appended `ARTIFACTS+=(` writes the
#   appended entry, and a copy carrying a second `ARTIFACTS=(` assignment writes
#   the replacement rather than the block this file holds. Each plant copies this
#   file rather than writing a small stand-in, so the fixture states what a caller
#   gets from this gate, including the `cd` it runs before main.
assert_print_modes_emit_what_this_gate_holds() {
  echo ">> fixture: --print-artifacts writes the array bash holds and --print-wheel-entries writes one entry per maturin project file"
  local self expected printed rc plant_dir copy last_line project_file

  self="$GATE_SELF"
  expect "(print-modes) the file this fixture re-runs is this gate, by an absolute path" "PASS" \
    "$([[ "$self" == /* && -r "$self" && "${self##*/}" == "${BASH_SOURCE[0]##*/}" ]] && echo 0 || echo 1)"
  expected="$(printf '%s\n' "${ARTIFACTS[@]}")"
  printed="$(bash "$self" --print-artifacts)"; rc=$?
  expect "(print-modes) --print-artifacts exits 0" "PASS" "$rc"
  same_string "$printed" "$expected"; rc=$?
  expect "(print-modes) its output is the ARTIFACTS array and carries no other line this gate writes" "PASS" "$rc"

  expected="$(for project_file in "${MATURIN_PROJECT_FILES[@]}"; do
    printf '%s\t%s\n' "$project_file" "$(maturin_artifact_entry "$project_file")"
  done)"
  printed="$(bash "$self" --print-wheel-entries)"; rc=$?
  expect "(print-modes) --print-wheel-entries exits 0" "PASS" "$rc"
  same_string "$printed" "$expected"; rc=$?
  expect "(print-modes) its output names each maturin project file and the entry maturin_artifact_entry derives from it" "PASS" "$rc"

  expected="$(shipping_build_entries "$(shipping_commands "${SHIPPING_FILES[@]}")" \
    "$(printf '%s\n' "$DECLARED_NON_SHIPPING_PACKAGE_LINES" "$DECLARED_SHIPPING_FEATURE_FLAG_LINES" "$DECLARED_UNREAD_COMMANDS")")"
  printed="$(bash "$self" --print-shipping-entries)"; rc=$?
  expect "(print-modes) --print-shipping-entries exits 0" "PASS" "$rc"
  same_string "$printed" "$expected"; rc=$?
  expect "(print-modes) its output is the set shipping_build_entries derives from SHIPPING_FILES" "PASS" "$rc"
  printf '%s\n' "$printed" | grep -xF 'scp-ffi-uniffi|--features vendored-openssl' >/dev/null; rc=$?
  expect "(print-modes) that set holds the uniffi client configuration the shipping files build" "PASS" "$rc"
  local entries_lines
  entries_lines="$(printf 'f\t%s\n' \
    'cargo'$'\t''cargo build -p scp-ffi-napi --release --target x86_64-pc-windows-msvc --features vendored-openssl' \
    'cargo'$'\t''cargo build --release --offline -p scp-relay' \
    'cargo'$'\t''cargo run --release -p scp-ffi-uniffi --features vendored-openssl --bin uniffi-bindgen -- generate' \
    'cargo'$'\t''cargo build --release -p scp-ffi-uniffi' \
    'cargo'$'\t''cargo publish -p scp-core --allow-dirty' \
    'cargo'$'\t''cargo chef cook --release --offline --recipe-path recipe.json -p scp-node' \
    'cargo'$'\t''cargo build --release --target x86_64-pc-windows-msvc' \
    'cargo'$'\t''cargo build -p scp-ffi --features scp-ffi/testing' \
    'echo'$'\t''echo cargo build -p scp-ffi-napi' \
    'cargo'$'\t''cargo build -p scp-ffi-uniffi --features testing')"
  same_string "$(shipping_build_entries "$entries_lines" 'f'$'\t''cargo build -p scp-ffi-uniffi --features testing')" \
    "$(printf '%s\n' 'scp-ffi-napi|--features vendored-openssl' 'scp-ffi-uniffi|' 'scp-ffi-uniffi|--features vendored-openssl' 'scp-ffi|--features scp-ffi/testing' 'scp-relay|')"; rc=$?
  expect "(print-modes) shipping_build_entries keeps each build and run command naming a package, featureless included, and drops publish, chef, package-less, non-cargo and declared commands" "PASS" "$rc"

  # Each plant deletes the `main "$@"` line, adds an assignment, and writes that
  # line back, so the added assignment runs before main reads the array. A copy
  # whose last line held something else would carry dead code and prove nothing,
  # so this reads the line it is about to delete.
  plant_dir="$(mktemp -d)"
  mkdir -p "$plant_dir/scripts"
  copy="$plant_dir/scripts/gate.sh"
  last_line="$(tail -n 1 "$self")"
  same_string "$last_line" 'main "$@"'; rc=$?
  expect "(print-modes) this file's last line invokes main, which is the line each plant below writes back" "PASS" "$rc"

  sed '$d' "$self" > "$copy"
  printf '%s\n' 'ARTIFACTS+=("planted-appender|")' 'main "$@"' >> "$copy"
  printed="$(bash "$copy" --print-artifacts)"; rc=$?
  expect "(print-modes) a copy carrying an ARTIFACTS+=( appender exits 0" "PASS" "$rc"
  same_string "$printed" "$(printf '%s\n' "${ARTIFACTS[@]}"; echo 'planted-appender|')"; rc=$?
  expect "(print-modes) that copy writes the appended entry" "PASS" "$rc"

  sed '$d' "$self" > "$copy"
  printf '%s\n' 'ARTIFACTS=("planted-second|")' 'main "$@"' >> "$copy"
  printed="$(bash "$copy" --print-artifacts)"; rc=$?
  expect "(print-modes) a copy carrying a second ARTIFACTS=( assignment exits 0" "PASS" "$rc"
  same_string "$printed" "planted-second|"; rc=$?
  expect "(print-modes) that copy writes what bash holds after the second assignment, not the first block" "PASS" "$rc"

  sed '$d' "$self" > "$copy"
  printf '%s\n' 'ARTIFACTS=()' 'main "$@"' >> "$copy"
  # The two empty-array cases also read stderr: bash before 4.4 aborts on an
  # empty "${array[@]}" under `set -u` for a reason of its own, so the exit code
  # alone would not show that the guard in main ran.
  local print_err="$plant_dir/stderr"
  printed="$(bash "$copy" --print-artifacts 2>"$print_err")"; rc=$?
  expect "(print-modes) a copy whose ARTIFACTS is empty FAILS --print-artifacts" "FAIL" "$rc"
  same_string "$printed" ""; rc=$?
  expect "(print-modes) that copy writes no line" "PASS" "$rc"
  same_string "$(cat "$print_err")" "--print-artifacts: ARTIFACTS is empty"; rc=$?
  expect "(print-modes) that copy states ARTIFACTS is empty" "PASS" "$rc"

  sed '$d' "$self" > "$copy"
  printf '%s\n' 'MATURIN_PROJECT_FILES=()' 'main "$@"' >> "$copy"
  printed="$(bash "$copy" --print-wheel-entries 2>"$print_err")"; rc=$?
  expect "(print-modes) a copy whose MATURIN_PROJECT_FILES is empty FAILS --print-wheel-entries" "FAIL" "$rc"
  same_string "$printed" ""; rc=$?
  expect "(print-modes) that copy writes no line" "PASS" "$rc"
  same_string "$(cat "$print_err")" "--print-wheel-entries: MATURIN_PROJECT_FILES is empty"; rc=$?
  expect "(print-modes) that copy states MATURIN_PROJECT_FILES is empty" "PASS" "$rc"

  sed '$d' "$self" > "$copy"
  printf '%s\n' 'SHIPPING_FILES=("nowhere/Dockerfile")' 'main "$@"' >> "$copy"
  printed="$(bash "$copy" --print-shipping-entries 2>"$print_err")"; rc=$?
  expect "(print-modes) a copy naming a shipping file that does not exist FAILS --print-shipping-entries" "FAIL" "$rc"
  same_string "$printed" ""; rc=$?
  expect "(print-modes) that copy writes no line" "PASS" "$rc"

  printf 'FROM scratch\n' > "$plant_dir/Empty"
  sed '$d' "$self" > "$copy"
  printf '%s\n' "SHIPPING_FILES=(\"$plant_dir/Empty\")" 'main "$@"' >> "$copy"
  printed="$(bash "$copy" --print-shipping-entries 2>"$print_err")"; rc=$?
  expect "(print-modes) a copy whose shipping files build no package FAILS --print-shipping-entries" "FAIL" "$rc"
  same_string "$(cat "$print_err")" "--print-shipping-entries: no shipping line builds a package"; rc=$?
  expect "(print-modes) that copy states no shipping line builds a package" "PASS" "$rc"

  sed '$d' "$self" > "$copy"
  printf '%s\n' "MATURIN_PROJECT_FILES=(\"$REPO_ROOT/${MATURIN_PROJECT_FILES[0]}\")" 'main "$@"' >> "$copy"
  printed="$(bash "$copy" --print-wheel-entries 2>/dev/null)"; rc=$?
  expect "(print-modes) a copy naming only the first maturin project file by its absolute path exits 0" "PASS" "$rc"
  same_string "$printed" "$REPO_ROOT/${MATURIN_PROJECT_FILES[0]}"$'\t'"$(maturin_artifact_entry "${MATURIN_PROJECT_FILES[0]}")"; rc=$?
  expect "(print-modes) that copy writes the file's line, so the next case's readable file is readable" "PASS" "$rc"

  sed '$d' "$self" > "$copy"
  printf '%s\n' "MATURIN_PROJECT_FILES=(\"$REPO_ROOT/${MATURIN_PROJECT_FILES[0]}\" \"nowhere/pyproject.toml\")" 'main "$@"' >> "$copy"
  printed="$(bash "$copy" --print-wheel-entries 2>/dev/null)"; rc=$?
  expect "(print-modes) a copy naming a maturin project file the reader cannot read FAILS --print-wheel-entries" "FAIL" "$rc"
  same_string "$printed" ""; rc=$?
  expect "(print-modes) that copy writes no line, not even for the readable file listed before the unreadable one" "PASS" "$rc"
  rm -rf "$plant_dir"
}

# ---------------------------------------------------------------------------
# normalize_shipping_lines <text>
#   Emit the lines of <text> with leading and trailing whitespace removed and
#   every internal whitespace run collapsed to one space, empty lines dropped,
#   sorted-unique. Both declaration lists near ARTIFACTS are written in this
#   normalized form, so a line indented inside a YAML `run: |` block compares
#   equal to the declaration a reader wrote flush-left.
# ---------------------------------------------------------------------------
normalize_shipping_lines() {
  printf '%s\n' "$1" \
    | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/[[:space:]]+/ /g; /^$/d' \
    | sort -u
}

# ---------------------------------------------------------------------------
# The option grammar cargo's argument parser (clap) accepts. Both readers below
# walk the whitespace-separated tokens of a line under this grammar, so a line
# carries an option when the grammar says it does, whichever of the accepted
# spellings the line uses:
#
#   --<long> VALUE      --<long>=VALUE
#   -<x> VALUE          -<x>VALUE          -<x>=VALUE
#   -ab<x> VALUE        -ab<x>VALUE        -ab<x>=VALUE
#
# The third row is a short-flag cluster: cargo reads each letter as a flag until
# it reaches a letter that takes a value, and that letter consumes the rest of
# the token, or the next token when the rest is empty. cargo rejects an
# abbreviated long option (`cargo build --feat x` exits 1), so the long spelling
# is exact. The readers cannot know which earlier letter of a cluster consumes
# the rest of the token (`-Fp…` is a feature named `p…`, not a package), so they
# read a cluster as carrying <x> whenever <x> appears anywhere in it. That reads
# MORE lines than cargo does, never fewer, and every extra line fails closed:
# an extra feature-flag line has to be declared, and an extra package value
# either fails the `scp-` name filter or fails the gate naming its line.
#
# An earlier revision matched one spelling per option (`-F ` with a following
# space, `-p ` with a following space), so `-Fscp-node/testing` in Dockerfile
# shipped a nullifier feature under a passing gate. The grammar above is what
# cargo accepts, so a spelling that grammar admits is a spelling these readers
# see.
# ---------------------------------------------------------------------------

# cargo_option_values <lines> <long-name> <short-letter>
#   Emit, one per line, the value every occurrence of the option receives on
#   every line of <lines>, under the grammar above. A `--<long>` or a cluster
#   ending in <short-letter> at the end of a line emits an empty value, which
#   every caller drops.
cargo_option_values() {
  local long="$2" short="$3" line tok i n
  local -a toks
  while IFS= read -r line; do
    read -r -a toks <<<"$line"
    n=${#toks[@]}
    for ((i = 0; i < n; i++)); do
      tok="${toks[i]}"
      case "$tok" in
        --"$long")      printf '%s\n' "${toks[i + 1]:-}" ;;
        --"$long"=*)    printf '%s\n' "${tok#--"$long"=}" ;;
        --*)            ;;
        -*"$short")     printf '%s\n' "${toks[i + 1]:-}" ;;
        -*"$short"*)    tok="${tok#*"$short"}"; printf '%s\n' "${tok#=}" ;;
      esac
    done
  done <<<"$1"
}

# lines_carrying_cargo_feature_selection <lines>
#   Emit every line of <lines> that carries a flag which changes cargo's feature
#   resolution: `--features` (with a following or an attached value), `-F` in
#   any short spelling the grammar above admits, `--all-features`, or
#   `--no-default-features`. Those four options are the closed set cargo
#   documents for feature selection; the grammar decides the spellings.
lines_carrying_cargo_feature_selection() {
  local line tok
  local -a toks
  while IFS= read -r line; do
    read -r -a toks <<<"$line"
    for tok in "${toks[@]+"${toks[@]}"}"; do
      case "$tok" in
        --features|--features=*|--all-features|--no-default-features)
          printf '%s\n' "$line"; break ;;
        --*) ;;
        -*F*) printf '%s\n' "$line"; break ;;
      esac
    done
  done <<<"$1"
}

# ---------------------------------------------------------------------------
# packages_built_by_shipping_lines <shipping-commands> <declared-non-shipping-lines>
#   Emit one SCP package name per line, sorted-unique, for every package the
#   shipping-file commands (one per line, as shipping_commands writes the third
#   field) pass to `-p`/`--package` in any spelling the grammar above admits, or
#   list in a `for pkg in …` loop header, after dropping every command that
#   appears verbatim in <declared-non-shipping-lines>. Both arguments pass
#   through normalize_shipping_lines, so a declaration matches its command
#   whatever whitespace it carries. A value keeps only its package name:
#   surrounding quotes and a `@version` suffix are stripped, and a value that is
#   not an `scp-` name (a shell variable, a `mkdir -p` directory) is dropped.
#
#   The declaration list is what keeps this decidable rather than a guess about
#   which cargo subcommands build something: a `-p` line either names a package
#   this gate resolves, or a human declares in DECLARED_NON_SHIPPING_PACKAGE_LINES
#   why that exact line compiles no shipped artifact. Reading the subcommand
#   instead — `build` ships, `nextest` does not — would be a denylist of
#   spellings, and `cargo run -p scp-ffi-uniffi --bin uniffi-bindgen` already
#   shows a subcommand that neither reading classifies on its name alone.
#
#   Pure, so run_fixtures drives it with synthetic lines, including the case a
#   declared line must NOT suppress.
# ---------------------------------------------------------------------------
packages_built_by_shipping_lines() {
  local kept
  kept="$(comm -23 <(normalize_shipping_lines "$1") <(normalize_shipping_lines "$2"))"
  { cargo_option_values "$kept" package p \
      | sed -E "s/^[\"']//; s/[\"']$//; s/@.*$//" | grep -E '^scp-[a-z0-9-]+$' || true
    printf '%s\n' "$kept" | grep -oE '^for pkg in [a-z0-9 -]+(;|$)' \
      | sed -E 's/^for pkg in //; s/;$//' | tr ' ' '\n' || true
  } | sed -E '/^$/d' | sort -u
}

# ---------------------------------------------------------------------------
# THE CLOSED CARGO-COMMAND GRAMMAR. Half 2 of assert_shipping_invocations_are_gated
# holds every undeclared command of a shipping file whose command word is
# `cargo` to it, whether or not the command selects a feature (reason (a) of
# shipping_commands_outside_grammar). A command is what SHIPPING_COMMAND_READER
# reads, so a continuation line YAML folds or a backslash joins is part of the
# command it continues, and a line that starts a new command is judged as one.
#
# CRITERION: a cargo command passes only when every one of its words (split on
# whitespace) belongs to one production below, in order:
#
#   line     := prefix "cargo" command
#   prefix   := (nothing) | "run:" | "-" "run:" | "RUN"
#              (the reader writes a command with no prefix; the other three
#              keep cargo_line_verdict usable on a raw line)
#   command  := ("--version" | "-V")
#             | "build"         build-opt*
#             | "run"           build-opt* "--bin" NAME build-opt* [ "--" ARG* ]
#             | "publish"       publish-opt*
#             | "chef" "prepare" "--recipe-path" PATH
#             | "chef" "cook"   cook-opt*
#             | "clippy"        lint-opt* "--" "-D" "warnings"
#             | "fmt"           "--all" "--" "--check"
#   build-opt   := FLAG in CARGO_GRAMMAR_BUILD_FLAGS
#                | ("-p" | "--package") PKG | "--package=" PKG
#                | ("--features" | "-F") FEATURES | "--features=" FEATURES
#                | "--target" TARGET | "--target=" TRIPLE
#                | ("--target-dir" | "--profile") PATH | ("--target-dir=" | "--profile=") PATH
#   publish-opt := "--allow-dirty" | ("-p" | "--package") PKG
#   cook-opt    := "--release" | "--offline" | "--no-build" | "--recipe-path" PATH
#                | ("-p" | "--package") PKG
#   lint-opt    := "--workspace" | "--all-targets"
#
#   PKG       ^scp-[a-z0-9-]+$, unquoted
#   FEATURES  any one token; the ARTIFACTS rule below decides it, because every
#             entry spells its features as comma-separated unquoted names
#   TRIPLE    ^[a-z0-9_]+(-[a-z0-9_.]+)+$, unquoted
#   TARGET    TRIPLE | `${{ matrix.target }}` (three tokens) | `"$target"`
#   PATH, NAME  ^[A-Za-z0-9_][A-Za-z0-9_./-]*$, unquoted
#   ARG       ^[A-Za-z0-9_./=:-]+$, or `"$<lower-case name>"`
#
# and the command meets each count rule: every subcommand that compiles code
# which can ship names exactly one package, so that one invocation never
# unifies two packages' features and never builds the whole default-members
# set (`build`, `run` and `publish`, and `chef cook` unless it carries
# `--no-build`); a `chef cook` line carrying `--no-build` compiles nothing and
# names at most one package. A command that selects a feature (`--features`, `-F`,
# `--no-default-features`, `--all-features`) passes only when
# cargo_line_artifact_entry's string for it is an exact ARTIFACTS entry, so
# run_gate resolves the one configuration that command builds.
#
# Every other word fails the command: a shell expansion standing as a word
# (`$EXTRA`, `"${ARR[@]}"`, `$(…)`, `"$@"`, `${{ … }}` outside `--target`), a
# quoted or backslash-escaped option, an option the productions do not name
# (`--all-targets` on a build line, `--tests`, `--config`, `--manifest-path`,
# `--workspace` and `--all` on a build line), a short option spelled attached
# (`-Fx`, `-pscp-x`), a cargo global option before the subcommand (`+stable`,
# `--offline build`), and a `NAME=value` assignment before `cargo`, which can
# set a `CARGO_*` or `RUSTFLAGS` variable. A subcommand outside the productions
# (`test`, `rustc`, `nextest`) fails it. A command that an entry of
# DECLARED_SHIPPING_FEATURE_FLAG_LINES or DECLARED_NON_SHIPPING_PACKAGE_LINES
# names, in the one file the entry names, keeps its declared meaning and is not
# held to this grammar.
#
# THE EXPANSIONS TWO VALUE POSITIONS ADMIT, AND WHY. `--target` accepts
# `${{ matrix.target }}` and `"$target"`, the two forms the shipping files use
# today. A target triple selects no feature, and every resolution this gate runs
# passes `--target all`, so any triple either form yields is one run_gate already
# resolved. `"$target"` is one quoted word, so it cannot split into further cargo
# arguments. `${{ matrix.target }}` is substituted as text before the shell reads
# the command, so shipping_commands_outside_grammar holds every value of a
# `target` key of a shipping file (shipping_matrix_targets) to TRIPLE: a matrix
# value that carried a second argument fails there. `cargo run`'s ARG position after `--` accepts
# `"$<name>"`, because cargo hands those words to the program it built and reads
# none of them. No other position admits an expansion.
#
# WHY THE LINT ROWS ADMIT `--workspace`, `--all-targets` AND `--all`. `cargo
# clippy` and `cargo fmt` write no library, binary or package, so their package
# set reaches no artifact; each row admits exactly the tokens release.yml's
# preflight job runs and no feature option.
# ---------------------------------------------------------------------------
CARGO_GRAMMAR_BUILD_FLAGS="--release --offline --locked --frozen --no-default-features --all-features"
CARGO_GRAMMAR_PKG='^scp-[a-z0-9-]+$'
CARGO_GRAMMAR_TRIPLE='^[a-z0-9_]+(-[a-z0-9_.]+)+$'
CARGO_GRAMMAR_PATH='^[A-Za-z0-9_][A-Za-z0-9_./-]*$'
CARGO_GRAMMAR_ARG='^([A-Za-z0-9_./=:-]+|"\$[a-z_]+")$'

# cargo_line_verdict <line>
#   Pure. Print `accept <package>|<feature-args>` (package empty for a line that
#   names none) and return 0 when <line> belongs to the grammar above, apart
#   from the ARTIFACTS rule, which shipping_commands_outside_grammar applies.
#   Otherwise print `reject <rule>` and return 1. <feature-args> renders the
#   line's feature selection in one fixed order — `--no-default-features`, then
#   `--all-features`, then `--features <v>`, where <v> is every value the line
#   passes to `--features`/`-F`, split on commas, sorted unique and joined by
#   commas — so two spellings of one selection derive one string.
cargo_line_verdict() {
  local line="$1" tok val sub i=0 n pkgs="" npkg=0 feats="" ndf=0 naf=0 bin=0 nobuild=0
  local -a toks
  read -r -a toks <<<"$line"
  n=${#toks[@]}
  if [[ "${toks[0]:-}" == "RUN" || "${toks[0]:-}" == "run:" ]]; then i=1
  elif [[ "${toks[0]:-}" == "-" && "${toks[1]:-}" == "run:" ]]; then i=2
  fi
  [[ "${toks[i]:-}" == "cargo" ]] || { echo "reject prefix"; return 1; }
  i=$((i + 1)); sub="${toks[i]:-}"; i=$((i + 1))
  case "$sub" in
    --version|-V)
      [[ "$i" -eq "$n" ]] || { echo "reject version-tail"; return 1; }
      echo "accept |"; return 0 ;;
    build|run|publish|clippy|fmt) ;;
    chef)
      sub="chef ${toks[i]:-}"; i=$((i + 1))
      [[ "$sub" == "chef prepare" || "$sub" == "chef cook" ]] || { echo "reject subcommand"; return 1; } ;;
    *) echo "reject subcommand"; return 1 ;;
  esac
  while (( i < n )); do
    tok="${toks[i]}"
    case "$sub|$tok" in
      build\|--*=*|run\|--*=*)
        val="${tok#*=}"
        case "${tok%%=*}" in
          --package)  [[ "$val" =~ $CARGO_GRAMMAR_PKG ]] || { echo "reject package-value"; return 1; }
                      pkgs+="$val"$'\n'; npkg=$((npkg + 1)) ;;
          --features) feats+="$val," ;;
          --target)   [[ "$val" =~ $CARGO_GRAMMAR_TRIPLE ]] || { echo "reject target-value"; return 1; } ;;
          --target-dir|--profile)
                      [[ "$val" =~ $CARGO_GRAMMAR_PATH ]] || { echo "reject path-value"; return 1; } ;;
          *) echo "reject token"; return 1 ;;
        esac ;;
      build\|-p|build\|--package|run\|-p|run\|--package|publish\|-p|publish\|--package|"chef cook|-p"|"chef cook|--package")
        val="${toks[i + 1]:-}"; i=$((i + 1))
        [[ "$val" =~ $CARGO_GRAMMAR_PKG ]] || { echo "reject package-value"; return 1; }
        pkgs+="$val"$'\n'; npkg=$((npkg + 1)) ;;
      build\|--features|build\|-F|run\|--features|run\|-F)
        feats+="${toks[i + 1]:-},"; i=$((i + 1)) ;;
      build\|--target|run\|--target)
        val="${toks[i + 1]:-}"; i=$((i + 1))
        if [[ "$val" == '${{' && "${toks[i + 1]:-}" == "matrix.target" && "${toks[i + 2]:-}" == '}}' ]]; then
          i=$((i + 2))
        elif [[ "$val" != '"$target"' && ! "$val" =~ $CARGO_GRAMMAR_TRIPLE ]]; then
          echo "reject target-value"; return 1
        fi ;;
      build\|--target-dir|build\|--profile|run\|--target-dir|run\|--profile|"chef prepare|--recipe-path"|"chef cook|--recipe-path")
        val="${toks[i + 1]:-}"; i=$((i + 1))
        [[ "$val" =~ $CARGO_GRAMMAR_PATH ]] || { echo "reject path-value"; return 1; }
        [[ "$sub" == "chef prepare" ]] && nobuild=1 ;;
      run\|--bin)
        val="${toks[i + 1]:-}"; i=$((i + 1))
        [[ "$val" =~ $CARGO_GRAMMAR_PATH ]] || { echo "reject path-value"; return 1; }
        bin=1 ;;
      run\|--)
        for ((i = i + 1; i < n; i++)); do
          [[ "${toks[i]}" =~ $CARGO_GRAMMAR_ARG ]] || { echo "reject program-arg"; return 1; }
        done ;;
      build\|*|run\|*)
        [[ " $CARGO_GRAMMAR_BUILD_FLAGS " == *" $tok "* ]] || { echo "reject token"; return 1; }
        [[ "$tok" == --no-default-features ]] && ndf=1
        [[ "$tok" == --all-features ]] && naf=1 ;;
      publish\|--allow-dirty|"chef cook|--release"|"chef cook|--offline") ;;
      "chef cook|--no-build") nobuild=1 ;;
      clippy\|--workspace|clippy\|--all-targets) ;;
      clippy\|--)
        [[ "$((n - i))" -eq 3 && "${toks[i + 1]}" == "-D" && "${toks[i + 2]}" == "warnings" ]] || { echo "reject lint-tail"; return 1; }
        i=$n; nobuild=1; continue ;;
      fmt\|--all)
        [[ "$((n - i))" -eq 3 && "${toks[i + 1]}" == "--" && "${toks[i + 2]}" == "--check" ]] || { echo "reject lint-tail"; return 1; }
        i=$n; nobuild=1; continue ;;
      *) echo "reject token"; return 1 ;;
    esac
    i=$((i + 1))
  done
  case "$sub" in
    clippy|fmt|"chef prepare") [[ "$nobuild" -eq 1 ]] || { echo "reject lint-tail"; return 1; } ;;
  esac
  (( npkg <= 1 )) || { echo "reject packages"; return 1; }
  case "$sub" in
    run)           [[ "$npkg" -eq 1 && "$bin" -eq 1 ]] || { echo "reject packages"; return 1; } ;;
    build|publish) [[ "$npkg" -eq 1 ]] || { echo "reject packages"; return 1; } ;;
    "chef cook")   [[ "$npkg" -eq 1 || "$nobuild" -eq 1 ]] || { echo "reject packages"; return 1; } ;;
  esac
  local args=""
  (( ndf )) && args="--no-default-features"
  (( naf )) && args="${args:+$args }--all-features"
  feats="$(printf '%s' "$feats" | tr ',' '\n' | sed -E '/^$/d' | sort -u | paste -sd, -)"
  [[ -n "$feats" ]] && args="${args:+$args }--features $feats"
  printf 'accept %s|%s\n' "$(printf '%s' "$pkgs" | sed -E '/^$/d')" "$args"
}

# cargo_line_artifact_entry <line>
#   Pure. Print the `<package>|<feature-args>` string cargo_line_verdict
#   accepts <line> with, and return 0; return 1, printing nothing, when the
#   grammar rejects <line>.
cargo_line_artifact_entry() {
  local verdict
  verdict="$(cargo_line_verdict "$1")" || return 1
  printf '%s\n' "${verdict#accept }"
}

# ---------------------------------------------------------------------------
# THE COMMANDS OF A SHIPPING FILE. Half 1 and half 2 of
# assert_shipping_invocations_are_gated read commands, never raw file lines.
#
# SHIPPING_COMMAND_READER (python3.12, PyYAML) yields the commands a runner
# executes:
#   - a workflow's every step `run:` value, read through `yaml.safe_load`, so
#     every folding and continuation form YAML admits yields the string the
#     runner hands its shell. A step whose shell (the step's `shell:`, else the
#     job's or the workflow's `defaults.run.shell`, else bash) is pwsh is read
#     as PowerShell: a backtick-newline joins two lines, and a command ends at a
#     newline, `;`, `|`, `&&` or `||` outside quotes, and its command word,
#     unless it is `cargo`, is written `pwsh:<word>`. A step with no `shell:`
#     on a Windows runner runs pwsh and is read as bash; a PowerShell construct
#     bash cannot read fails the reader, and every other one splits into more
#     commands than PowerShell runs, each judged. A step's `working-directory:`
#     (the step's, else the job's or the workflow's `defaults.run`) is written
#     as a command `cd <directory>` before the step's commands.
#   - every `RUN` and `ONBUILD RUN` of a Dockerfile (any file not named
#     `*.yml` or `*.yaml`), after its continuation lines are joined and its
#     `--mount`-style flags dropped.
# A bash value splits into commands at `&&`, `||`, `;`, `|`, `&`, `(`, `)` and
# newlines outside quotes; each `$( )`, `<( )`, `>( )` and backtick body, and
# each one an unquoted heredoc body runs, is a command list of its own; a call
# to a function the same value defines is dropped, because the function's body
# is read where it stands. Shell keywords that open or close a compound command
# (`if then else elif do while until ! { } fi done esac`) are dropped from the
# front of a command, so the command word is the word that runs. The command
# word is the first word after leading `NAME=value` assignments and
# redirections. The reader fails, and so does this gate, when python3.12 or
# PyYAML is absent, when a file does not parse, or when a value holds a
# construct it cannot read (an unterminated quote or substitution, a heredoc
# delimiter it cannot read, a PowerShell block comment, an exec-form `RUN`, a
# `RUN` heredoc, a Dockerfile `SHELL` instruction or escape directive, a shell
# other than bash, sh or pwsh). python3.12 imports PyYAML at start; when the
# import fails the reader exits non-zero naming
# `.github/requirements/pyyaml.txt`, and the gate fails with that message.
#
# WHAT THIS GATE CANNOT SEE: what a script, an action (`uses:`), a container or
# an interpreter that a shipping-file command starts goes on to run, and what an
# `awk` or `sed` program runs through its own command escape. Each such command
# passes only as an entry of DECLARED_UNREAD_COMMANDS, which names it and says
# why.
#
# Each command passes only for one of these reasons (shipping_commands_outside_grammar):
#   (a) its command word is `cargo` and the whole command, assignments included,
#       belongs to the closed cargo grammar below;
#   (b) its command word is in NO_BUILD_COMMAND_WORDS, it carries no cargo
#       mark (carries_cargo_mark: a cargo word, a feature-selection flag, an
#       SCP package half 1 reads), and, for `find`, no word of it is `-exec`,
#       `-execdir`, `-ok` or `-okdir`;
#   (c) an entry of DECLARED_NON_SHIPPING_PACKAGE_LINES,
#       DECLARED_SHIPPING_FEATURE_FLAG_LINES or DECLARED_UNREAD_COMMANDS names
#       the command in its file (declaration_placement_failures holds each entry
#       to its file and its count), where a command carrying a cargo
#       feature-selection flag passes only through
#       DECLARED_SHIPPING_FEATURE_FLAG_LINES;
#   (d) it is only assignments and redirections carrying no cargo mark, so it
#       runs nothing but the substitutions inside it, which are commands of
#       their own.
# Every text of a shipping file that no command holds (shipping_texts: a step
# name, a `with:` input, an `env:` value, a Dockerfile instruction other than
# `RUN`) is judged line by line as this gate judged every raw line before it read
# commands: (e) a line passes when it carries no cargo mark, or when it belongs
# to the closed cargo grammar below and, selecting a feature, builds an
# ARTIFACTS configuration. An `env:` value a container runs as a script, such as
# build-matrix.yml's IN_CONTAINER, is judged this way and no other.
# Every other command fails: a command carrying a cargo mark whose word is not
# `cargo`, an expansion in command position (`$CARGO`,
# `"$CARGO"`, `${CARGO:-cargo}`), a path (`./x`, `~/.cargo/bin/cargo`), and a
# word that runs another command (`env`, `xargs`, `sudo`, `exec`, `time`,
# `bash -c`, `sh -c`), because no such word is in NO_BUILD_COMMAND_WORDS.
# ---------------------------------------------------------------------------
IFS= read -r -d '' SHIPPING_COMMAND_READER <<'READER_EOF' || true
import re
import sys

try:
    import yaml
except ImportError as err:
    sys.exit(f"shipping-command reader: python3.12 cannot import yaml ({err}); "
             "install .github/requirements/pyyaml.txt")

ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=")
LEAD_KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}", "fi", "done", "esac"}
REDIRECT = re.compile(r"^[0-9]*(<<<|<<-?|<>|>>|>\||&>>?|[<>]&?)")
END_KEYWORDS = {"fi", "done", "esac", "}"}


def fail(msg):
    sys.exit(f"shipping-command reader: {msg}")


def balanced(text, j, closer, origin):
    """Index of the `closer` that ends the construct whose body starts at j."""
    opener = "(" if closer == ")" else None
    depth, n = 1, len(text)
    while j < n:
        c = text[j]
        if c == "\\" and j + 1 < n:
            j += 2
            continue
        if c == "'" and closer == ")":
            k = text.find("'", j + 1)
            if k < 0:
                fail(f"{origin}: unterminated ' quote")
            j = k + 1
            continue
        if c == '"' and closer == ")":
            j = end_of_double(text, j, origin) + 1
            continue
        if opener and c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    fail(f"{origin}: unterminated {'$(' if closer == ')' else '`'}")


def end_of_double(text, i, origin):
    """Index of the `"` that closes the double quote opened at i."""
    j, n = i + 1, len(text)
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if text.startswith("$(", j):
            j = balanced(text, j + 2, ")", origin) + 1
            continue
        if c == "`":
            j = balanced(text, j + 1, "`", origin) + 1
            continue
        if c == '"':
            return j
        j += 1
    fail(f"{origin}: unterminated \" quote")


def substitutions(text, origin):
    """The body of every $( ) and backtick that runs in `text` (outside single quotes)."""
    bodies, j, n, in_double = [], 0, len(text), False
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
            continue
        if c == "'" and not in_double:
            k = text.find("'", j + 1)
            j = n if k < 0 else k + 1
            continue
        if c == '"':
            in_double = not in_double
        elif text.startswith("$((", j):
            j = balanced(text, j + 3, ")", origin) + 2
            continue
        elif text.startswith("$(", j) or (not in_double and text.startswith(("<(", ">("), j)):
            k = balanced(text, j + 2, ")", origin)
            bodies.append(text[j + 2:k])
            j = k + 1
            continue
        elif c == "`":
            k = balanced(text, j + 1, "`", origin)
            bodies.append(text[j + 1:k])
            j = k + 1
            continue
        j += 1
    return bodies


def shell_commands(text, origin, functions=None):
    """Split shell text into commands, each a list of raw words with quotes kept.

    A command ends at `&&`, `||`, `;`, `;;`, `|`, `&`, `(`, `)` or a newline
    outside quotes. A backslash-newline joins two lines. `#` at the start of a
    word comments out the rest of the line. A heredoc body is skipped, except the
    command substitutions an unquoted one runs. Every $( ) and backtick body is
    read as commands of its own, and `name()` defines a function, whose calls are
    dropped because its body is read where it stands.
    """
    top = functions is None
    functions = set() if top else functions
    out = []
    words, word, i, n = [], None, 0, len(text)
    heredocs = []

    def end_word():
        nonlocal word
        if word is not None:
            words.append(word)
            word = None

    def end_command():
        end_word()
        if words:
            out.append(list(words))
        words.clear()

    while i < n:
        c = text[i]
        if c == "\\" and text.startswith("\n", i + 1):
            i += 2
            continue
        if c in " \t\r":
            end_word()
            i += 1
            continue
        if c == "#" and word is None:
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "\n":
            end_command()
            i += 1
            for delim, quoted in heredocs:
                while i < n:
                    j = text.find("\n", i)
                    j = n if j < 0 else j
                    line = text[i:j]
                    i = j + 1
                    if line.strip() == delim:
                        break
                    if not quoted:
                        for body in substitutions(line, origin):
                            out.extend(shell_commands(body, origin, functions))
            heredocs.clear()
            continue
        two = text[i:i + 2]
        if two in ("&&", "||", ";;"):
            end_command()
            i += 2
            continue
        if c == "(" and word is not None and ASSIGN.match(word) and word.endswith("="):
            k = balanced(text, i + 1, ")", origin)
            for body in substitutions(text[i + 1:k], origin):
                out.extend(shell_commands(body, origin, functions))
            word += text[i:k + 1]
            i = k + 1
            continue
        if two == "()" and word is not None and not words:
            functions.add(word)
            word = None
            i += 2
            continue
        if c == "&" and i > 0 and text[i - 1] in "<>":
            word = (word or "") + c
            i += 1
            continue
        if c == "&" and text.startswith(">", i + 1):
            word = (word or "") + "&>"
            i += 2
            continue
        if c in ";|&()":
            end_command()
            i += 1
            continue
        if text.startswith("<<<", i):
            word = (word or "") + "<<<"
            i += 3
            continue
        if two == "<<":
            m = re.match(r"<<-?[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1", text[i:])
            if not m:
                fail(f"{origin}: a heredoc whose delimiter this reader cannot read")
            heredocs.append((m.group(2), bool(m.group(1))))
            end_word()
            words.append(m.group(0))
            i += m.end()
            continue
        if c == "'":
            k = text.find("'", i + 1)
            if k < 0:
                fail(f"{origin}: unterminated ' quote")
            word = (word or "") + text[i:k + 1]
            i = k + 1
            continue
        if c == '"':
            k = end_of_double(text, i, origin)
            for body in substitutions(text[i:k + 1], origin):
                out.extend(shell_commands(body, origin, functions))
            word = (word or "") + text[i:k + 1]
            i = k + 1
            continue
        if text.startswith("$((", i):
            k = balanced(text, i + 3, ")", origin)
            word = (word or "") + text[i:k + 2]
            i = k + 2
            continue
        if text.startswith(("$(", "<(", ">("), i) or c == "`":
            closer, start = ("`", i + 1) if c == "`" else (")", i + 2)
            k = balanced(text, start, closer, origin)
            out.extend(shell_commands(text[start:k], origin, functions))
            word = (word or "") + text[i:k + 1]
            i = k + 1
            continue
        if c == "\\" and i + 1 < n:
            word = (word or "") + text[i:i + 2]
            i += 2
            continue
        word = (word or "") + c
        i += 1
    end_command()
    return [w for w in out if w[0] not in functions] if top else out


PWSH = "\0pwsh"


def pwsh_commands(text, origin):
    """PowerShell: a backtick-newline joins two lines; a command ends at a newline,
    `;`, `|`, `&&` or `||` outside quotes; `#` at the start of a word comments out
    the rest of the line. Each command comes back led by PWSH, so emit writes
    its command word, unless it is `cargo`, as `pwsh:<word>`, which no table
    word equals: a PowerShell argument can run a command (`(…)`, `$(…)`), and
    this reader does not split one out."""
    if "<#" in text:
        fail(f"{origin}: a PowerShell block comment, which this reader does not read")
    text = re.sub(r"`[ \t]*\r?\n[ \t]*", " ", text)
    out, cur, i, n = [], "", 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"":
            k = text.find(c, i + 1)
            if k < 0:
                fail(f"{origin}: unterminated {c} quote")
            cur += text[i:k + 1]
            i = k + 1
            continue
        if c == "#" and (not cur or cur[-1] in " \t"):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text.startswith(("&&", "||"), i) or c in "\n;|":
            out.append(cur)
            cur = ""
            i += 2 if text.startswith(("&&", "||"), i) else 1
            continue
        cur += c
        i += 1
    out.append(cur)
    return [[PWSH] + line.split() for line in out if line.strip()]


def strip_keywords(words):
    """Drop the shell keywords that open or close a compound command, so the
    command word is the word that runs."""
    while words and words[0] in LEAD_KEYWORDS:
        words = words[1:]
    while words and words[-1] in END_KEYWORDS and len(words) > 1:
        words = words[:-1]
    if words and all(w in END_KEYWORDS for w in words):
        return []
    return words


def emit(path, commands):
    for words in commands:
        pwsh = bool(words) and words[0] == PWSH
        words = strip_keywords(words[1:] if pwsh else words)
        if not words:
            continue
        cword, k = "", 0
        while k < len(words):
            w = words[k]
            m = REDIRECT.match(w)
            if m:
                k += 1 if len(w) > m.end() else 2
                continue
            if ASSIGN.match(w):
                k += 1
                continue
            cword = w
            break
        if pwsh and cword != "cargo":
            cword = "pwsh:" + cword
        text = " ".join(words).replace("\n", "\\n")
        print(f"{path}\t{cword}\t{text}")


def workflow_doc(path):
    try:
        with open(path) as handle:
            doc = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError) as err:
        fail(f"{path}: {err}")
    if not isinstance(doc, dict):
        fail(f"{path}: not a workflow mapping")
    return doc


def workflow_commands(path):
    doc = workflow_doc(path)
    wf_run = (doc.get("defaults") or {}).get("run") or {}
    wf_shell, wf_dir = wf_run.get("shell"), wf_run.get("working-directory")
    cmds = []
    for job_name, job in (doc.get("jobs") or {}).items():
        job_run = (job.get("defaults") or {}).get("run") or {}
        job_shell = job_run.get("shell") or wf_shell
        job_dir = job_run.get("working-directory") or wf_dir
        for step in job.get("steps") or []:
            if "run" not in step:
                continue
            run = step["run"]
            if not isinstance(run, str):
                fail(f"{path}: job {job_name}: a run value that is not a string")
            shell = step.get("shell") or job_shell or "bash"
            workdir = step.get("working-directory") or job_dir
            if workdir is not None:
                cmds.append(["cd", str(workdir)])
            if shell == "pwsh":
                cmds.extend(pwsh_commands(run, f"{path}: job {job_name}"))
            elif shell in ("bash", "sh"):
                cmds.extend(shell_commands(run, f"{path}: job {job_name}"))
            else:
                fail(f"{path}: job {job_name}: shell {shell!r} is neither bash, sh nor pwsh")
    return cmds


def dockerfile_commands(path):
    try:
        with open(path) as handle:
            text = handle.read()
    except OSError as err:
        fail(f"{path}: {err}")
    for line in text.split("\n"):
        if re.match(r"\s*#\s*escape\s*=", line, re.I):
            fail(f"{path}: an escape directive, which this reader does not read")
        if re.match(r"\s*SHELL\b", line, re.I):
            fail(f"{path}: a SHELL instruction, which this reader does not read")
    lines, joined = [], ""
    for line in text.split("\n"):
        if joined and line.lstrip().startswith("#"):
            continue
        joined += line
        if joined.endswith("\\"):
            joined = joined[:-1]
            continue
        lines.append(joined)
        joined = ""
    lines.append(joined)
    cmds = []
    for line in lines:
        m = re.match(r"\s*(?:ONBUILD\s+)?RUN\s+(.*)$", line, re.I)
        if m:
            body = m.group(1).lstrip()
            while re.match(r"--[a-z-]+(=\S*)?(\s|$)", body):
                body = re.sub(r"^--[a-z-]+(=\S*)?\s*", "", body)
            if body.startswith("["):
                fail(f"{path}: an exec-form RUN, which this reader does not read")
            if re.search(r"<<", body):
                fail(f"{path}: a RUN heredoc, which this reader does not read")
            cmds.extend(shell_commands(body, path))
    return cmds


def matrix_targets(node, found):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "target":
                for item in value if isinstance(value, list) else [value]:
                    found.append(item)
            matrix_targets(value, found)
    elif isinstance(node, list):
        for item in node:
            matrix_targets(item, found)


def workflow_texts(node, out):
    """Every key and every scalar of a workflow other than a step's `run` string."""
    if isinstance(node, dict):
        for key, value in node.items():
            out.append(str(key))
            if key == "run" and isinstance(value, str):
                continue
            workflow_texts(value, out)
    elif isinstance(node, list):
        for item in node:
            workflow_texts(item, out)
    elif node is not None:
        out.append(str(node))


def dockerfile_texts(path):
    """Every instruction of a Dockerfile other than RUN and ONBUILD RUN, its
    continuation lines joined, comment lines dropped."""
    with open(path) as handle:
        text = handle.read()
    out, joined = [], ""
    for line in text.split("\n"):
        if line.lstrip().startswith("#"):
            continue
        joined += line
        if joined.endswith("\\"):
            joined = joined[:-1]
            continue
        if joined.strip() and not re.match(r"\s*(?:ONBUILD\s+)?RUN\s", joined, re.I):
            out.append(joined)
        joined = ""
    if joined.strip() and not re.match(r"\s*(?:ONBUILD\s+)?RUN\s", joined, re.I):
        out.append(joined)
    return out


def is_dockerfile(path):
    return not path.endswith((".yml", ".yaml"))


def main():
    mode, files = sys.argv[1], sys.argv[2:]
    for path in files:
        if mode == "commands":
            emit(path, dockerfile_commands(path) if is_dockerfile(path) else workflow_commands(path))
        elif mode == "texts":
            found = []
            if is_dockerfile(path):
                found = dockerfile_texts(path)
            else:
                workflow_texts(workflow_doc(path), found)
            for item in found:
                for line in item.split("\n"):
                    if line.strip():
                        print(f"{path}\t{line}")
        elif mode == "targets":
            if is_dockerfile(path):
                continue
            found = []
            matrix_targets(workflow_doc(path), found)
            for item in found:
                print(f"{path}\t{item}")
        else:
            fail(f"unknown mode {mode!r}")


main()
READER_EOF

# shipping_commands <file>...
#   Emit `<file><TAB><command word><TAB><command>` for every command
#   SHIPPING_COMMAND_READER reads from each <file>, in order, duplicates kept. A
#   command is its words joined by one space, each quote kept as written, and
#   a newline inside a quoted word written `\n`. Returns non-zero, printing the
#   reason on stderr, when the reader cannot read a file.
shipping_commands() {
  python3.12 -c "$SHIPPING_COMMAND_READER" commands "$@"
}

# shipping_texts <file>...
#   Emit `<file><TAB><line>` for every line of every text of each <file> that no
#   command holds: every key and every scalar of a workflow other than a step's
#   `run` string (step names, `with:` inputs, `env:` values), and every
#   instruction of a Dockerfile other than `RUN` and `ONBUILD RUN`, continuation
#   lines joined and comment lines dropped. Returns non-zero as
#   shipping_commands does.
shipping_texts() {
  python3.12 -c "$SHIPPING_COMMAND_READER" texts "$@"
}

# names_cargo_word <text>
#   Pure. Succeed when one whitespace word of <text>, with any leading `(`, `{`,
#   quote, backtick or `$(` and any leading directory path removed, is `cargo`
#   or starts with `cargo+`, compared case-insensitively because a
#   case-insensitive file system runs `Cargo` as cargo.
names_cargo_word() {
  local lower tok
  local -a toks
  lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  [[ "$lower" == *cargo* ]] || return 1
  read -r -a toks <<<"$lower"
  for tok in "${toks[@]+"${toks[@]}"}"; do
    while [[ "$tok" =~ ^(\(|\{|\"|\'|\`|\$\()(.*)$ ]]; do tok="${BASH_REMATCH[2]}"; done
    tok="${tok##*/}"
    [[ "$tok" == cargo || "$tok" == cargo+* ]] && return 0
  done
  return 1
}

# carries_cargo_mark <text>
#   Pure. Succeed when <text> names a cargo word (names_cargo_word), carries a
#   cargo feature-selection flag (lines_carrying_cargo_feature_selection), or
#   names an SCP package half 1 reads (packages_built_by_shipping_lines): the
#   marks by which this gate judged a raw line before it read commands.
carries_cargo_mark() {
  names_cargo_word "$1" && return 0
  [[ "$1" == *-* ]] || return 1
  [[ -n "$(lines_carrying_cargo_feature_selection "$1")" ]] && return 0
  [[ -n "$(packages_built_by_shipping_lines "$1" "")" ]]
}

# shipping_matrix_targets <file>...
#   Emit `<file><TAB><value>` for every value of a `target` key anywhere in each
#   workflow <file> (a Dockerfile holds none). Returns non-zero as
#   shipping_commands does.
shipping_matrix_targets() {
  python3.12 -c "$SHIPPING_COMMAND_READER" targets "$@"
}

# NO_BUILD_COMMAND_WORDS: the command words that start no build, each of which
# a shipping file on this tree runs as a bash or Dockerfile command. A word is
# here only when its program runs no other program, whatever arguments follow
# it, apart from `find`'s exec actions, which reason (b) refuses:
#   `[` `echo` `printf` `exit` `read` `set` `local` `declare` `continue`
#     shell builtins that run no program;
#   `for`  a loop header; the substitutions in its word list and the commands
#     of its body are commands of their own;
#   `cp` `rm` `mkdir` `ls` `cat` `head` `tr` `cut` `wc` `du` `basename`
#   `mktemp` `sleep` `grep` `unzip` `base64` `shasum` `sha256sum`
#     file and text utilities, which read and write files;
#   `find`  walks a directory tree; its `-exec`, `-execdir`, `-ok` and `-okdir`
#     actions, the ones that run a program, fail the command;
#   `codesign`  signs a built file;
#   `lipo`  joins built archives into one file.
# Words a shipping file runs that can run another program through an argument
# are not here, however the file uses them today: `git` (an alias, `-c`,
# `submodule foreach`), `gh` (an alias, an extension), `awk` (`system()`),
# `sed` (GNU `e`), `tar` (`--to-command`, `-I`), `zip` (`-TT`), `sort`
# (`--compress-program`), `apt-get` (`-o` hooks), `security`
# (`execute-with-privileges`), `gpg`, `gpgconf` and `openssl` (helpers and
# engines), `cd`, after which a cargo command resolves another directory's
# manifest, and every PowerShell command word, because a PowerShell argument can
# run a command (`(…)`, `$(…)`) and the reader does not split one out. Each
# command they start is a DECLARED_UNREAD_COMMANDS entry.
NO_BUILD_COMMAND_WORDS="[ echo printf exit read set local declare continue for cp rm mkdir ls cat head tr cut wc du basename mktemp sleep grep find unzip base64 shasum sha256sum codesign lipo"

# declared_command_keys <declared-entries>
#   Pure. Emit `<file><TAB><line>` for each entry, its line with every
#   whitespace run collapsed to one space and no space at either end: the form
#   in which SHIPPING_COMMAND_READER writes a command.
declared_command_keys() {
  local file line
  local -a words
  while IFS=$'\t' read -r file line; do
    [[ -z "$file" ]] && continue
    read -r -a words <<<"$line"
    printf '%s\t%s\n' "$file" "${words[*]:-}"
  done <<<"$1"
}

# shipping_commands_outside_grammar <tagged-commands> <artifact-specs> <flag-declared> <other-declared> <tagged-targets> <tagged-texts>
#   Pure. <tagged-commands> holds shipping_commands lines; <flag-declared> the
#   `<file><TAB><command>` entries of DECLARED_SHIPPING_FEATURE_FLAG_LINES and
#   <other-declared> those of DECLARED_NON_SHIPPING_PACKAGE_LINES and
#   DECLARED_UNREAD_COMMANDS (reason (c) matches a command against them in its
#   own file); <tagged-targets> shipping_matrix_targets lines. Emit, normalized
#   and sorted unique, every command that passes for none of the reasons (a) to
#   (d) above, where a command carrying a cargo feature-selection flag passes
#   (c) only through <flag-declared>, and passes (a) only when the
#   cargo_line_artifact_entry string it derives is an exact line of
#   <artifact-specs> (one `crate|args` per line, as ARTIFACTS holds them); and
#   `target: <value>` for every target value that is not one TRIPLE, because
#   the grammar admits `--target ${{ matrix.target }}`; and `text: <line>` for
#   every line of <tagged-texts> (shipping_texts lines) that fails reason (e).
shipping_commands_outside_grammar() {
  local file word cmd entry value flag_declared other_declared key flagged w u exec_action
  local -a words
  flag_declared=$'\n'"$(declared_command_keys "$3")"$'\n'
  other_declared=$'\n'"$(declared_command_keys "$4")"$'\n'
  {
    while IFS=$'\t' read -r file word cmd; do
      [[ -z "$file" ]] && continue
      read -r -a words <<<"$cmd"
      key=$'\n'"$file"$'\t'"${words[*]:-}"$'\n'
      [[ "$flag_declared" == *"$key"* ]] && continue
      flagged="$(lines_carrying_cargo_feature_selection "$cmd")"
      [[ -z "$flagged" && "$other_declared" == *"$key"* ]] && continue
      if [[ "$word" == cargo ]]; then
        if entry="$(cargo_line_artifact_entry "$cmd")"; then
          [[ -z "${entry#*|}" ]] && continue
          printf '%s\n' "$2" | grep -xF -- "$entry" >/dev/null && continue
        fi
      elif [[ -n "$flagged" ]] || carries_cargo_mark "$cmd"; then
        :
      elif [[ -z "$word" ]]; then
        continue
      elif [[ " $NO_BUILD_COMMAND_WORDS " == *" $word "* ]]; then
        exec_action=""
        if [[ "$word" == find ]]; then
          for w in "${words[@]}"; do
            u="${w//[\'\"\\]/}"
            case "$u" in -exec | -execdir | -ok | -okdir) exec_action=1 ;; esac
          done
        fi
        [[ -z "$exec_action" ]] && continue
      fi
      printf '%s\n' "$cmd"
    done <<<"$1"
    while IFS=$'\t' read -r file value; do
      [[ -z "$file" ]] && continue
      [[ "$value" =~ $CARGO_GRAMMAR_TRIPLE ]] || printf 'target: %s\n' "$value"
    done <<<"$5"
    while IFS=$'\t' read -r file value; do
      [[ -z "$file" ]] && continue
      carries_cargo_mark "$value" || continue
      if entry="$(cargo_line_artifact_entry "$value")"; then
        [[ -z "${entry#*|}" ]] && continue
        printf '%s\n' "$2" | grep -xF -- "$entry" >/dev/null && continue
      fi
      printf 'text: %s\n' "$value"
    done <<<"$(printf '%s\n' "$6" | grep -i -E 'cargo|scp-|for pkg|-F|feature' || true)"
  } | normalize_shipping_lines "$(cat)"
}

# shipping_build_entries <tagged-commands> <declared-entries>
#   Pure. Emit, sorted unique, the `<package>|<feature-args>` string
#   cargo_line_artifact_entry derives for each cargo command of
#   <tagged-commands> that no entry of <declared-entries> names, whose cargo
#   subcommand is `build` or `run`, and that names a package: the configuration
#   each such command compiles. A command the grammar rejects emits nothing
#   here, because half 2 of assert_shipping_invocations_are_gated already fails
#   it. `scripts/check-vendored-openssl-scope.sh` reads this set through
#   `--print-shipping-entries` and takes its client configurations from it.
shipping_build_entries() {
  local file word cmd entry declared
  local -a toks words
  declared=$'\n'"$(declared_command_keys "$2")"$'\n'
  while IFS=$'\t' read -r file word cmd; do
    [[ "$word" == cargo ]] || continue
    read -r -a words <<<"$cmd"
    [[ "$declared" == *$'\n'"$file"$'\t'"${words[*]:-}"$'\n'* ]] && continue
    entry="$(cargo_line_artifact_entry "$cmd")" || continue
    [[ "${entry%%|*}" == "" ]] && continue
    read -r -a toks <<<"$cmd"
    [[ "${toks[1]:-}" == build || "${toks[1]:-}" == run ]] && printf '%s\n' "$entry"
  done <<<"$1" | sort -u
}

# declaration_placement_failures <tagged-lines> <declarations>
#   Pure. <tagged-lines> holds `<file><TAB><line>`; <declarations> holds the
#   `<file><TAB><line>` entries of one declaration list. For each declared line
#   and each file either argument names, count the lines of that file equal to
#   it once both are normalized as normalize_shipping_lines normalizes a line.
#   The count must equal the number of entries that name that line in that file
#   (one entry per occurrence), and 0 when none does. Emit, sorted,
#   `<file><TAB><count><TAB><line>` for each pair whose count differs: a stale
#   entry, an occurrence no entry covers in the declared file, or a copy in a
#   file no entry names. A declaration therefore exempts exactly the
#   occurrences its entries count, in exactly the file they name. awk reads both
#   inputs from process substitutions, not from a pipe, and its program holds no
#   `exit`, so it reads each to end of file
#   (assert_every_pipeline_reader_consumes_its_input).
declaration_placement_failures() {
  awk -F'\t' -v OFS='\t' '
    function body(line) {
      sub(/^[^\t]*\t/, "", line); gsub(/[[:space:]]+/, " ", line)
      sub(/^ /, "", line); sub(/ $/, "", line); return line
    }
    FILENAME == ARGV[1] {
      if (NF < 2) next
      t = body($0); if (t == "") next
      want[$1 SUBSEP t]++; declared[t] = 1; files[$1] = 1; next
    }
    {
      if (NF < 2) next
      t = body($0); files[$1] = 1
      if (t in declared) count[$1 SUBSEP t]++
    }
    END {
      for (t in declared) for (f in files) {
        c = count[f SUBSEP t] + 0; w = want[f SUBSEP t] + 0
        if (c != w) print f, c, t
      }
    }
  ' <(printf '%s\n' "$2") <(printf '%s\n' "$1") | sort
}

# ---------------------------------------------------------------------------
# packages_built_by_shipping_files
#   The one source of "which SCP packages a shipping file builds": half 1 of
#   assert_shipping_invocations_are_gated and the crate dimension in run_gate
#   both read it. Returns 1, printing the missing path, when a SHIPPING_FILES
#   entry does not exist, so an unread file never reads as "builds nothing".
# ---------------------------------------------------------------------------
packages_built_by_shipping_files() {
  local file
  for file in "${SHIPPING_FILES[@]}"; do
    if [[ ! -f "$file" ]]; then
      echo "shipping file '$file' named by SHIPPING_FILES does not exist" >&2
      return 1
    fi
  done
  local cmds texts
  cmds="$(shipping_commands "${SHIPPING_FILES[@]}")" || return 1
  texts="$(shipping_texts "${SHIPPING_FILES[@]}")" || return 1
  packages_built_by_shipping_lines "$(printf '%s\n' "$cmds" | cut -f3-; printf '%s\n' "$texts" | cut -f2-)" \
    "$DECLARED_NON_SHIPPING_PACKAGE_TEXTS"
}

# ---------------------------------------------------------------------------
# packages_without_default_artifact_entry <packages> <artifact-specs>
#   Pure. Emit each of <packages> for which <artifact-specs> (one `crate|args`
#   per line, as ARTIFACTS holds them) carries no exact `<package>|` entry. A
#   shipping line that selects no feature builds its `-p` packages under default
#   features; a line that does select one passes
#   assert_shipping_invocations_are_gated half 2 only when it is declared to ship
#   nothing or when the one configuration it builds is itself an ARTIFACTS entry
#   (cargo_line_artifact_entry). So each package emitted here is one whose
#   default-feature graph no ARTIFACTS entry resolves.
# ---------------------------------------------------------------------------
packages_without_default_artifact_entry() {
  local pkg
  for pkg in $1; do
    printf '%s\n' "$2" | grep -xF "$pkg|" >/dev/null || printf '%s\n' "$pkg"
  done
}

# ---------------------------------------------------------------------------
# The wheel's feature selection lives outside the shipping files. maturin reads
# `features`, `all-features`, and `no-default-features` from the
# `[tool.maturin]` table of a pyproject.toml and passes them to cargo, so the
# functions below read that table, derive the cargo configuration it
# selects, and tie it to an ARTIFACTS entry.
# ---------------------------------------------------------------------------

# maturin_project_files_named_by_shipping_lines <shipping-lines>
#   Emit, sorted-unique, every repository-relative pyproject.toml that exists
#   beside a Cargo.toml a shipping line passes to `--manifest-path`, or inside a
#   directory a shipping line names after `working-directory:`. Those are the
#   two places maturin looks for its pyproject.toml, so a pyproject.toml this
#   function does not emit is one no shipping-file maturin step can read.
#   Pure over its argument, apart from the existence test on each candidate.
maturin_project_files_named_by_shipping_lines() {
  local line tok i n candidate
  local -a toks
  while IFS= read -r line; do
    read -r -a toks <<<"$line"
    n=${#toks[@]}
    for ((i = 0; i < n; i++)); do
      tok="${toks[i]}"
      candidate=""
      case "$tok" in
        --manifest-path)   candidate="$(dirname "${toks[i + 1]:-.}")/pyproject.toml" ;;
        --manifest-path=*) candidate="$(dirname "${tok#--manifest-path=}")/pyproject.toml" ;;
        working-directory:) candidate="${toks[i + 1]:-.}/pyproject.toml" ;;
      esac
      if [[ -n "$candidate" && -f "$candidate" ]]; then printf '%s\n' "$candidate"; fi
    done
  done <<<"$1" | sed -E 's#^\./##; /^$/d' | sort -u
}

# The program that derives a wheel's ARTIFACTS entry from a maturin project file.
#
# CRITERION: it reports the cargo configuration maturin compiles, for every TOML
# spelling of that project file, or it fails.
#
# `tomllib` decides what the document says, so `[tool.maturin]`, `[tool."maturin"]`,
# `tool.maturin.features = […]`, and `maturin = { features = […] }` are four
# spellings of one table and reach one code path. A reader that matches the table
# header as source text reads `[tool."maturin"]`, which is valid TOML naming the
# table maturin reads, as an absent table, and derives `scp-ffi|`, an ARTIFACTS
# entry this gate holds, from a document selecting `testing`.
#
# The keys of the table are a positive whitelist, MATURIN_KEYS. maturin passes
# more of that table to cargo than the feature keys: `rustc-args` reaches rustc
# (`--cfg feature="testing"` compiles `testing` code that cargo's feature
# resolution never sees), `config` overrides cargo configuration, and `profile`,
# `target`, `unstable-flags` and more change the build. The program therefore
# fails on any key outside MATURIN_KEYS: the four it interprets, and
# `module-name`, `python-source`, `python-packages`, `include` and `exclude`,
# which place files in the wheel and select no compilation. A subtable of
# `[tool.maturin]` is a key too, so it fails the same way. A key maturin adds
# later fails here until someone classifies it into that set.
#
# The program reads the `[package] name` of the manifest with the same parser.
#
# It writes the entry in the spelling ARTIFACTS uses: `--all-features`, then
# `--no-default-features`, then `--features a,b`, each present only when the table
# selects it. It fails on a `tool` that is not a table, on a `[tool.maturin]` that
# is not a table, on a `features` that is not an array of strings, on a feature
# name outside FEATURE_NAME (an empty name or one carrying whitespace, which
# cargo would split or drop), on an `all-features` or `no-default-features` that
# is not a boolean, on a `manifest-path` that is not a string, on a project file
# or manifest it cannot read or parse, and on a manifest carrying no
# `[package] name` — because a value this reader cannot interpret must not read
# as "no features selected".
read -r -d '' MATURIN_ENTRY_PROGRAM <<'PYTHON' || true
import os
import re
import sys
import tomllib

MATURIN_KEYS = frozenset(
    {
        "all-features",
        "no-default-features",
        "features",
        "manifest-path",
        "module-name",
        "python-source",
        "python-packages",
        "include",
        "exclude",
    }
)
FEATURE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_+./?-]*")


def fail(message):
    print(message, file=sys.stderr)
    raise SystemExit(1)


def load(path, what):
    try:
        with open(path, "rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"{project_file}: {what} {path}: {error}")


project_file = sys.argv[1]
document = load(project_file, "cannot read maturin project file")

tool = document.get("tool", {})
if not isinstance(tool, dict):
    fail(f"{project_file}: tool is not a table")
table = tool.get("maturin", {})
if not isinstance(table, dict):
    fail(f"{project_file}: [tool.maturin] is not a table")

unclassified = sorted(set(table) - MATURIN_KEYS)
if unclassified:
    fail(
        f"{project_file}: [tool.maturin] names key(s) this reader does not classify: {', '.join(unclassified)}"
    )

args = []
for key in ("all-features", "no-default-features"):
    if key in table:
        value = table[key]
        if not isinstance(value, bool):
            fail(f"{project_file}: {key} is not a TOML boolean")
        if value:
            args.append(f"--{key}")

if "features" in table:
    features = table["features"]
    if not isinstance(features, list) or not all(
        isinstance(name, str) for name in features
    ):
        fail(f"{project_file}: features is not a TOML array of strings")
    malformed = [name for name in features if not FEATURE_NAME.fullmatch(name)]
    if malformed:
        fail(
            f"{project_file}: features holds name(s) that are not a cargo feature spelling: {malformed!r}"
        )
    if features:
        args.append("--features " + ",".join(features))

manifest = table.get("manifest-path", "Cargo.toml")
if not isinstance(manifest, str):
    fail(f"{project_file}: manifest-path is not a TOML string")
if not os.path.isabs(manifest):
    manifest = os.path.join(os.path.dirname(project_file) or ".", manifest)

package = load(manifest, "manifest-path names no manifest this reader can read:").get(
    "package"
)
name = package.get("name") if isinstance(package, dict) else None
if not isinstance(name, str) or not name:
    fail(f"{project_file}: {manifest} carries no [package] name")

print(f"{name}|{' '.join(args)}")
PYTHON

# maturin_artifact_entry <pyproject.toml>
#   Emit the ARTIFACTS entry (`<package>|<feature-args>`) the file's
#   `[tool.maturin]` table makes maturin build: the package is the `[package]
#   name` of the Cargo.toml the table's `manifest-path` names, resolved against
#   the pyproject.toml's directory, or of the Cargo.toml beside the
#   pyproject.toml when the table names none. FAILS (non-zero, reason on stderr)
#   on anything MATURIN_ENTRY_PROGRAM above fails on, and when python3.12, the
#   interpreter AGENTS.md §Toolchain names, is absent or cannot import tomllib.
#   `-P` keeps the working directory off sys.path, so no tomllib.py there
#   replaces the parser.
maturin_artifact_entry() {
  python3.12 -P -c "$MATURIN_ENTRY_PROGRAM" "$1"
}

# assert_wheel_feature_selection_is_gated <pyproject.toml>...
#   CRITERION: for every file given, the configuration its `[tool.maturin]`
#   table makes maturin build appears verbatim in ARTIFACTS, so run_gate
#   resolves exactly what the wheel compiles. A file the reader cannot parse
#   fails; a configuration ARTIFACTS lacks fails and names the entry to add,
#   after which run_gate's allowlist decides whether that configuration ships.
#   Takes its files as arguments so run_fixtures can prove, on a planted file,
#   that the assertion goes red.
assert_wheel_feature_selection_is_gated() {
  echo ">> fixture: the cargo configuration each maturin project file selects for the wheel is an ARTIFACTS entry (drift between ARTIFACTS and [tool.maturin])"
  local file entry spec found
  for file in "$@"; do
    if ! entry="$(maturin_artifact_entry "$file" 2>&1)"; then
      echo "   FAIL — cannot derive the wheel configuration from $file:"
      printf '%s\n' "$entry" | sed 's/^/       /'
      echo "          A maturin project file this gate cannot read leaves the wheel's feature list ungated."
      fixture_failures=$((fixture_failures + 1))
      return
    fi
    found=0
    for spec in "${ARTIFACTS[@]}"; do
      if [[ "$spec" == "$entry" ]]; then found=1; fi
    done
    if [[ "$found" -eq 0 ]]; then
      echo "   FAIL — $file makes maturin build a configuration ARTIFACTS does not gate:"
      echo "       x $entry"
      echo "          Add that exact entry to ARTIFACTS so run_gate resolves what the wheel"
      echo "          compiles; the permitted-production allowlist then decides whether it ships."
      fixture_failures=$((fixture_failures + 1))
      return
    fi
  done
  echo "   ok   — every maturin project file selects a configuration ARTIFACTS gates"
}

# assert_maturin_project_files_are_complete
#   CRITERION: the set of pyproject.toml files a shipping-file maturin step can
#   read (maturin_project_files_named_by_shipping_lines over SHIPPING_FILES)
#   equals MATURIN_PROJECT_FILES. A reachable file the list omits fails, because
#   assert_wheel_feature_selection_is_gated never reads it; a listed file no
#   shipping line reaches fails, because a stale entry describes no build.
assert_maturin_project_files_are_complete() {
  echo ">> fixture: every pyproject.toml a shipping-file maturin step can read is a MATURIN_PROJECT_FILES entry, and each entry is reachable"
  local named unlisted stale
  named="$(maturin_project_files_named_by_shipping_lines "$(cat "${SHIPPING_FILES[@]}")")"
  unlisted="$(comm -23 <(printf '%s\n' "$named" | sed -E '/^$/d' | sort -u) \
                       <(printf '%s\n' "${MATURIN_PROJECT_FILES[@]}" | sort -u))"
  if [[ -n "$unlisted" ]]; then
    echo "   FAIL — a shipping file reaches pyproject.toml file(s) MATURIN_PROJECT_FILES omits:"
    printf '%s\n' "$unlisted" | sed 's/^/       x /'
    echo "          Add each one so its [tool.maturin] feature selection is read."
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  stale="$(comm -13 <(printf '%s\n' "$named" | sed -E '/^$/d' | sort -u) \
                    <(printf '%s\n' "${MATURIN_PROJECT_FILES[@]}" | sort -u))"
  if [[ -n "$stale" ]]; then
    echo "   FAIL — MATURIN_PROJECT_FILES names file(s) no shipping line reaches:"
    printf '%s\n' "$stale" | sed 's/^/       x /'
    echo "          A stale entry describes no wheel build; remove it or restore the line that reads it."
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  echo "   ok   — MATURIN_PROJECT_FILES equals the pyproject.toml files the shipping files reach"
}

# assert_shipping_invocations_are_gated
#   The DRIFT property this gate could not previously assert: ARTIFACTS names a
#   feature configuration per shipped artifact, and nothing read the commands
#   that actually build those artifacts, so an edit to Dockerfile or to a
#   workflow could change what ships while this gate kept resolving the
#   configuration written here and printing OK.
#
#   CRITERION (two halves, each decidable over the commands of the shipping
#   files, as shipping_commands reads them):
#     1. Every SCP package a shipping-file command names after `-p`, or lists in
#        a `for pkg in …` loop header, is a package this gate resolves — an
#        ARTIFACTS entry, or a node of the default-members tree the
#        default-members check resolves — unless the command naming it is one
#        an entry of DECLARED_NON_SHIPPING_PACKAGE_LINES names, where a human
#        wrote why that command compiles no shipped artifact. A package built
#        alone resolves a SUBSET of what the default-members invocation
#        unifies, so a package inside that clean tree cannot carry a feature
#        the allowlist rejects.
#     Each declaration entry names one shipping file and exempts its command
#     only there, and only as many times as the file runs it and the list has
#     entries for it (declaration_placement_failures).
#     2. Every command of a shipping file passes for one of the reasons stated
#        above shipping_commands_outside_grammar: a cargo command that belongs
#        to the closed cargo grammar above cargo_line_verdict and, when it
#        selects a feature, derives (cargo_line_artifact_entry) a configuration
#        ARTIFACTS carries exactly; a command word of NO_BUILD_COMMAND_WORDS; a
#        declared command; or assignments and redirections alone. Every YAML
#        `target` value in a shipping file is one target triple, because the
#        grammar admits `--target ${{ matrix.target }}`. Every command
#        DECLARED_SHIPPING_FEATURE_FLAG_LINES names carries a feature-selection
#        flag. The set of options that changes cargo's feature resolution is
#        closed — `--features`, `-F`, `--all-features`, `--no-default-features`
#        — and lines_carrying_cargo_feature_selection reads each one in every
#        spelling cargo's option grammar admits (`-F x`, `-Fx`, `-F=x`, `-qFx`,
#        `--features=x`). Whoever adds a fifth option to cargo also has to add
#        it there, and until then an undeclared command carrying it that is not
#        a cargo command fails this gate, and a cargo command carrying it fails
#        the grammar.
#
#   Both halves fail CLOSED: a shipping file the reader cannot read fails, and a
#   package or a command it cannot account for fails.
assert_shipping_invocations_are_gated() {
  echo ">> fixture: every package a shipping file builds is gated, and every command in one passes for a stated reason (drift between ARTIFACTS and the shipped build commands)"
  local file missing_files="" gated_packages="" dm_tree pkg flag_lines undeclared

  for file in "${SHIPPING_FILES[@]}"; do
    [[ -f "$file" ]] || missing_files="$missing_files $file"
  done
  if [[ -n "$missing_files" ]]; then
    echo "   FAIL — shipping file(s) named by SHIPPING_FILES do not exist:$missing_files"
    echo "          A renamed or deleted shipping file leaves its build commands unread."
    fixture_failures=$((fixture_failures + 1))
    return
  fi

  # Half 1 — packages built by a shipping file.
  local spec
  for spec in "${ARTIFACTS[@]}"; do
    gated_packages="$gated_packages
${spec%%|*}"
  done
  if ! dm_tree="$(cargo tree -e no-dev --target all --prefix none -f "{p}" 2>&1)"; then
    echo "   FAIL — cargo could not resolve the default-members tree this fixture reads:"
    printf '%s\n' "$dm_tree" | sed 's/^/       /'
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  gated_packages="$gated_packages
$(printf '%s\n' "$dm_tree" | sed -E -n 's/^(scp-[a-z0-9-]+) v[0-9].*/\1/p')"
  gated_packages="$(printf '%s\n' "$gated_packages" | sed -E '/^$/d' | sort -u)"

  local cmds targets built_packages ungated=""
  # Read once here, so half 1, half 2 and both declaration checks judge the
  # commands the runner executes.
  local texts=""
  if ! cmds="$(shipping_commands "${SHIPPING_FILES[@]}" 2>&1)" \
      || ! targets="$(shipping_matrix_targets "${SHIPPING_FILES[@]}" 2>&1)" \
      || ! texts="$(shipping_texts "${SHIPPING_FILES[@]}" 2>&1)"; then
    echo "   FAIL — the shipping-command reader could not read a shipping file:"
    printf '%s\n%s\n%s\n' "$cmds" "${targets:-}" "${texts:-}" | sed '/^$/d; s/^/       /'
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  built_packages="$(packages_built_by_shipping_files)"
  for pkg in $built_packages; do
    if ! printf '%s\n' "$gated_packages" | grep -xF "$pkg" >/dev/null; then
      ungated="$ungated $pkg"
    fi
  done
  if [[ -n "$ungated" ]]; then
    echo "   FAIL — a shipping file builds SCP package(s) this gate resolves in no configuration:$ungated"
    echo "          Add an ARTIFACTS entry for each, or restore its default-members membership."
    echo "          A line that compiles no shipped artifact belongs instead in"
    echo "          DECLARED_NON_SHIPPING_PACKAGE_LINES with the reason it ships nothing."
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  local tagged list misplaced p_file p_count p_line
  tagged="$(printf '%s\n' "$cmds" | cut -f1,3-)"
  for list in DECLARED_NON_SHIPPING_PACKAGE_LINES DECLARED_SHIPPING_FEATURE_FLAG_LINES DECLARED_UNREAD_COMMANDS; do
    misplaced="$(declaration_placement_failures "$tagged" "${!list}")"
    if [[ -n "$misplaced" ]]; then
      echo "   FAIL — $list exempts a command that its file runs a number of times other than its entries count, or that another shipping file runs:"
      while IFS=$'\t' read -r p_file p_count p_line; do
        echo "       x $p_file runs $p_count time(s): $p_line"
      done <<<"$misplaced"
      echo "          An entry exempts one occurrence of one command in the one file it names. A"
      echo "          stale entry suppresses the next edit to the command it once described, and a"
      echo "          copy in another file or step would ship under an exemption written for this one."
      fixture_failures=$((fixture_failures + 1))
      return
    fi
  done

  # Half 2 — every command of a shipping file, judged by its command word.
  flag_lines="$(normalize_shipping_lines "$(lines_carrying_cargo_feature_selection "$(printf '%s\n' "$cmds" | cut -f3-)")")"
  undeclared="$(shipping_commands_outside_grammar "$cmds" "$(printf '%s\n' "${ARTIFACTS[@]}")" \
                  "$DECLARED_SHIPPING_FEATURE_FLAG_LINES" \
                  "$(printf '%s\n' "$DECLARED_NON_SHIPPING_PACKAGE_LINES" "$DECLARED_UNREAD_COMMANDS")" \
                  "$targets" "$texts")"
  if [[ -n "$undeclared" ]]; then
    echo "   FAIL — a shipping file runs a command that passes for no reason the grammar comment above shipping_commands_outside_grammar states:"
    printf '%s\n' "$undeclared" | sed 's/^/       x /'
    local undeclared_line
    while IFS= read -r undeclared_line; do
      echo "          $(cargo_line_verdict "$undeclared_line" || true): $undeclared_line"
    done <<<"$undeclared"
    echo "          Rewrite a cargo command into the grammar above cargo_line_verdict; a command"
    echo "          that selects a feature must also build an ARTIFACTS configuration. A command"
    echo "          whose word is neither cargo nor in NO_BUILD_COMMAND_WORDS belongs in"
    echo "          DECLARED_UNREAD_COMMANDS with the reason it builds no shipped cargo artifact;"
    echo "          a test run or a non-cargo command whose single-dash parameter spells cargo's"
    echo "          -F belongs in DECLARED_SHIPPING_FEATURE_FLAG_LINES, and a compiling cargo"
    echo "          command that builds no shipped artifact in DECLARED_NON_SHIPPING_PACKAGE_LINES."
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  local stale
  stale="$(comm -13 <(printf '%s\n' "$flag_lines" | sed -E '/^$/d' | sort -u) \
                    <(normalize_shipping_lines "$DECLARED_SHIPPING_FEATURE_FLAG_TEXTS"))"
  if [[ -n "$stale" ]]; then
    echo "   FAIL — DECLARED_SHIPPING_FEATURE_FLAG_LINES declares command(s) that carry no feature-selection flag:"
    printf '%s\n' "$stale" | sed 's/^/       x /'
    echo "          A stale declaration hides the next edit to the command it once described."
    fixture_failures=$((fixture_failures + 1))
    return
  fi
  echo "   ok   — every package a shipping file builds is gated, every command a shipping file runs passes for a stated reason, and each declaration names the commands its file runs"
}

# registry_classification_offenders <registry-text>
#   Pure. Print one line per offending row of <registry-text> and return 1 when
#   any row offends, 0 otherwise. A row offends when its field count, split on
#   TAB, is not 3; when field 2 is not exactly `durability-only` or
#   `real-backend`; when field 1 does not match `^scp-[a-z0-9-]+/[a-z0-9_-]+$`;
#   when field 3 is empty; or when field 1 repeats an earlier row's field 1. An
#   empty <registry-text> is one empty row, which offends.
#   The rows are split with parameter expansion, not `IFS=$'\t' read`, because
#   TAB is IFS whitespace and `read` would merge two adjacent TABs into one
#   separator, reading an empty classification as the reason. The loop reads a
#   here-string, so no pipeline stage can stop early.
registry_classification_offenders() {
  local row name rest class reason tabs why seen=$'\n' offended=0 n=0 tab=$'\t'
  local name_re='^scp-[a-z0-9-]+/[a-z0-9_-]+$'
  while IFS= read -r row; do
    n=$((n + 1))
    name="${row%%"$tab"*}"
    tabs="${row//[^$tab]/}"
    why=""
    if [[ ${#tabs} -ne 2 ]]; then
      why="has $((${#tabs} + 1)) TAB-separated field(s), not 3"
    else
      rest="${row#*"$tab"}"
      class="${rest%%"$tab"*}"
      reason="${rest#*"$tab"}"
      if [[ $class != durability-only && $class != real-backend ]]; then
        why="classification '$class' is neither durability-only nor real-backend"
      elif ! [[ $name =~ $name_re ]]; then
        why="'$name' is not scp-<crate>/<feature>"
      elif [[ -z $reason ]]; then
        why="the reason is empty"
      elif [[ $seen == *$'\n'"$name"$'\n'* ]]; then
        why="'$name' repeats an earlier row"
      fi
    fi
    seen+="$name"$'\n'
    if [[ -n $why ]]; then
      printf 'row %s: %s\n' "$n" "$why"
      offended=1
    fi
  done <<< "$1"
  return "$offended"
}

# runtime_gating_features_unlisted <cargo-metadata-json>
#   Pure. Print one `<pkg>/<feature>` line for each feature named `testing`,
#   `allow_unencrypted_storage`, `saga-witness-test-mint` or
#   `outlet-capability-test-grant` that a package whose name starts with
#   `scp-runtime` declares and NULLIFIER_CONTROL_FEATURES does not name. Return 1
#   when any line printed, 2 when the metadata does not parse, 0 otherwise.
#   ADR-070 split scp-runtime into 16 crates, each declaring its own `testing`;
#   a new runtime crate whose gating feature this list misses would leave the
#   positive control blind to it.
RUNTIME_GATING_PROGRAM='
import json, sys
GATING = {"testing", "allow_unencrypted_storage", "saga-witness-test-mint",
          "outlet-capability-test-grant"}
try:
    packages = json.load(sys.stdin)["packages"]
    names = [(p["name"], list(p.get("features", {}))) for p in packages]
except (ValueError, KeyError, TypeError):
    print("runtime_gating_features_unlisted: metadata does not parse", file=sys.stderr)
    sys.exit(2)
listed = set(sys.argv[1].split("\n"))
missing = sorted(
    name + "/" + f
    for name, features in names
    if name.startswith("scp-runtime")
    for f in features
    if f in GATING and name + "/" + f not in listed
)
for m in missing:
    print(m)
sys.exit(1 if missing else 0)
'
runtime_gating_features_unlisted() {
  local listed
  listed="$(printf '%s\n' "${NULLIFIER_CONTROL_FEATURES[@]}")"
  # The metadata goes through stdin: the workspace's `cargo metadata` output
  # exceeds Linux's per-argument limit (MAX_ARG_STRLEN, 128 KiB), so passing it
  # as argv fails the exec before python runs.
  printf '%s' "$1" | python3.12 -I -c "$RUNTIME_GATING_PROGRAM" "$listed"
}

# assert_permitted_crates_have_no_nullifier_crate <permitted-crate-list>
#   Every NULLIFIER_CONTROL_FEATURES entry without a `/` names a whole crate
#   (`scp-testing`), and none may appear on <permitted-crate-list>. Increments
#   fixture_failures per crate found; the harness also drives it with a planted
#   list that must fail.
assert_permitted_crates_have_no_nullifier_crate() {
  local permitted="$1" nf found=0
  for nf in "${NULLIFIER_CONTROL_FEATURES[@]}"; do
    [[ "$nf" == */* ]] && continue
    # `grep -xF … >/dev/null`, not `grep -q`, for the SIGPIPE reason above.
    if printf '%s\n' "$permitted" | grep -xF "$nf" >/dev/null; then
      echo "   FAIL — nullifier crate '$nf' is on PERMITTED_CRATES (forbidden exception)"
      fixture_failures=$((fixture_failures + 1))
      found=1
    fi
  done
  [[ "$found" -eq 0 ]] && echo "   ok   — no NULLIFIER_CONTROL_FEATURES crate entry appears on PERMITTED_CRATES"
}

# run_crate_dimension_fixtures
#   Behavioral proofs for the crate dimension: the provenance extractor, both
#   renderings' merge, the closed ⊆ verdict against this workspace's real
#   resolution, the hygiene check, and the nullifier-crate exclusion.
run_crate_dimension_fixtures() {
  local rc out names

  # (crate-provenance) local_crate_names keeps a crate exactly when its node line
  #     carries a local-path source token. The input mixes every shape the
  #     extractor must classify: cargo's indented stderr status lines and an
  #     `error:` line, a vendor/ path crate, a path proc-macro whose marker
  #     precedes its source, a workspace member, a registry crate (`axum`), a
  #     registry proc-macro, a crate served through a `directory` source
  #     replacement (`vfoo`, printed exactly like a registry crate; measured with
  #     cargo 1.97.1), a registry crate whose name carries the scp- prefix, and a
  #     feature-edge row.
  local mixed
  mixed="$(printf '%s\n' \
    '    Blocking waiting for file lock on package cache' \
    '    Updating crates.io index' \
    '      Adding limn-attest v0.1.0 (/repo/vendor/limn-attest)' \
    '      Adding stderr-only-crate v0.1.0 (/repo/vendor/stderr-only-crate)' \
    'error: failed to select a version' \
    'limn-attest v0.1.0 (/repo/vendor/limn-attest)' \
    'limn-attest-derive v0.1.0-beta.2+build.1 (proc-macro) (/repo/vendor/limn-attest-derive) (*)' \
    'scp-core v0.1.0-beta.2 (/repo/crates/scp-core) (*)' \
    'scp-core feature "default"' \
    'scp-published-elsewhere v9.9.9' \
    'axum v0.8.8' \
    'tracing-attributes v0.1.31 (proc-macro)' \
    'vfoo v0.1.0')"
  names="$(local_crate_names "$mixed")"
  same_string "$names" "$(printf '%s\n' limn-attest limn-attest-derive scp-core)"; rc=$?
  expect "(crate-provenance) exactly the local-path nodes are kept: a vendor/ crate, a path proc-macro, a member" "PASS" "$rc"
  printf '%s\n' "$names" | grep -xF 'limn-attest-derive' >/dev/null; rc=$?
  expect "(crate-provenance) a path proc-macro, source token after its (proc-macro) marker, COUNTS as local" "PASS" "$rc"
  # Where a fixture expects grep to find NOTHING, a grep error (rc 2) is mapped
  # to rc 0, so a broken grep fails that fixture instead of meeting it.
  printf '%s\n' "$names" | grep -xF 'vfoo' >/dev/null; rc=$?; [[ "$rc" -gt 1 ]] && rc=0
  expect "(crate-provenance) a vendored registry crate (directory source, no source token) does NOT count" "FAIL" "$rc"
  printf '%s\n' "$names" | grep -xF 'scp-published-elsewhere' >/dev/null; rc=$?; [[ "$rc" -gt 1 ]] && rc=0
  expect "(crate-provenance) a registry crate carrying the scp- prefix does NOT count: the prefix decides nothing" "FAIL" "$rc"
  printf '%s\n' "$names" | grep -xE 'Blocking|Updating|Adding|error:?|stderr-only-crate' >/dev/null; rc=$?; [[ "$rc" -gt 1 ]] && rc=0
  expect "(crate-provenance) cargo's stderr status and error lines contribute no crate" "FAIL" "$rc"

  # (crate-provenance, per-package) the `{f}|{p}` rendering: a feature list, a
  #     root with no feature (empty field), and a path proc-macro.
  local pkg_tree
  pkg_tree="$(printf '%s\n' \
    'default,std|scp-core v0.1.0-beta.2 (/repo/crates/scp-core)' \
    '|scp-relay v0.1.0-beta.2 (/repo/crates/scp-relay)' \
    '|limn-attest-derive v0.1.0 (proc-macro) (/repo/vendor/limn-attest-derive) (*)' \
    'default|axum v0.8.8' \
    '|vfoo v0.1.0')"
  same_string "$(local_crate_names "$(package_tree_node_lines "$pkg_tree")")" \
              "$(printf '%s\n' limn-attest-derive scp-core scp-relay)"; rc=$?
  expect "(crate-provenance, per-package) the {f}|{p} rendering yields the same classification" "PASS" "$rc"

  # (crate-merge) each rendering must contribute; an empty half FAILS.
  merge_resolved_crate_sets "$mixed" "" >/dev/null 2>&1; rc=$?
  expect "(crate-merge) an empty per-package half is REJECTED" "FAIL" "$rc"
  merge_resolved_crate_sets "axum v0.8.8" "$pkg_tree" >/dev/null 2>&1; rc=$?
  expect "(crate-merge) an edge half with no local-path node is REJECTED" "FAIL" "$rc"
  out="$(merge_resolved_crate_sets "$mixed" "$pkg_tree")"; rc=$?
  expect "(crate-merge) two non-empty halves merge" "PASS" "$rc"
  same_string "$out" "$(printf '%s\n' limn-attest limn-attest-derive scp-core scp-relay)"; rc=$?
  expect "(crate-merge) the merge is the union of both halves" "PASS" "$rc"

  # (crate-closed) the ⊆ verdict, synthetic.
  assert_crates_permitted "" "$PERMITTED_CRATES" >/dev/null; rc=$?
  expect "(crate-closed) an EMPTY reached set is REJECTED, never 'empty ⊆ list'" "FAIL" "$rc"
  out="$(assert_crates_permitted "$(printf '%s\n' scp-core limn-attest)" "scp-core")"; rc=$?
  expect "(crate-closed) a novel local crate WITHOUT the scp- prefix is REJECTED" "FAIL" "$rc"
  contains_text "$out" "✗ limn-attest   (indicator: no scp- prefix"; rc=$?
  expect "(crate-closed) the offender is named and its prefix shown only as an indicator" "PASS" "$rc"

  # (crate-closed, real tree) this workspace's own resolution of scp-relay.
  #     scp-relay enables none of its features in this build, so the feature
  #     dimension resolves no scp-relay/ row for it: the blind spot this
  #     dimension closes. The crate dimension must see scp-relay, accept the
  #     resolution against PERMITTED_CRATES, and REJECT it against a list derived
  #     from the resolution minus scp-relay.
  local relay_crates relay_features trimmed
  if ! relay_crates="$(resolve_crate_set -p scp-relay 2>&1)"; then
    echo "   FAIL — (crate-closed, real tree) resolve_crate_set -p scp-relay failed:"
    printf '%s\n' "$relay_crates" | sed 's/^/       /'
    fixture_failures=$((fixture_failures + 1))
  else
    printf '%s\n' "$relay_crates" | grep -xF 'scp-relay' >/dev/null; rc=$?
    expect "(crate-closed, real tree) the crate dimension sees scp-relay in its own graph" "PASS" "$rc"
    if relay_features="$(resolve_scp_features scp-relay "" 2>/dev/null)"; then
      printf '%s\n' "$relay_features" | grep '^scp-relay/' >/dev/null; rc=$?
      [[ "$rc" -gt 1 ]] && rc=0
      expect "(crate-closed, real tree) the feature dimension resolves no scp-relay/ row for that same graph" "FAIL" "$rc"
    else
      echo "   FAIL — (crate-closed, real tree) resolve_scp_features scp-relay failed"
      fixture_failures=$((fixture_failures + 1))
    fi
    assert_crates_permitted "$relay_crates" "$PERMITTED_CRATES" >/dev/null; rc=$?
    expect "(crate-closed, real tree) scp-relay's reached crates ⊆ PERMITTED_CRATES" "PASS" "$rc"
    trimmed="$(printf '%s\n' "$relay_crates" | grep -vxF 'scp-relay')"
    out="$(assert_crates_permitted "$relay_crates" "$trimmed")"; rc=$?
    expect "(crate-closed, real tree) a list omitting a reached local crate is REJECTED" "FAIL" "$rc"
    contains_text "$out" "✗ scp-relay "; rc=$?
    expect "(crate-closed, real tree) that rejection names scp-relay" "PASS" "$rc"
  fi

  # (crate-hygiene) every PERMITTED_CRATES entry must be reached.
  assert_every_permitted_crate_is_reached "$(printf '%s\n' scp-a scp-b)" "$(printf '%s\n' scp-a scp-b scp-c)" >/dev/null; rc=$?
  expect "(crate-hygiene) a permitted crate no artifact reaches is REJECTED" "FAIL" "$rc"
  assert_every_permitted_crate_is_reached "$(printf '\n\n')" "scp-a" >/dev/null; rc=$?
  expect "(crate-hygiene) an empty reached union is REJECTED" "FAIL" "$rc"
  assert_every_permitted_crate_is_reached "$(printf '%s\n' scp-a scp-b scp-c)" "$(printf '%s\n' scp-a scp-b)" >/dev/null; rc=$?
  expect "(crate-hygiene) a list every entry of which is reached is ACCEPTED" "PASS" "$rc"

  # (crate-roots) packages_without_default_artifact_entry picks the shipping-file
  #     packages whose default-feature graph no ARTIFACTS entry resolves: a
  #     package with an exact `pkg|` entry is dropped, and a package whose only
  #     entry selects other features is kept.
  out="$(packages_without_default_artifact_entry "scp-core scp-ffi scp-client" \
           "$(printf '%s\n' 'scp-core|' 'scp-ffi|--no-default-features --features server')")"
  same_string "$out" "$(printf '%s\n' scp-ffi scp-client)"; rc=$?
  expect "(crate-roots) a package without an exact default-feature ARTIFACTS entry is kept for the crate check" "PASS" "$rc"
  out="$(packages_without_default_artifact_entry "scp-core" "scp-core|")"
  same_string "$out" ""; rc=$?
  expect "(crate-roots) a package with an exact default-feature ARTIFACTS entry is not checked twice" "PASS" "$rc"

  # (crate-roots, shipping files) the one reader of the shipping files fails on
  #     an unreadable file and, on this tree, sees the published scp-client,
  #     which no ARTIFACTS entry names.
  ( SHIPPING_FILES=("no-such-shipping-file.yml"); packages_built_by_shipping_files >/dev/null 2>&1 ); rc=$?
  expect "(crate-roots, shipping files) a missing shipping file is REJECTED, never read as 'builds nothing'" "FAIL" "$rc"
  if out="$(packages_built_by_shipping_files)"; then
    printf '%s\n' "$(packages_without_default_artifact_entry "$out" "$(printf '%s\n' "${ARTIFACTS[@]}")")" \
      | grep -xF 'scp-client' >/dev/null; rc=$?
  else
    rc=1
  fi
  expect "(crate-roots, shipping files) scp-client, published by release.yml with no ARTIFACTS entry, gets a crate check" "PASS" "$rc"

  # (crate-roots, real tree) a shipping line that builds the test-only
  #     default member scp-relay-mock passes the drift check as a default-members
  #     node; the crate check on that package must REJECT it.
  local mock_roots mock_crates
  mock_roots="$(packages_without_default_artifact_entry \
                  "$(packages_built_by_shipping_lines 'RUN cargo build --release -p scp-relay-mock' '')" \
                  "$(printf '%s\n' "${ARTIFACTS[@]}")")"
  same_string "$mock_roots" "scp-relay-mock"; rc=$?
  expect "(crate-roots, real tree) a -p build of scp-relay-mock is selected for the crate check" "PASS" "$rc"
  if mock_crates="$(resolve_crate_set -p scp-relay-mock 2>&1)"; then
    out="$(assert_crates_permitted "$mock_crates" "$PERMITTED_CRATES")"; rc=$?
    expect "(crate-roots, real tree) scp-relay-mock's crate set is REJECTED against PERMITTED_CRATES" "FAIL" "$rc"
    contains_text "$out" "✗ scp-relay-mock "; rc=$?
    expect "(crate-roots, real tree) that rejection names scp-relay-mock" "PASS" "$rc"
  else
    echo "   FAIL — (crate-roots, real tree) resolve_crate_set -p scp-relay-mock failed:"
    printf '%s\n' "$mock_crates" | sed 's/^/       /'
    fixture_failures=$((fixture_failures + 1))
  fi

  # (crate-nullifier) the exclusion check must fire on a planted list.
  ( fixture_failures=0
    assert_permitted_crates_have_no_nullifier_crate "$(printf '%s\nscp-testing' "$PERMITTED_CRATES")" >/dev/null
    exit "$fixture_failures" ); rc=$?
  expect "(crate-nullifier) a PERMITTED_CRATES carrying scp-testing is REJECTED" "FAIL" "$rc"
}

# probe_files <dir> <lines>
#   Self-test helper. Write <lines> into shipping files under <dir> as a runner
#   would read them, and print the path of each file written, one per line: a
#   line starting `RUN ` becomes a `RUN` of `<dir>/Dockerfile`; a line
#   `target: <v>` or `- target: <v>` becomes a matrix `target` value of
#   `<dir>/probe.yml`; a line `name: <v>` or `- name: <v>` becomes the name of a
#   step that runs nothing; every other line, less a leading `run: ` or
#   `- run: `, becomes the whole `run: |` block of a step of its own, each `\n`
#   in it a line break of that block. So each
#   line is judged as the one command, target or name it spells, and a probe
#   beside it in the same call is a separate step.
probe_files() {
  local dir="$1" line body steps="" matrix="" docker=""
  while IFS= read -r line; do
    [[ -z "${line//[[:space:]]/}" ]] && continue
    if [[ "$line" =~ ^[[:space:]]*RUN[[:space:]] ]]; then
      docker+="$line"$'\n'
    elif [[ "$line" =~ ^[[:space:]]*(-[[:space:]]+)?target:[[:space:]]*(.*)$ ]]; then
      matrix+="          - target: ${BASH_REMATCH[2]}"$'\n'
    elif [[ "$line" =~ ^[[:space:]]*(-[[:space:]]+)?name:[[:space:]]*(.*)$ ]]; then
      steps+="      - name: ${BASH_REMATCH[2]}"$'\n'"        uses: actions/checkout@v4"$'\n'
    else
      body="$(probe_command_text "$line")"
      body="${body//\\n/$'\n'          }"
      steps+="      - run: |"$'\n'"          $body"$'\n'
    fi
  done <<<"$2"
  if [[ -n "$steps$matrix" ]]; then
    {
      printf 'on: push\njobs:\n  probe:\n    runs-on: ubuntu-latest\n'
      [[ -n "$matrix" ]] && printf '    strategy:\n      matrix:\n        include:\n%s' "$matrix"
      if [[ -n "$steps" ]]; then printf '    steps:\n%s' "$steps"; else printf '    steps: []\n'; fi
    } >"$dir/probe.yml"
    printf '%s\n' "$dir/probe.yml"
  fi
  if [[ -n "$docker" ]]; then
    printf 'FROM scratch\n%s' "$docker" >"$dir/Dockerfile"
    printf '%s\n' "$dir/Dockerfile"
  fi
}

# probe_command_text <line>
#   Self-test helper. Print <line> less a leading `run: `, `- run: ` or `RUN `
#   and its indentation: the command a probe line spells, as the reader writes it.
probe_command_text() {
  local line="$1"
  [[ "$line" =~ ^[[:space:]]*(-[[:space:]]+)?(run:|RUN)[[:space:]]+(.*)$ ]] && line="${BASH_REMATCH[3]}"
  [[ "$line" =~ ^[[:space:]]*(.*)$ ]] && line="${BASH_REMATCH[1]}"
  printf '%s\n' "$line"
}

# judge_shipping_files <specs> <flag-declared> <other-declared> <file>...
#   Self-test helper. Run half 2 over <file>... as the gate runs it over
#   SHIPPING_FILES, with each line of <flag-declared> declared in every <file>
#   as a DECLARED_SHIPPING_FEATURE_FLAG_LINES entry and each line of
#   <other-declared> as an entry of the other two lists, and print what
#   shipping_commands_outside_grammar reports. When the
#   reader cannot read a file, print `reader failed: ` and its reason instead,
#   which no row's expected report equals by accident.
judge_shipping_files() {
  local specs="$1" flag_texts="$2" other_texts="$3" cmds targets texts flag_declared="" other_declared="" f t
  shift 3
  cmds="$(shipping_commands "$@" 2>&1)" || { printf 'reader failed: %s\n' "$cmds"; return 0; }
  targets="$(shipping_matrix_targets "$@" 2>&1)" || { printf 'reader failed: %s\n' "$targets"; return 0; }
  texts="$(shipping_texts "$@" 2>&1)" || { printf 'reader failed: %s\n' "$texts"; return 0; }
  for f in "$@"; do
    while IFS= read -r t; do
      [[ -n "$t" ]] && flag_declared+="$f"$'\t'"$t"$'\n'
    done <<<"$flag_texts"
    while IFS= read -r t; do
      [[ -n "$t" ]] && other_declared+="$f"$'\t'"$t"$'\n'
    done <<<"$other_texts"
  done
  shipping_commands_outside_grammar "$cmds" "$specs" "$flag_declared" "$other_declared" "$targets" "$texts"
}

# judge_probe_lines <lines> <specs> <flag-declared> <other-declared>
#   Self-test helper. Write <lines> through probe_files into a fresh directory,
#   judge the files written (judge_shipping_files), remove the directory, and
#   print the report.
judge_probe_lines() {
  local dir out
  local -a files=()
  dir="$(mktemp -d)"
  while IFS= read -r out; do
    [[ -n "$out" ]] && files+=("$out")
  done <<<"$(probe_files "$dir" "$1")"
  out="$(judge_shipping_files "$2" "$3" "$4" "${files[@]}")"
  rm -rf "$dir"
  printf '%s\n' "$out"
}

# judge_workflow_text <yaml> <specs> <flag-declared> <other-declared>
#   Self-test helper. Judge <yaml> as one shipping workflow, written verbatim,
#   so a row can hold a YAML form probe_files does not write.
judge_workflow_text() {
  local dir out
  dir="$(mktemp -d)"
  printf '%s\n' "$1" >"$dir/probe.yml"
  out="$(judge_shipping_files "$2" "$3" "$4" "$dir/probe.yml")"
  rm -rf "$dir"
  printf '%s\n' "$out"
}

# judge_dockerfile_text <text> <specs> <flag-declared> <other-declared>
#   Self-test helper. Judge <text> as one shipping Dockerfile, written verbatim.
judge_dockerfile_text() {
  local dir out
  dir="$(mktemp -d)"
  printf '%s\n' "$1" >"$dir/Dockerfile"
  out="$(judge_shipping_files "$2" "$3" "$4" "$dir/Dockerfile")"
  rm -rf "$dir"
  printf '%s\n' "$out"
}

run_fixtures() {
  echo "G1 fixture harness — behavioral proof the ⊆-whitelist is closed & load-bearing"
  echo "-------------------------------------------------------------------------------"

  # (c) Clean artifact whose resolved set ⊆ allowlist → ACCEPTED.
  local clean rc
  clean="$PERMITTED_ALLOWLIST"
  check_subset "$clean" "$PERMITTED_ALLOWLIST" >/dev/null; rc=$?
  expect "(c) clean resolved set ⊆ allowlist is ACCEPTED" "PASS" "$rc"

  # (a) A NOVEL, never-before-seen feature not on the allowlist → REJECTED.
  #     Proves the check is closed/positive (not a fixed denylist of known names).
  local novel
  novel="$(printf '%s\nscp-platform/some-future-nullifier-9000' "$PERMITTED_ALLOWLIST")"
  check_subset "$novel" "$PERMITTED_ALLOWLIST" >/dev/null 2>&1; rc=$?
  expect "(a) novel feature not on allowlist is REJECTED" "FAIL" "$rc"

  # (b) Allowlist edited to OMIT a genuinely-resolved feature → REJECTED.
  #     Proves the allowlist is load-bearing (⊆ is actually enforced).
  local trimmed
  trimmed="$(printf '%s\n' "$PERMITTED_ALLOWLIST" | grep -vxF 'scp-platform/in-memory-storage')"
  check_subset "$PERMITTED_ALLOWLIST" "$trimmed" >/dev/null 2>&1; rc=$?
  expect "(b) allowlist omitting a resolved feature is REJECTED" "FAIL" "$rc"

  # (AC8 soundness) A synthetic consumer whose graph carries a nullifier feature
  #     (e.g. a mis-wired bridge, or a future consumer that fails to keep a
  #     nullifier behind dev-deps) → REJECTED, because a durability-only +
  #     real-backend allowlist admits no `testing` feature and no
  #     `allow_unencrypted_storage` feature. That is this gate's
  #     feature-absence ≡ nullifier-absence invariant, and it now holds for an
  #     encryption-at-rest unseal as well as for testing doubles: a shipped
  #     artifact that resolved `scp-runtime/allow_unencrypted_storage` would
  #     compile `ProtocolRepository::new_for_testing`, and this fixture proves
  #     that a ⊆ check rejects such a resolved set.
  #     The loop runs over every NULLIFIER_CONTROL_FEATURES entry, so each name
  #     that list holds, a whole crate such as `scp-testing` included, is
  #     rejected against the real allowlist.
  local nf leaked
  for nf in "${NULLIFIER_CONTROL_FEATURES[@]}"; do
    leaked="$(printf '%s\n%s' "$PERMITTED_ALLOWLIST" "$nf")"
    check_subset "$leaked" "$PERMITTED_ALLOWLIST" >/dev/null 2>&1; rc=$?
    expect "(soundness) leaked nullifier feature '$nf' is REJECTED" "FAIL" "$rc"
  done

  # (empty-resolution guard) An EMPTY resolved set must be REJECTED, never
  #     treated as a vacuous "empty ⊆ allowlist" PASS. This proves the non-empty
  #     assertion wired into run_gate (which fires when cargo resolution fails or
  #     the feature args are wrong) is load-bearing.
  resolution_is_nonempty ""; rc=$?
  expect "(empty-guard) empty resolved set is REJECTED" "FAIL" "$rc"
  resolution_is_nonempty "scp-core/default"; rc=$?
  expect "(empty-guard) non-empty resolved set is ACCEPTED" "PASS" "$rc"

  # (SIGPIPE) A crate-node probe must return one verdict wherever a match sits.
  #     Under `grep -q`, a match on a first line of a tree larger than a pipe
  #     buffer read as ABSENT, which let a shipped artifact carrying the
  #     scp-testing harness pass this gate. Each case below builds a tree past
  #     64 KB and asserts the probe's verdict.
  local padded probe_rc
  padded="$(for ((i = 0; i < 3000; i++)); do
    echo "|   +-- padding-crate-${i} v0.1.0 — widens this tree past a pipe buffer"
  done)"
  tree_names_scp_testing_crate "$(printf 'scp-testing v0.1.0\n%s' "$padded")"; probe_rc=$?
  expect "(SIGPIPE) scp-testing on a first line of a 200 KB tree is FOUND" "PASS" "$probe_rc"
  tree_names_scp_testing_crate "$(printf '%s\nscp-testing v0.1.0' "$padded")"; probe_rc=$?
  expect "(SIGPIPE) scp-testing on a last line of a 200 KB tree is FOUND" "PASS" "$probe_rc"
  tree_names_scp_testing_crate "$padded"; probe_rc=$?
  expect "(SIGPIPE) a tree carrying no scp-testing node is still reported ABSENT" "FAIL" "$probe_rc"
  tree_names_scp_testing_crate "$(printf 'my-scp-testing v0.1.0\n%s' "$padded")"; probe_rc=$?
  expect "(SIGPIPE) a crate whose name merely ends in scp-testing is not matched" "FAIL" "$probe_rc"

  # (root-blindness) The per-package rendering must read a ROOT package's own
  #     `[features]`-table activations, at every depth, and the ⊆ check must then
  #     reject them. `cargo tree -e features` renders none of these rows, so the
  #     edge extraction alone reported ABSENCE for a build carrying four
  #     nullifiers. The two synthetic trees below are the shapes cargo prints for
  #     `-p scp-node --features testing`: the edge tree names no `testing`
  #     anywhere, and the per-package tree carries the root's own row first, a
  #     repeated node with cargo's ` (*)` marker, a package with no enabled
  #     feature, a non-SCP package, a package whose name merely ends in an SCP
  #     crate name, and an indented line `--prefix none` would never print.
  local edge_tree pkg_tree edges pkgs merged
  edge_tree="$(cat <<'TREE'
scp-node v0.1.0-beta.2 (/w/crates/scp-node)
├── scp-core feature "default"
│   └── scp-core v0.1.0-beta.2 (/w/crates/scp-core)
└── scp-platform feature "sqlite"
    └── scp-platform v0.1.0-beta.2 (/w/crates/scp-platform)
TREE
)"
  pkg_tree="$(cat <<'TREE'
allow_unencrypted_storage,testing|scp-node v0.1.0-beta.2 (/w/crates/scp-node)
default,production-dht,testing|scp-dht v0.1.0-beta.2 (/w/crates/scp-dht)
sqlite,testing|scp-platform v0.1.0-beta.2 (/w/crates/scp-platform) (*)
allow_unencrypted_storage|scp-runtime v0.1.0-beta.2 (/w/crates/scp-runtime)
|scp-crypto v0.1.0-beta.2 (/w/crates/scp-crypto)
full,macros|tokio v1.49.0
testing|my-scp-node v0.1.0 (/w/vendor)
testing|   +-- scp-media v0.1.0-beta.2 (/w/crates/scp-media)
TREE
)"

  edges="$(extract_feature_edges "$edge_tree")"
  if [[ "$edges" == "$(printf 'scp-core/default\nscp-platform/sqlite')" ]]; then rc=0; else rc=1; fi
  expect "(root-blindness) the edge rendering of a nullifier-carrying scp-node resolve names NO root-package feature" "PASS" "$rc"
  check_subset "$edges" "$PERMITTED_ALLOWLIST" >/dev/null 2>&1; rc=$?
  expect "(root-blindness) that edge-only set is ACCEPTED, which is why the edge rendering cannot be this gate's only input" "PASS" "$rc"

  pkgs="$(extract_package_features "$pkg_tree")"
  local expected_pkgs
  expected_pkgs="$(printf '%s\n' \
    'scp-dht/default' 'scp-dht/production-dht' 'scp-dht/testing' \
    'scp-node/allow_unencrypted_storage' 'scp-node/testing' \
    'scp-platform/sqlite' 'scp-platform/testing' \
    'scp-runtime/allow_unencrypted_storage')"
  if [[ "$pkgs" == "$expected_pkgs" ]]; then rc=0; else rc=1; fi
  expect "(root-blindness) the per-package rendering emits exactly the root's own rows plus every dependency row, dropping cargo's (*) marker, an empty feature list, a non-SCP package, a package whose name merely ends in an SCP crate name, and an indented line" "PASS" "$rc"
  if [[ "$rc" -ne 0 ]]; then
    echo "          expected:"; printf '%s\n' "$expected_pkgs" | sed 's/^/            /'
    echo "          actual:";   printf '%s\n' "$pkgs"          | sed 's/^/            /'
  fi

  merged="$(merge_resolved_feature_sets "$edge_tree" "$pkg_tree")"
  local want
  for want in "scp-node/testing" "scp-node/allow_unencrypted_storage" \
              "scp-dht/testing" "scp-platform/testing" \
              "scp-runtime/allow_unencrypted_storage"; do
    printf '%s\n' "$merged" | grep -xF "$want" >/dev/null; rc=$?
    expect "(root-blindness) the union names '$want', which only the per-package rendering carries" "PASS" "$rc"
  done
  printf '%s\n' "$merged" | grep -xF 'scp-core/default' >/dev/null; rc=$?
  expect "(root-blindness) the union keeps 'scp-core/default', which only the edge rendering carries" "PASS" "$rc"
  check_subset "$merged" "$PERMITTED_ALLOWLIST" >/dev/null 2>&1; rc=$?
  expect "(root-blindness) the union of both renderings is REJECTED for that same build" "FAIL" "$rc"

  # A half-empty union means cargo resolved nothing or a rendering changed
  # shape. Accepting it would hand run_gate a set drawn from one rendering while
  # every message says both, so the merge fails loud instead.
  merge_resolved_feature_sets "" "$pkg_tree" >/dev/null 2>&1; rc=$?
  expect "(root-blindness) an empty EDGE rendering fails the merge loud" "FAIL" "$rc"
  merge_resolved_feature_sets "$edge_tree" "" >/dev/null 2>&1; rc=$?
  expect "(root-blindness) an empty PER-PACKAGE rendering fails the merge loud" "FAIL" "$rc"

  # (shipping-drift) packages_built_by_shipping_lines decides half 1 of the
  #     drift check, so these cases prove the declaration list suppresses ONLY
  #     the exact line a human declared. A blanket per-package suppression would
  #     let a later `cargo build -p scp-testing` reach a shipped artifact with no
  #     gate failure, which is the fail-open shape this whole gate rejects.
  local synthetic_lines declared_lines packages
  declared_lines="cargo nextest run --release -p scp-testing -E 'test(conformance)'"
  synthetic_lines="$(printf '%s\n' \
    '            cargo nextest run --release -p scp-testing -E '"'"'test(conformance)'"'"'' \
    'RUN cargo build --release -p scp-relay -p scp-node' \
    '          for pkg in scp-core scp-ffi scp-ffi-napi; do' \
    'echo not a cargo command at all')"
  packages="$(packages_built_by_shipping_lines "$synthetic_lines" "$declared_lines")"
  printf '%s\n' "$packages" | grep -xF 'scp-testing' >/dev/null; rc=$?
  expect "(shipping-drift) a declared non-shipping line contributes no package, whatever its indentation" "FAIL" "$rc"
  printf '%s\n' "$packages" | grep -xF 'scp-node' >/dev/null; rc=$?
  expect "(shipping-drift) an undeclared '-p' line still contributes its package" "PASS" "$rc"
  printf '%s\n' "$packages" | grep -xF 'scp-ffi-napi' >/dev/null; rc=$?
  expect "(shipping-drift) a 'for pkg in …;' loop contributes each package it lists" "PASS" "$rc"
  packages="$(packages_built_by_shipping_lines \
    "$(printf '%s\n%s\n' "$synthetic_lines" 'RUN cargo build --release -p scp-testing')" \
    "$declared_lines")"
  printf '%s\n' "$packages" | grep -xF 'scp-testing' >/dev/null; rc=$?
  expect "(shipping-drift) declaring one line does not suppress the same package on a DIFFERENT line" "PASS" "$rc"
  packages="$(packages_built_by_shipping_lines "$synthetic_lines" "")"
  printf '%s\n' "$packages" | grep -xF 'scp-testing' >/dev/null; rc=$?
  expect "(shipping-drift) an undeclared test invocation naming a package is REPORTED, so the list is load-bearing" "PASS" "$rc"

  # (shipping-drift, spellings) cargo accepts every spelling its option grammar
  #     admits, so each reader has to see each of them. An earlier revision
  #     matched `-p ` and `-F ` with a following space only, and
  #     `RUN cargo build --release -p scp-relay -p scp-node -Fscp-node/testing`
  #     in Dockerfile compiled the scp-node `testing` nullifiers under a passing
  #     gate. Each case below names one spelling; the expected package is a
  #     distinct name per line so a case that passes for the wrong reason
  #     cannot hide behind a neighbour.
  local spelling_lines spelled
  spelling_lines="$(printf '%s\n' \
    'run: cargo build --release -pscp-clock' \
    'run: cargo build --release -p=scp-crypto' \
    'run: cargo build --release --package scp-did' \
    'run: cargo build --release --package=scp-dht' \
    'run: cargo build --release -qp scp-mls' \
    'run: cargo build --release -qpscp-media' \
    'run: cargo build --release -p "scp-identity"' \
    "run: cargo build --release -p 'scp-transport'" \
    'run: cargo build --release -p scp-event-log@0.1.0' \
    'cargo build --release --target ${{ matrix.target }} -p "$pkg" --target-dir target-shipped' \
    'run: mkdir -p dist')"
  spelled="$(packages_built_by_shipping_lines "$spelling_lines" "")"
  for pkg in scp-clock scp-crypto scp-did scp-dht scp-mls scp-media scp-identity scp-transport scp-event-log; do
    printf '%s\n' "$spelled" | grep -xF "$pkg" >/dev/null; rc=$?
    expect "(shipping-drift, spellings) the package spelling that names $pkg is READ" "PASS" "$rc"
  done
  printf '%s\n' "$spelled" | grep -vxE 'scp-[a-z0-9-]+' >/dev/null; rc=$?
  expect "(shipping-drift, spellings) a shell variable or a mkdir directory after -p is NOT read as a package" "FAIL" "$rc"
  printf '%s\n' "$spelled" | sed '/^$/d' | wc -l | tr -d ' ' | grep -xF 9 >/dev/null; rc=$?
  expect "(shipping-drift, spellings) the eleven spelling lines yield exactly the nine packages they name" "PASS" "$rc"

  local flag_probe seen
  flag_probe="$(printf '%s\n' \
    'RUN cargo build --release -p scp-relay -p scp-node -Fscp-node/testing' \
    'RUN cargo build --release -p scp-relay -F scp-node/testing' \
    'RUN cargo build --release -p scp-relay -F=scp-node/testing' \
    'RUN cargo build --release -p scp-relay -qFscp-node/testing' \
    'RUN cargo build --release -p scp-relay --features scp-node/testing' \
    'RUN cargo build --release -p scp-relay --features=scp-node/testing' \
    'RUN cargo build --release -p scp-relay --all-features' \
    'RUN cargo build --release -p scp-relay --no-default-features' \
    'RUN cargo build --release -p scp-relay -p scp-node' \
    'run: cargo build --release --target ${{ matrix.target }}' \
    'echo not a cargo command at all')"
  seen="$(lines_carrying_cargo_feature_selection "$flag_probe")"
  for spelled in '-Fscp-node/testing' '-F scp-node/testing' '-F=scp-node/testing' '-qFscp-node/testing' \
                 '--features scp-node/testing' '--features=scp-node/testing' '--all-features' '--no-default-features'; do
    printf '%s\n' "$seen" | grep -F -- "$spelled" >/dev/null; rc=$?
    expect "(shipping-drift, spellings) a line carrying '$spelled' is READ as feature selection" "PASS" "$rc"
  done
  printf '%s\n' "$seen" | sed '/^$/d' | wc -l | tr -d ' ' | grep -xF 8 >/dev/null; rc=$?
  expect "(shipping-drift, spellings) the three lines carrying no feature-selection flag are NOT read" "PASS" "$rc"

  # (shipping-drift, continuation) the runner joins a continued line to the
  #     command it continues, so `-p \` followed by `scp-testing` on the next
  #     line is the command `-p scp-testing`. An earlier revision read one line
  #     at a time, so that split handed `-p` an empty value and left
  #     `scp-testing` an unread token: `RUN cargo build --release -p scp-relay
  #     -p scp-node -p \` over `    scp-testing` in Dockerfile passed G1. The
  #     reader joins a Dockerfile backslash, a bash backslash inside a `run: |`
  #     block, and a PowerShell backtick in a `shell: pwsh` step. The raw file
  #     lines are read on purpose: the package must be ABSENT from them, or the
  #     join is not what finds the package.
  local split_dir split_cmds split_packages joined_packages
  split_dir="$(mktemp -d)"
  printf '%s\n' 'FROM scratch' \
    'RUN cargo build --release -p scp-relay -p scp-node -p \' \
    '    scp-testing' >"$split_dir/Dockerfile"
  printf '%s\n' 'on: push' 'jobs:' '  j:' '    runs-on: windows-latest' '    steps:' \
    '      - run: |' '          cargo build --release --features \' '            scp-node/testing' \
    '      - shell: pwsh' '        run: |' '          $cert = Import-PfxCertificate -FilePath $certPath `' \
    '            -Password (ConvertTo-SecureString -String $env:WINDOWS_SIGN_PWD -AsPlainText -Force)' \
    '      - run: |' '          cargo build --release --package \' '            scp-clock' >"$split_dir/probe.yml"
  split_cmds="$(shipping_commands "$split_dir/Dockerfile" "$split_dir/probe.yml" | cut -f3-)"
  printf '%s\n' "$split_cmds" | grep -xF 'cargo build --release -p scp-relay -p scp-node -p scp-testing' >/dev/null; rc=$?
  expect "(shipping-drift, continuation) a Dockerfile backslash joins the next line into one RUN command" "PASS" "$rc"
  printf '%s\n' "$split_cmds" | grep -xF 'cargo build --release --package scp-clock' >/dev/null; rc=$?
  expect "(shipping-drift, continuation) a bash backslash in a run: | block joins the next line, at the end of the value too" "PASS" "$rc"
  printf '%s\n' "$split_cmds" | grep -xF '$cert = Import-PfxCertificate -FilePath $certPath -Password (ConvertTo-SecureString -String $env:WINDOWS_SIGN_PWD -AsPlainText -Force)' >/dev/null; rc=$?
  expect "(shipping-drift, continuation) a PowerShell backtick in a shell: pwsh step joins the next line" "PASS" "$rc"
  printf '%s\n' "$split_cmds" | sed '/^$/d' | wc -l | tr -d ' ' | grep -xF 4 >/dev/null; rc=$?
  expect "(shipping-drift, continuation) the four split commands read as exactly four commands" "PASS" "$rc"
  split_packages="$(packages_built_by_shipping_lines "$(cat "$split_dir/Dockerfile" "$split_dir/probe.yml")" "")"
  printf '%s\n' "$split_packages" | grep -xF 'scp-testing' >/dev/null; rc=$?
  expect "(shipping-drift, continuation) WITHOUT the join, the package on the continued line is NOT read (the join is load-bearing)" "FAIL" "$rc"
  joined_packages="$(packages_built_by_shipping_lines "$split_cmds" "")"
  for pkg in scp-testing scp-clock; do
    printf '%s\n' "$joined_packages" | grep -xF "$pkg" >/dev/null; rc=$?
    expect "(shipping-drift, continuation) WITH the join, the package $pkg on the continued line is READ" "PASS" "$rc"
  done
  lines_carrying_cargo_feature_selection "$split_cmds" | grep -xF 'cargo build --release --features scp-node/testing' >/dev/null; rc=$?
  expect "(shipping-drift, continuation) the flag reader sees the joined feature command" "PASS" "$rc"
  rm -rf "$split_dir"

  # (shipping-drift, grammar) half 2 judges every command of a shipping file by
  #     its command word (shipping_commands_outside_grammar). Each row writes its
  #     probe into a synthetic workflow or Dockerfile (probe_files), so it is
  #     judged as the command the runner would execute. Each REJECT row judges
  #     its probe beside one command the grammar accepts, and passes only when
  #     the reported set is exactly the probe's command (probe_command_text), or
  #     the third column where one is given (`\n` between two reported
  #     commands), so a row cannot pass on another command's failure. Each ACCEPT
  #     row passes only when nothing is reported. The specs are a synthetic
  #     ARTIFACTS holding both vendored client entries, the wheel entry and one
  #     server entry.
  local g_specs g_good g_label g_probe g_out g_row g_declared_flag g_declared_pkg g_want
  g_specs="$(printf '%s\n' 'scp-ffi-uniffi|--features vendored-openssl' 'scp-ffi-napi|--features vendored-openssl' \
    'scp-ffi|--features extension-module,vendored-openssl' 'scp-ffi|--no-default-features --features server')"
  g_good='run: cargo build --release --target x86_64-unknown-linux-gnu -p scp-ffi-uniffi --features vendored-openssl'
  g_declared_flag='cargo test --workspace --release --features scp-core/testing'
  g_declared_pkg="cargo nextest run --no-tests=fail --release -p scp-testing -E 'test(conformance)'"
  while IFS=$'\t' read -r g_label g_probe g_want; do
    [[ -z "$g_label" ]] && continue
    [[ -n "$g_want" ]] || g_want="$(probe_command_text "$g_probe")"
    g_out="$(judge_probe_lines "$g_probe"$'\n'"$g_good" "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
    same_string "$g_out" "$(normalize_shipping_lines "${g_want//\\n/$'\n'}")"; rc=$?
    expect "(shipping-drift, grammar) REJECT $g_label: $g_probe" "PASS" "$rc"
  done <<'ROWS'
expansion $EXTRA_FEATURES	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl $EXTRA_FEATURES
expansion "${FEATS[@]}"	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl "${FEATS[@]}"
expansion $EXTRA_CARGO_ARGS	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl $EXTRA_CARGO_ARGS
expansion ${{ matrix.cargo-flags }}	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl ${{ matrix.cargo-flags }}
expansion ${{ matrix.extra }}	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl ${{ matrix.extra }}
expansion "$@"	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl "$@"
expansion $(cat extra-flags)	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl $(cat extra-flags)
featureless line with an expansion (main passed it)	run: cargo build --release -p scp-ffi-uniffi $EXTRA
featureless line with --tests (main passed it)	run: cargo build --release -p scp-ffi-napi --tests
featureless line with --all-targets (main passed it)	run: cargo build --release -p scp-ffi-napi --all-targets
quoted option "--all-features" (main passed it)	run: cargo build --release -p scp-ffi-uniffi "--all-features"
quoted option '--no-default-features'	run: cargo build --release -p scp-ffi-uniffi '--no-default-features' --features vendored-openssl
escaped option --all\-features	run: cargo build --release -p scp-ffi-uniffi --all\-features
option --all-targets	run: cargo build --release --all-targets -p scp-ffi-uniffi --features vendored-openssl
option --tests	run: cargo build --release --tests -p scp-ffi-uniffi --features vendored-openssl
option --config with a value	run: cargo build --release --config profile.release.debug=true -p scp-ffi-uniffi --features vendored-openssl
option --config with a quoted value	run: cargo build --release --config 'build.rustflags=["--cfg","feature=\"testing\""]' -p scp-ffi-uniffi --features vendored-openssl
option --config=	run: cargo build --release --config=profile.release.debug=true -p scp-ffi-uniffi --features vendored-openssl
option --manifest-path	run: cargo build --release --manifest-path fuzz/Cargo.toml -p scp-ffi-uniffi --features vendored-openssl
option --manifest-path=	run: cargo build --release --manifest-path=fuzz/Cargo.toml -p scp-ffi-uniffi --features vendored-openssl
option --workspace	run: cargo build --release --workspace -p scp-ffi-uniffi --features vendored-openssl
option --all	run: cargo build --release --all -p scp-ffi-uniffi --features vendored-openssl
--all-features beside the derived selection (F6)	run: cargo build --release -p scp-ffi-uniffi --all-features --features vendored-openssl
--no-default-features beside the derived selection	run: cargo build --release -p scp-ffi-uniffi --no-default-features --features vendored-openssl
an extra feature	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl,testing
a selection that is a substring of an entry (-x, F9)	run: cargo build --release -p scp-ffi --features extension-module
two packages whose entries both exist (F3)	run: cargo build --release -p scp-ffi-uniffi -p scp-ffi-napi --features vendored-openssl
a feature selection naming no package	run: cargo build --release --features scp-ffi-uniffi/vendored-openssl
a default-members build	run: cargo build --release --target ${{ matrix.target }}
a Dockerfile build naming no package	RUN cargo build --release --offline
cargo through a bare variable	RUN $CARGO build --release --offline
cargo through a quoted variable, two packages	run: "$CARGO" build --release -p scp-relay -p scp-node
cargo through a defaulted variable	run: ${CARGO:-cargo} build --release
cargo through a command substitution	run: $(command -v cargo) build --release -p scp-relay	$(command -v cargo) build --release -p scp-relay\ncommand -v cargo
a package outside the package form	run: cargo build --release -p "$pkg" --features vendored-openssl
a featureless line whose package is a variable	run: cargo build --release -p $PKG
a quoted package	run: cargo build --release -p "scp-ffi-uniffi" --features vendored-openssl
an attached short package	run: cargo build --release -pscp-ffi-uniffi --features vendored-openssl
an attached short feature	run: cargo build --release -p scp-ffi-uniffi -Fvendored-openssl
a feature value carrying an expansion	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl,$X
a feature= value carrying an expansion	run: cargo build --release -p scp-ffi-uniffi --features=$X
a --target value that is another expression	run: cargo build --release --target ${{ matrix.extra }} -p scp-ffi-uniffi --features vendored-openssl
a --target value that is a bare variable	run: cargo build --release --target $TARGET -p scp-ffi-uniffi --features vendored-openssl
a --target-dir value that is a variable	run: cargo build --release --target-dir $DIR -p scp-ffi-uniffi --features vendored-openssl
a cd ... && prefix (the cd is reported)	cd templates/personal-relay && cargo build --release -p scp-ffi-uniffi --features vendored-openssl	cd templates/personal-relay
an && suffix running another build	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl && cd crates/scp-ffi && cargo build --release --features vendored-openssl	cargo build --release --features vendored-openssl\ncd crates/scp-ffi
an environment assignment prefix	run: CARGO_BUILD_RUSTFLAGS=x cargo build --release -p scp-ffi-uniffi --features vendored-openssl
the pkg loop	for pkg in scp-ffi-uniffi ; do cargo build -p "$pkg" --features vendored-openssl ; done	cargo build -p "$pkg" --features vendored-openssl\nfor pkg in scp-ffi-uniffi
the pkg loop reached by the prefix rule alone	for pkg in scp-ffi-uniffi ; do cargo build -p scp-ffi-uniffi --features vendored-openssl	for pkg in scp-ffi-uniffi
cargo rustc with -- (subcommand)	run: cargo rustc --release -p scp-ffi-uniffi --features vendored-openssl -- --cfg feature="testing"
cargo rustc with a quoted cfg	run: cargo rustc --release -p scp-ffi-uniffi --features vendored-openssl -- --cfg 'feature="testing"'
cargo rustc without --	run: cargo rustc --release -p scp-ffi-uniffi --features vendored-openssl
cargo test	run: cargo test -p scp-ffi-uniffi --features vendored-openssl
cargo test --no-run	run: cargo test --release --no-run -p scp-ffi-uniffi --features vendored-openssl
cargo nextest, undeclared	cargo nextest run --release -p scp-testing -E 'test(conformance)'
cargo run without --bin	run: cargo run --release -p scp-ffi-uniffi --features vendored-openssl -- generate
cargo run naming no package	run: cargo run --release --bin uniffi-bindgen -- generate
cargo run whose program arguments carry a command substitution	run: cargo run --release -p scp-ffi-uniffi --features vendored-openssl --bin uniffi-bindgen -- generate $(cat x)
cargo publish naming no package	run: cargo publish --allow-dirty
cargo publish with a feature	run: cargo publish -p scp-ffi-uniffi --allow-dirty --features vendored-openssl
cargo chef cook that compiles but names no package	RUN cargo chef cook --release --recipe-path recipe.json
cargo chef prepare with a package	RUN cargo chef prepare --recipe-path recipe.json -p scp-node
cargo clippy with a feature	run: cargo clippy --workspace --all-targets --features scp-core/testing -- -D warnings
cargo clippy with another lint tail	run: cargo clippy --workspace --all-targets -- -A warnings
cargo fmt with another tail	run: cargo fmt --all -- --emit files
a cargo+toolchain word	run: cargo+nightly build --release -p scp-ffi-uniffi --features vendored-openssl
a cargo path	run: ~/.cargo/bin/cargo build --release -p scp-ffi-uniffi --features vendored-openssl
a step name naming cargo	      - name: Fetch crates, then take cargo offline	text: Fetch crates, then take cargo offline
an echo whose arguments name cargo	run: echo "cargo build --release"
an echo whose arguments name a package	run: echo -p scp-testing
a matrix target carrying a second argument	          - target: x86_64-unknown-linux-gnu --manifest-path fuzz/Cargo.toml	target: x86_64-unknown-linux-gnu --manifest-path fuzz/Cargo.toml
a matrix target that is an expression	          target: ${{ fromJSON(inputs.targets) }}	target: ${{ fromJSON(inputs.targets) }}
a non-cargo feature flag, undeclared (main reports it)	New-Item -ItemType Directory -Force napi-out
"$CARGO" with an alias subcommand	run: "$CARGO" b --release
$CARGO with a global option before build	RUN $CARGO --offline build --release
$CARGO with a toolchain before build	RUN $CARGO +stable build --release --offline
cargo with a toolchain before build	RUN cargo +stable build --release --offline
"$CARGO" with --locked before build	run: "$CARGO" --locked build --release -p scp-relay
env running cargo	run: env cargo build --release
env with an assignment running cargo	run: env CARGO_TARGET_DIR=t cargo build --release -p scp-relay
bash -c running cargo	run: bash -c "cargo build --release"
sh -c running cargo	run: sh -c 'cargo build --release -p scp-relay'
xargs running cargo	run: echo scp-relay | xargs cargo build --release -p	xargs cargo build --release -p
exec running cargo	run: exec cargo build --release -p scp-relay
time running cargo	run: time cargo build --release -p scp-relay
sudo running cargo	run: sudo cargo build --release -p scp-relay
command running cargo	run: command cargo build --release -p scp-relay
eval running cargo	run: eval "cargo build --release"
a quoted cargo word	run: 'cargo' build --release
a backslashed cargo word	run: \cargo build --release
find -exec running cargo	run: find . -name Cargo.toml -exec cargo build --release --manifest-path {} \;
find with a quoted -exec	run: find . -name Cargo.toml "-exec" cargo build --release --manifest-path {} +
cargo inside a substitution an echo runs	run: echo "$(cargo build --release --workspace)"	cargo build --release --workspace\necho "$(cargo build --release --workspace)"
cargo inside a backtick an echo runs	run: echo `cargo build --release --workspace`	cargo build --release --workspace\necho `cargo build --release --workspace`
cargo inside a process substitution	run: cat <(cargo build --release --workspace)	cargo build --release --workspace
a git alias that runs a command	run: git -c alias.b='!cargo build --release' b
a continued --workspace on its own line of a run: | block	run: cargo build --release -p scp-relay\n--workspace	--workspace
ROWS

  while IFS=$'\t' read -r g_label g_probe; do
    [[ -z "$g_label" ]] && continue
    g_out="$(judge_probe_lines "$g_probe" "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
    same_string "$g_out" ""; rc=$?
    expect "(shipping-drift, grammar) ACCEPT $g_label: $g_probe" "PASS" "$rc"
  done <<'ROWS'
a vendored client line	run: cargo build --release --target x86_64-pc-windows-msvc -p scp-ffi-uniffi --features vendored-openssl
the same selection spelled -F and --features=	run: cargo build -F vendored-openssl --release -p scp-ffi-napi --features=vendored-openssl
a --target from the matrix	run: cargo build -p scp-ffi-napi --release --target ${{ matrix.target }} --features vendored-openssl
a --target from a quoted loop variable	cargo build --release --target "$target" -p scp-ffi-uniffi --features vendored-openssl
the wheel entry with its features in another order	run: cargo build --release -p scp-ffi --features vendored-openssl,extension-module
a server entry	run: cargo build --release -p scp-ffi --no-default-features --features server
a featureless one-package build	RUN cargo build --release --offline -p scp-node
uniffi-bindgen through cargo run	cargo run --release --target aarch64-apple-darwin -p scp-ffi-uniffi --features vendored-openssl --bin uniffi-bindgen -- generate --library target/aarch64-apple-darwin/release/libscp_ffi_uniffi.dylib --language swift --out-dir "$out"
a publish	run: cargo publish -p scp-alloc --allow-dirty
a chef prepare	RUN cargo chef prepare --recipe-path recipe.json
a chef cook that compiles nothing	RUN cargo chef cook --release --recipe-path recipe.json --no-build
a chef cook for one package	RUN cargo chef cook --release --offline --recipe-path recipe.json -p scp-relay
the release clippy line	run: cargo clippy --workspace --all-targets -- -D warnings
the release fmt line	run: cargo fmt --all -- --check
cargo --version	cargo --version
a declared feature-flag line	run: cargo test --workspace --release --features scp-core/testing
a declared non-shipping package line	cargo nextest run --no-tests=fail --release -p scp-testing -E 'test(conformance)'
a comment naming cargo	# cargo build --release -p scp-ffi-uniffi $EXTRA
a line naming CARGO_ only in a variable	echo "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc" >> $GITHUB_ENV
a matrix target triple	          - target: aarch64-apple-ios-sim
an echo whose arguments name build	run: echo "done" build
a ; suffix (both commands pass on their own)	run: cargo build --release -p scp-ffi-uniffi --features vendored-openssl ; echo done
cargo run then a one-package build (each command passes on its own)	run: cargo run --release -p scp-ffi-uniffi --features vendored-openssl --bin uniffi-bindgen -- generate ; cargo build -p scp-ffi-uniffi
cargo --version then a one-package build (each command passes on its own)	cargo --version && cargo build -p scp-ffi-uniffi
a find with no exec action	run: find target -name '*.dll' -print
an assignment and a redirection alone	run: X="$(echo hi)" >> "$GITHUB_ENV"
ROWS

  # The security reproduction: an earlier step writes features into the
  # environment, and the build command spells them as a bare variable. The echo
  # command passes (its word starts no build), so the build command alone is
  # reported.
  g_probe="$(printf '%s\n' \
    'echo "EXTRA=--features=scp-ffi-uniffi/testing" >> "$GITHUB_ENV"' \
    'cargo build --release --target ${{ matrix.target }} -p scp-ffi-uniffi --features vendored-openssl $EXTRA')"
  g_out="$(judge_probe_lines "$g_probe" "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
  same_string "$g_out" 'cargo build --release --target ${{ matrix.target }} -p scp-ffi-uniffi --features vendored-openssl $EXTRA'; rc=$?
  expect "(shipping-drift, grammar) REJECT a build line spelling environment-supplied features as \$EXTRA, and only that line" "PASS" "$rc"

  # A declaration keeps its meaning only for the exact command it names, and a
  # feature-selection command a package declaration names is still judged, as
  # main's half 2 judges it.
  g_row='run: cargo test --workspace --release --features scp-core/testing'
  g_out="$(judge_probe_lines "$g_row" "$g_specs" "" "$g_declared_pkg")"
  same_string "$g_out" "$(probe_command_text "$g_row")"; rc=$?
  expect "(shipping-drift, grammar) REJECT the declared cargo test line once its declaration is gone" "PASS" "$rc"
  g_row="cargo nextest run --no-tests=fail --release -p scp-testing -E 'test(conformance)'"
  g_out="$(judge_probe_lines "$g_row" "$g_specs" "$g_declared_flag" "")"
  same_string "$g_out" "$g_row"; rc=$?
  expect "(shipping-drift, grammar) REJECT the declared nextest line once its declaration is gone" "PASS" "$rc"
  g_row='run: cargo build -p scp-testing --features testing'
  g_out="$(judge_probe_lines "$g_row" "$g_specs" "" "$(probe_command_text "$g_row")")"
  same_string "$g_out" "$(probe_command_text "$g_row")"; rc=$?
  expect "(shipping-drift, grammar) REJECT a feature-selection line that only the package declaration names" "PASS" "$rc"

  # A package value or an option that YAML folds onto the line after its cargo
  # command is part of that command, whichever YAML form folds it, so the
  # grammar judges the whole command and rejects it. The one-line build beside
  # it is the ACCEPT row "a featureless one-package build" above.
  local g_head='on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:'
  g_out="$(judge_workflow_text "$g_head"$'\n''      - run: cargo build --release -p scp-ffi-napi --features vendored-openssl'$'\n''          -p scp-ffi-uniffi' \
            "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
  same_string "$g_out" 'cargo build --release -p scp-ffi-napi --features vendored-openssl -p scp-ffi-uniffi'; rc=$?
  expect "(shipping-drift, grammar) REJECT a -p value a YAML plain scalar continues onto the next line, read as part of its command" "PASS" "$rc"
  g_out="$(judge_workflow_text "$g_head"$'\n''      - run: >'$'\n''          cargo build --release -p scp-relay'$'\n''          -p scp-node' \
            "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
  same_string "$g_out" 'cargo build --release -p scp-relay -p scp-node'; rc=$?
  expect "(shipping-drift, grammar) REJECT a -p value on the second line of a run: > folded block, read as part of its command" "PASS" "$rc"
  local g_cont
  for g_cont in '--workspace' '--all' '--manifest-path crates/scp-node/Cargo.toml'; do
    g_out="$(judge_workflow_text "$g_head"$'\n''      - run: cargo build --release -p scp-relay'$'\n'"          $g_cont" \
              "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
    same_string "$g_out" "cargo build --release -p scp-relay $g_cont"; rc=$?
    expect "(shipping-drift, grammar) REJECT a YAML plain-scalar continuation line carrying $g_cont after a one-package build" "PASS" "$rc"
    g_out="$(judge_workflow_text "$g_head"$'\n''      - run: >-'$'\n''          cargo build --release -p scp-relay'$'\n'"          $g_cont" \
              "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
    same_string "$g_out" "cargo build --release -p scp-relay $g_cont"; rc=$?
    expect "(shipping-drift, grammar) REJECT a run: >- folded continuation line carrying $g_cont after a one-package build" "PASS" "$rc"
    g_out="$(judge_workflow_text "$g_head"$'\n''      - run: |'$'\n''          cargo build --release -p scp-relay \'$'\n'"            $g_cont" \
              "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
    same_string "$g_out" "cargo build --release -p scp-relay $g_cont"; rc=$?
    expect "(shipping-drift, grammar) REJECT a backslash continuation in a run: | block carrying $g_cont after a one-package build" "PASS" "$rc"
    g_out="$(judge_dockerfile_text 'FROM scratch'$'\n''RUN cargo build --release -p scp-relay \'$'\n'"    $g_cont" \
              "$g_specs" "$g_declared_flag" "$g_declared_pkg")"
    same_string "$g_out" "$(normalize_shipping_lines "cargo build --release -p scp-relay $g_cont")"; rc=$?
    expect "(shipping-drift, grammar) REJECT a Dockerfile continuation line carrying $g_cont after a one-package build" "PASS" "$rc"
  done

  # What the reader refuses to read fails the gate instead of passing unread.
  g_out="$(judge_workflow_text "$g_head"$'\n''      - run: "$CARGO" b --release' "$g_specs" "" "")"
  contains_text "$g_out" 'reader failed: '; rc=$?
  expect "(shipping-drift, reader) REJECT run: \"\$CARGO\" b --release written unquoted in YAML, which no YAML parser reads" "PASS" "$rc"
  local g_bad
  while IFS=$'\t' read -r g_label g_bad; do
    [[ -z "$g_label" ]] && continue
    g_out="$(judge_dockerfile_text "FROM scratch"$'\n'"${g_bad//\\n/$'\n'}" "$g_specs" "" "")"
    contains_text "$g_out" 'reader failed: '; rc=$?
    expect "(shipping-drift, reader) REJECT a Dockerfile holding $g_label" "PASS" "$rc"
  done <<'ROWS'
a SHELL instruction	SHELL ["/bin/sh", "-c"]\nRUN cargo build --release -p scp-relay
an escape directive	# escape=`\nRUN cargo build --release -p scp-relay
a RUN heredoc	RUN <<EOF\ncargo build --release --workspace\nEOF
an exec-form RUN	RUN ["cargo", "build", "--release", "--workspace"]
an unterminated quote	RUN cargo build --release -p "scp-relay
ROWS
  while IFS=$'\t' read -r g_label g_bad; do
    [[ -z "$g_label" ]] && continue
    g_out="$(judge_workflow_text "$g_head"$'\n'"${g_bad//\\n/$'\n'}" "$g_specs" "" "")"
    contains_text "$g_out" 'reader failed: '; rc=$?
    expect "(shipping-drift, reader) REJECT a workflow holding $g_label" "PASS" "$rc"
  done <<'ROWS'
a step shell the reader does not read	      - shell: python\n        run: import os; os.system("cargo build --release --workspace")
a PowerShell block comment	      - shell: pwsh\n        run: |\n          <# x #> cargo build --release --workspace
a run value that is not a string	      - run: [cargo, build]
ROWS
  local g_noyaml
  g_noyaml="$(mktemp -d)"
  printf '%s\n' 'raise ImportError("planted")' >"$g_noyaml/yaml.py"
  g_out="$(cd "$g_noyaml" && printf '%s\n' "$g_head" >probe.yml && python3.12 -c "$SHIPPING_COMMAND_READER" commands probe.yml 2>&1)"; rc=$?
  expect "(shipping-drift, reader) the reader exits non-zero when python3.12 cannot import yaml" "FAIL" "$rc"
  contains_text "$g_out" '.github/requirements/pyyaml.txt'; rc=$?
  expect "(shipping-drift, reader) that failure names the requirements file that installs PyYAML" "PASS" "$rc"
  rm -rf "$g_noyaml"

  # A working-directory is a cd the runner makes before the step's commands, so
  # it is judged as one; a PowerShell command word is never a table word, so a
  # PowerShell subexpression cannot carry a cargo command past the gate.
  g_out="$(judge_workflow_text "$g_head"$'\n''      - working-directory: templates/personal-relay'$'\n''        run: cargo build --release -p scp-relay' \
            "$g_specs" "" "")"
  same_string "$g_out" 'cd templates/personal-relay'; rc=$?
  expect "(shipping-drift, grammar) REJECT a step working-directory before a cargo command, as the cd it is" "PASS" "$rc"
  g_out="$(judge_workflow_text "$g_head"$'\n''      - shell: pwsh'$'\n''        run: Write-Host $(cargo build --release --workspace)' \
            "$g_specs" "" "")"
  same_string "$g_out" 'Write-Host $(cargo build --release --workspace)'; rc=$?
  expect "(shipping-drift, grammar) REJECT a PowerShell Write-Host whose subexpression runs cargo" "PASS" "$rc"
  g_out="$(judge_workflow_text "$g_head"$'\n''      - shell: pwsh'$'\n''        run: cargo build -p scp-ffi-napi --release --target ${{ matrix.target }} --features vendored-openssl' \
            "$g_specs" "" "")"
  same_string "$g_out" ''; rc=$?
  expect "(shipping-drift, grammar) ACCEPT a PowerShell cargo command the grammar accepts, judged as cargo" "PASS" "$rc"

  # A text no command holds is judged as this gate judged a raw line: an action
  # input or an env value naming cargo fails unless the grammar accepts it.
  g_out="$(judge_workflow_text "$g_head"$'\n''      - uses: some/action@v1'$'\n''        with:'$'\n''          args: cargo build --release --workspace' \
            "$g_specs" "" "")"
  same_string "$g_out" 'text: cargo build --release --workspace'; rc=$?
  expect "(shipping-drift, text) REJECT an action input that names a cargo build outside the grammar" "PASS" "$rc"
  g_out="$(judge_workflow_text "$g_head"$'\n''      - env:'$'\n''          SCRIPT: |'$'\n''            cargo --version'$'\n''            cargo build --release -p scp-relay -p scp-node'$'\n''        run: echo ok' \
            "$g_specs" "" "")"
  same_string "$g_out" 'text: cargo build --release -p scp-relay -p scp-node'; rc=$?
  expect "(shipping-drift, text) REJECT an env script line outside the grammar, and pass the one inside it" "PASS" "$rc"
  g_out="$(judge_dockerfile_text 'FROM scratch'$'\n''ENV CARGO_ARGS --features scp-node/testing' "$g_specs" "" "")"
  same_string "$g_out" 'text: ENV CARGO_ARGS --features scp-node/testing'; rc=$?
  expect "(shipping-drift, text) REJECT a Dockerfile instruction other than RUN carrying a feature flag" "PASS" "$rc"

  # A compiling line that names no package passes only by its declaration in
  # DECLARED_NON_SHIPPING_PACKAGE_LINES, and that declaration fails once no
  # shipping file holds the line it names.
  g_row='run: cargo build --release --target ${{ matrix.target }}'
  g_out="$(judge_probe_lines "$g_row" "$g_specs" "$g_declared_flag" "$DECLARED_NON_SHIPPING_PACKAGE_TEXTS")"
  same_string "$g_out" ""; rc=$?
  expect "(shipping-drift, grammar) ACCEPT the build-matrix compile-coverage line DECLARED_NON_SHIPPING_PACKAGE_LINES declares" "PASS" "$rc"

  # (shipping-drift, placement) a declaration exempts exactly one line of the
  #     one file it names. Each row builds its declarations and its tagged
  #     shipping lines from the literals below, so a row tests
  #     declaration_placement_failures and not today's lists.
  local p_bm p_rl p_df p_decl p_tagged
  p_bm='.github/workflows/build-matrix.yml'
  p_rl='.github/workflows/release.yml'
  p_df='Dockerfile'
  p_decl="$(printf '%s\t%s\n' "$p_bm" "$g_row" "$p_rl" "$g_declared_pkg")"
  p_tagged="$(printf '%s\t%s\n' "$p_bm" "        $g_row" "$p_rl" "            $g_declared_pkg" "$p_df" "RUN cargo build --release --offline -p scp-relay")"
  g_out="$(declaration_placement_failures "$p_tagged" "$p_decl")"
  same_string "$g_out" ""; rc=$?
  expect "(shipping-drift, placement) ACCEPT each declaration while its own file holds its line once, indented" "PASS" "$rc"
  g_out="$(declaration_placement_failures "$p_tagged"$'\n'"$p_rl"$'\t'"        $g_row"$'\n'"$p_rl"$'\t'"        run: gh release upload \"\$TAG\" target/\${{ matrix.target }}/release/scp-relay" "$p_decl")"
  same_string "$g_out" "$p_rl"$'\t'"1"$'\t'"$g_row"; rc=$?
  expect "(shipping-drift, placement) REJECT the declared bare build copied into release.yml before a gh release upload step" "PASS" "$rc"
  g_out="$(declaration_placement_failures "$p_tagged"$'\n'"$p_bm"$'\t'"          $g_row" "$p_decl")"
  same_string "$g_out" "$p_bm"$'\t'"2"$'\t'"$g_row"; rc=$?
  expect "(shipping-drift, placement) REJECT a second copy of the declared bare build in build-matrix.yml" "PASS" "$rc"
  g_out="$(declaration_placement_failures "$(printf '%s\n' "$p_tagged" | grep -vF "$g_row")" "$p_decl")"
  same_string "$g_out" "$p_bm"$'\t'"0"$'\t'"$g_row"; rc=$?
  expect "(shipping-drift, placement) REJECT a declaration whose file no longer holds its line (stale)" "PASS" "$rc"
  g_out="$(declaration_placement_failures "$p_tagged" "$p_decl"$'\n'"$p_df"$'\t'"$g_row")"
  same_string "$g_out" "$p_df"$'\t'"0"$'\t'"$g_row"; rc=$?
  expect "(shipping-drift, placement) REJECT an entry naming a file that does not hold its line, though another file does" "PASS" "$rc"
  g_out="$(declaration_placement_failures "$p_tagged"$'\n'"$p_bm"$'\t'"          $g_row" "$p_decl"$'\n'"$p_bm"$'\t'"$g_row")"
  same_string "$g_out" ""; rc=$?
  expect "(shipping-drift, placement) ACCEPT two entries for a command its file runs twice" "PASS" "$rc"
  g_out="$(declaration_placement_failures "$p_tagged" "$p_decl"$'\n'"$p_bm"$'\t'"$g_row")"
  same_string "$g_out" "$p_bm"$'\t'"1"$'\t'"$g_row"; rc=$?
  expect "(shipping-drift, placement) REJECT two entries for a command its file runs once" "PASS" "$rc"

  # (shipping-drift, placement, real tree) every entry of the three lists
  #     matches as many commands of the shipping file it names as it has entries.
  local p_real p_list
  p_real="$(shipping_commands "${SHIPPING_FILES[@]}" | cut -f1,3-)"
  for p_list in DECLARED_NON_SHIPPING_PACKAGE_LINES DECLARED_SHIPPING_FEATURE_FLAG_LINES DECLARED_UNREAD_COMMANDS; do
    g_out="$(declaration_placement_failures "$p_real" "${!p_list}")"
    same_string "$g_out" ""; rc=$?
    expect "(shipping-drift, placement, real tree) every $p_list entry matches one command of its own file and no other file" "PASS" "$rc"
  done

  # (shipping-drift, real tree) half 2 reports nothing on the shipping files of
  #     this tree, so every command each one runs passes for a stated reason.
  g_out="$(shipping_commands_outside_grammar "$(shipping_commands "${SHIPPING_FILES[@]}")" "$(printf '%s\n' "${ARTIFACTS[@]}")" \
            "$DECLARED_SHIPPING_FEATURE_FLAG_LINES" \
            "$(printf '%s\n' "$DECLARED_NON_SHIPPING_PACKAGE_LINES" "$DECLARED_UNREAD_COMMANDS")" \
            "$(shipping_matrix_targets "${SHIPPING_FILES[@]}")" "$(shipping_texts "${SHIPPING_FILES[@]}")")"
  same_string "$g_out" ""; rc=$?
  expect "(shipping-drift, real tree) every command of every shipping file passes half 2" "PASS" "$rc"

  # Two spellings of one selection derive one string.
  local g_a g_b
  g_a="$(cargo_line_artifact_entry 'run: cargo build -F server --release -p scp-ffi --no-default-features --features=server')"
  g_b="$(cargo_line_artifact_entry 'run: cargo build --release --no-default-features -p scp-ffi --features server')"
  same_string "$g_a|$g_b" 'scp-ffi|--no-default-features --features server|scp-ffi|--no-default-features --features server'; rc=$?
  expect "(shipping-drift, grammar) two spellings of one selection derive one ARTIFACTS string" "PASS" "$rc"

  # (wheel-drift) maturin takes the wheel's cargo feature list from the
  #     `[tool.maturin]` table of a pyproject.toml, which no shipping file
  #     carries. Each case below writes one synthetic pyproject.toml and reads
  #     the ARTIFACTS entry maturin_artifact_entry derives from it, and the
  #     planted case proves assert_wheel_feature_selection_is_gated goes red
  #     when that table adds `testing`. An earlier revision read no maturin
  #     project file, so `features = ["extension-module", "testing"]` in
  #     bindings/python/pyproject.toml published a wheel carrying
  #     scp-platform/testing, scp-dht/testing, and scp-testing under a passing
  #     gate.
  local wheel_dir wheel_file wheel_entry wheel_manifest
  wheel_dir="$(mktemp -d)"
  wheel_file="$wheel_dir/pyproject.toml"
  wheel_manifest="$REPO_ROOT/crates/scp-ffi/Cargo.toml"
  printf '%s\n' \
    '[build-system]' \
    'requires = ["maturin>=1.0,<2.0"]' \
    '' \
    '[tool.maturin]' \
    'features = ["extension-module", "vendored-openssl"] # the features the wheel selects' \
    "manifest-path = \"$wheel_manifest\"" \
    'module-name = "scp_sdk._scp_core"' \
    '' \
    '[tool.other]' \
    'features = ["not-read-from-another-table"]' > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift) a [tool.maturin] table matching the shipped one derives an entry" "PASS" "$rc"
  same_string "$wheel_entry" "scp-ffi|--features extension-module,vendored-openssl"; rc=$?
  expect "(wheel-drift) that entry is 'scp-ffi|--features extension-module,vendored-openssl', read from the main table only" "PASS" "$rc"
  ( fixture_failures=0; assert_wheel_feature_selection_is_gated "$wheel_file" >/dev/null 2>&1; exit "$fixture_failures" ); rc=$?
  expect "(wheel-drift) the assertion ACCEPTS a table whose configuration ARTIFACTS gates" "PASS" "$rc"

  printf '%s\n' \
    '[tool.maturin]' \
    'features = ["extension-module", "testing"]' \
    "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift) a table that adds 'testing' still derives an entry" "PASS" "$rc"
  same_string "$wheel_entry" "scp-ffi|--features extension-module,testing"; rc=$?
  expect "(wheel-drift) that entry names both features in cargo's comma spelling" "PASS" "$rc"
  printf '%s\n' 'def load(f): return {"tool": {"maturin": {"features": ["extension-module", "vendored-openssl"], "manifest-path": "'"$wheel_manifest"'"}}, "package": {"name": "scp-ffi"}}' > "$wheel_dir/tomllib.py"
  wheel_entry="$(cd "$wheel_dir" && maturin_artifact_entry "$wheel_file" 2>/dev/null)"
  rm -f "$wheel_dir/tomllib.py"
  same_string "$wheel_entry" "scp-ffi|--features extension-module,testing"; rc=$?
  expect "(wheel-drift) a tomllib.py in the working directory does not replace the parser" "PASS" "$rc"
  printf '%s\n' "${ARTIFACTS[@]}" | grep -xF -- "$wheel_entry" >/dev/null; rc=$?
  expect "(wheel-drift) ARTIFACTS gates no configuration carrying 'testing'" "FAIL" "$rc"
  ( fixture_failures=0; assert_wheel_feature_selection_is_gated "$wheel_file" >/dev/null 2>&1; exit "$fixture_failures" ); rc=$?
  expect "(wheel-drift) the assertion REJECTS a table that adds 'testing', so the reader is load-bearing" "FAIL" "$rc"

  printf '%s\n' \
    '[tool.maturin]' \
    'all-features = false' \
    'no-default-features = true' \
    'features = [' \
    '  "extension-module",' \
    '  "server", # multi-line array' \
    ']' \
    "manifest-path = '$wheel_manifest'" > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift) a multi-line array with boolean keys derives an entry" "PASS" "$rc"
  same_string "$wheel_entry" "scp-ffi|--no-default-features --features extension-module,server"; rc=$?
  expect "(wheel-drift) that entry spells the booleans and the list the way ARTIFACTS does" "PASS" "$rc"

  printf '%s\n' '[tool.maturin]' 'all-features = true' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift) 'all-features = true' derives an entry" "PASS" "$rc"
  same_string "$wheel_entry" "scp-ffi|--all-features"; rc=$?
  expect "(wheel-drift) that entry is 'scp-ffi|--all-features'" "PASS" "$rc"

  printf '%s\n' '[package]' 'name = "fixture-pkg"' 'version = "0.0.0"' > "$wheel_dir/Cargo.toml"
  printf '%s\n' '[build-system]' 'build-backend = "maturin"' > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift) a file with no [tool.maturin] table derives an entry from the Cargo.toml beside it" "PASS" "$rc"
  same_string "$wheel_entry" "fixture-pkg|"; rc=$?
  expect "(wheel-drift) that entry is the package's default configuration" "PASS" "$rc"

  # A `[tool.maturin]` table that is present and names no feature key. The case
  # above deletes the table, which takes a different branch of this reader.
  printf '%s\n' '[tool.maturin]' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift) a [tool.maturin] table naming no feature key derives an entry" "PASS" "$rc"
  same_string "$wheel_entry" "scp-ffi|"; rc=$?
  expect "(wheel-drift) that entry selects the package's default features" "PASS" "$rc"

  # A manifest carrying no `[package] name`, such as a workspace root. The reader
  # fails rather than derive an entry whose package half is empty.
  printf '%s\n' '[workspace]' 'members = []' > "$wheel_dir/Cargo.toml"
  printf '%s\n' '[build-system]' 'build-backend = "maturin"' > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift) a manifest carrying no [package] name FAILS" "FAIL" "$rc"

  # (wheel-drift, spellings) TOML names one table four ways, and maturin reads the
  # same table however the document spells it, so each spelling below derives the
  # same entry, and none reads as "no features selected".
  local spelling_entry
  printf '%s\n' '[tool."maturin"]' 'features = ["testing"]' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  spelling_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift, spellings) a quoted table header derives an entry" "PASS" "$rc"
  same_string "$spelling_entry" "scp-ffi|--features testing"; rc=$?
  expect "(wheel-drift, spellings) that entry names the feature the quoted table selects" "PASS" "$rc"
  printf '%s\n' 'tool.maturin.features = ["testing"]' "tool.maturin.manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  spelling_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift, spellings) a dotted-key spelling derives an entry" "PASS" "$rc"
  same_string "$spelling_entry" "scp-ffi|--features testing"; rc=$?
  expect "(wheel-drift, spellings) that entry names the feature too, not 'no features'" "PASS" "$rc"
  printf '%s\n' '[tool]' "maturin = { features = [\"testing\"], manifest-path = \"$wheel_manifest\" }" > "$wheel_file"
  spelling_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift, spellings) an inline-table spelling derives an entry" "PASS" "$rc"
  same_string "$spelling_entry" "scp-ffi|--features testing"; rc=$?
  expect "(wheel-drift, spellings) that entry names the feature too, not 'no features'" "PASS" "$rc"
  ( fixture_failures=0; assert_wheel_feature_selection_is_gated "$wheel_file" >/dev/null 2>&1; exit "$fixture_failures" ); rc=$?
  expect "(wheel-drift, spellings) the assertion REJECTS an inline-table wheel selecting 'testing'" "FAIL" "$rc"

  # (wheel-drift, keys) a key outside MATURIN_KEYS fails, whether it passes rustc
  # a cfg, overrides cargo configuration, or is a subtable of [tool.maturin]. The
  # last case carries only whitelisted keys and derives, so the three before it
  # fail on the key and on nothing else.
  printf '%s\n' '[tool.maturin]' 'features = ["extension-module"]' 'rustc-args = ["--cfg", "feature=\"testing\""]' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift, keys) a rustc-args key FAILS" "FAIL" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["extension-module"]' 'config = ["build.rustflags=[]"]' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift, keys) a config key FAILS" "FAIL" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["extension-module"]' "manifest-path = \"$wheel_manifest\"" '[tool.maturin.sub]' 'features = ["testing"]' > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift, keys) a subtable of [tool.maturin] FAILS" "FAIL" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["extension-module"]' "manifest-path = \"$wheel_manifest\"" 'module-name = "m"' 'python-source = "."' 'python-packages = []' 'include = []' 'exclude = []' 'all-features = false' 'no-default-features = false' > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift, keys) every whitelisted key together derives an entry" "PASS" "$rc"
  same_string "$wheel_entry" "scp-ffi|--features extension-module"; rc=$?
  expect "(wheel-drift, keys) that entry is the one the feature keys select" "PASS" "$rc"

  # (wheel-drift, shapes) a value this reader cannot interpret fails. The first
  # four cases also read the reason on stderr, because without its guard each
  # value raises a Python exception that exits non-zero for a reason the reader
  # never states.
  local shape_err
  printf '%s\n' 'tool = 5' > "$wheel_file"
  shape_err="$(maturin_artifact_entry "$wheel_file" 2>&1 >/dev/null)"; rc=$?
  expect "(wheel-drift, shapes) a tool key that is not a table FAILS" "FAIL" "$rc"
  same_string "$shape_err" "$wheel_file: tool is not a table"; rc=$?
  expect "(wheel-drift, shapes) that failure states the tool key is not a table" "PASS" "$rc"
  printf '%s\n' '[tool]' 'maturin = 5' > "$wheel_file"
  shape_err="$(maturin_artifact_entry "$wheel_file" 2>&1 >/dev/null)"; rc=$?
  expect "(wheel-drift, shapes) a tool.maturin key that is not a table FAILS" "FAIL" "$rc"
  same_string "$shape_err" "$wheel_file: [tool.maturin] is not a table"; rc=$?
  expect "(wheel-drift, shapes) that failure states [tool.maturin] is not a table" "PASS" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["testing"]' 'manifest-path = 17' > "$wheel_file"
  shape_err="$(maturin_artifact_entry "$wheel_file" 2>&1 >/dev/null)"; rc=$?
  expect "(wheel-drift, shapes) a manifest-path that is not a TOML string FAILS" "FAIL" "$rc"
  same_string "$shape_err" "$wheel_file: manifest-path is not a TOML string"; rc=$?
  expect "(wheel-drift, shapes) that failure states manifest-path is not a TOML string" "PASS" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["testing"' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  shape_err="$(maturin_artifact_entry "$wheel_file" 2>&1 >/dev/null)"; rc=$?
  expect "(wheel-drift, shapes) a document no TOML parser accepts FAILS" "FAIL" "$rc"
  [[ "$shape_err" == "$wheel_file: cannot read maturin project file $wheel_file: "* ]]; rc=$?
  expect "(wheel-drift, shapes) that failure states the project file cannot be read" "PASS" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["testing", 17]' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift, shapes) a features array holding a non-string FAILS" "FAIL" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["extension-module", ""]' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift, shapes) a features array holding an empty name FAILS" "FAIL" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["extension-module", "vendored-openssl testing"]' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift, shapes) a feature name carrying whitespace FAILS" "FAIL" "$rc"
  # A commented-out key above the live one decides nothing.
  printf '%s\n' \
    '[tool.maturin]' \
    '# features = ["extension-module", "vendored-openssl"]' \
    'features = ["extension-module"]' \
    "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  wheel_entry="$(maturin_artifact_entry "$wheel_file" 2>/dev/null)"; rc=$?
  expect "(wheel-drift) a table whose live features key sits under a commented-out one derives an entry" "PASS" "$rc"
  same_string "$wheel_entry" "scp-ffi|--features extension-module"; rc=$?
  expect "(wheel-drift) that entry comes from the live key" "PASS" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = "testing"' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift) a features value that is not an array FAILS" "FAIL" "$rc"
  printf '%s\n' '[tool.maturin]' 'no-default-features = "yes"' "manifest-path = \"$wheel_manifest\"" > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift) a boolean key whose value is not a TOML boolean FAILS" "FAIL" "$rc"
  printf '%s\n' '[tool.maturin]' 'features = ["extension-module"]' 'manifest-path = "nowhere/Cargo.toml"' > "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift) a manifest-path naming no file FAILS" "FAIL" "$rc"
  rm -f "$wheel_file"
  maturin_artifact_entry "$wheel_file" >/dev/null 2>&1; rc=$?
  expect "(wheel-drift) a missing maturin project file FAILS" "FAIL" "$rc"
  ( fixture_failures=0; assert_wheel_feature_selection_is_gated "$wheel_file" >/dev/null 2>&1; exit "$fixture_failures" ); rc=$?
  expect "(wheel-drift) the assertion REJECTS a maturin project file it cannot read" "FAIL" "$rc"
  rm -rf "$wheel_dir"

  # (wheel-drift, reach) the two places maturin looks for its pyproject.toml,
  # proved on a planted tree instead of on this repository's own files, so that
  # deleting a repository pyproject.toml cannot turn a positive proof into one
  # that reaches nothing.
  local reach_lines reached reach_dir
  reach_dir="$(mktemp -d)"
  mkdir -p "$reach_dir/crates/a-bridge" "$reach_dir/crates/b-bridge" \
           "$reach_dir/crates/no-project" "$reach_dir/bindings/a-binding" \
           "$reach_dir/bindings/no-project"
  : > "$reach_dir/crates/a-bridge/Cargo.toml"
  : > "$reach_dir/crates/a-bridge/pyproject.toml"
  : > "$reach_dir/crates/b-bridge/Cargo.toml"
  : > "$reach_dir/crates/b-bridge/pyproject.toml"
  : > "$reach_dir/crates/no-project/Cargo.toml"
  : > "$reach_dir/bindings/a-binding/pyproject.toml"
  reach_lines="$(printf '%s\n' \
    "            --manifest-path $reach_dir/crates/a-bridge/Cargo.toml" \
    "        run: maturin build --manifest-path=$reach_dir/crates/b-bridge/Cargo.toml" \
    "          working-directory: $reach_dir/bindings/a-binding" \
    "          working-directory: $reach_dir/bindings/no-project" \
    "        run: cargo publish --manifest-path=$reach_dir/crates/no-project/Cargo.toml" \
    'echo not a maturin invocation at all')"
  reached="$(maturin_project_files_named_by_shipping_lines "$reach_lines")"
  printf '%s\n' "$reached" | grep -xF "$reach_dir/crates/a-bridge/pyproject.toml" >/dev/null; rc=$?
  expect "(wheel-drift, reach) the pyproject.toml beside a --manifest-path Cargo.toml is reached" "PASS" "$rc"
  printf '%s\n' "$reached" | grep -xF "$reach_dir/crates/b-bridge/pyproject.toml" >/dev/null; rc=$?
  expect "(wheel-drift, reach) the --manifest-path=<file> spelling reaches it too" "PASS" "$rc"
  printf '%s\n' "$reached" | grep -xF "$reach_dir/bindings/a-binding/pyproject.toml" >/dev/null; rc=$?
  expect "(wheel-drift, reach) the pyproject.toml of a working-directory: is reached" "PASS" "$rc"
  printf '%s\n' "$reached" | sed '/^$/d' | wc -l | tr -d ' ' | grep -xF 3 >/dev/null; rc=$?
  expect "(wheel-drift, reach) a directory with no pyproject.toml and a non-maturin line reach nothing" "PASS" "$rc"
  rm -rf "$reach_dir"

  assert_every_pipeline_reader_consumes_its_input

  assert_every_cargo_tree_resolves_every_target

  assert_print_modes_emit_what_this_gate_holds
  assert_permitted_print_modes_emit_the_lists

  echo ">> fixture: every PERMITTED_FEATURE_REGISTRY row carries a durability-only or real-backend classification and a reason"
  local registry_first_row
  registry_first_row="${PERMITTED_FEATURE_REGISTRY%%$'\n'*}"
  registry_classification_offenders "$PERMITTED_FEATURE_REGISTRY" >/dev/null; rc=$?
  expect "(registry) this gate's registry is ACCEPTED" "PASS" "$rc"
  registry_classification_offenders \
    "$(printf '%s\n%s' "$PERMITTED_FEATURE_REGISTRY" $'scp-platform/testing\tnullifier\tx')" >/dev/null; rc=$?
  expect "(registry) a row classified nullifier is REJECTED" "FAIL" "$rc"
  registry_classification_offenders \
    "$(printf '%s\n%s' "$PERMITTED_FEATURE_REGISTRY" 'scp-platform/testing')" >/dev/null; rc=$?
  expect "(registry) a row with no classification is REJECTED" "FAIL" "$rc"
  registry_classification_offenders \
    "$(printf '%s\n%s' "$PERMITTED_FEATURE_REGISTRY" $'scp-x/y\tdurable\tx')" >/dev/null; rc=$?
  expect "(registry) an unknown classification is REJECTED" "FAIL" "$rc"
  registry_classification_offenders \
    "$(printf '%s\n%s' "$PERMITTED_FEATURE_REGISTRY" $'scp-x/y\treal-backend\t')" >/dev/null; rc=$?
  expect "(registry) a row with an empty reason is REJECTED" "FAIL" "$rc"
  registry_classification_offenders \
    "$(printf '%s\n%s' "$PERMITTED_FEATURE_REGISTRY" "$registry_first_row")" >/dev/null; rc=$?
  expect "(registry) a duplicated row is REJECTED" "FAIL" "$rc"
  # The registry's first column, computed without the `cut -f1` derivation, so a
  # derivation that keeps one line per row but reads the wrong field (`cut -f2`)
  # fails the comparison instead of matching a line count it always matches.
  local registry_names="" registry_row
  while IFS= read -r registry_row; do
    registry_names+="${registry_row%%$'\t'*}"$'\n'
  done <<< "$PERMITTED_FEATURE_REGISTRY"
  registry_names="${registry_names%$'\n'}"
  same_string "$PERMITTED_ALLOWLIST" "$registry_names"; rc=$?
  expect "(registry) the derived allowlist has one line per registry row" "PASS" "$rc"
  same_string "$(printf '%s\n' "$PERMITTED_FEATURE_REGISTRY" | cut -f2)" "$registry_names"; rc=$?
  expect "(registry) an allowlist derived from the second column is REJECTED" "FAIL" "$rc"

  echo ">> fixture: an scp-runtime* gating feature missing from NULLIFIER_CONTROL_FEATURES is REJECTED"
  runtime_gating_features_unlisted \
    '{"packages":[{"name":"scp-runtime-x","features":{"testing":[]}}]}' >/dev/null; rc=$?
  expect "(runtime-gating) scp-runtime-x/testing, which the list does not name, is REJECTED" "FAIL" "$rc"
  runtime_gating_features_unlisted \
    '{"packages":[{"name":"scp-runtime-core","features":{"testing":[],"default":[]}},{"name":"scp-other","features":{"testing":[]}}]}' >/dev/null; rc=$?
  expect "(runtime-gating) a listed scp-runtime-core/testing and a non-runtime package are ACCEPTED" "PASS" "$rc"
  runtime_gating_features_unlisted 'not json' >/dev/null 2>&1; rc=$?
  expect "(runtime-gating) unparseable metadata is REJECTED" "FAIL" "$rc"
  # The real workspace metadata, which is larger than one argv string may be on
  # Linux, must reach the helper and pass.
  local real_meta
  if real_meta="$(cargo metadata --no-deps --format-version 1 2>/dev/null)"; then
    runtime_gating_features_unlisted "$real_meta" >/dev/null; rc=$?
  else
    rc=1
  fi
  expect "(runtime-gating) this workspace's real cargo metadata is read and ACCEPTED" "PASS" "$rc"

  echo ">> fixture: the crate dimension (local-path provenance, closed PERMITTED_CRATES)"
  run_crate_dimension_fixtures
  assert_permitted_crates_have_no_nullifier_crate "$PERMITTED_CRATES"

  # (excl) A per-artifact exclusion rejects the excluded feature for its own
  #     package only, and every exclusion row names a feature the allowlist
  #     admits (a row the allowlist already rejects would add nothing).
  local exclusion_rows
  exclusion_rows="$(printf '%s\n' "${ARTIFACT_EXCLUDED_FEATURES[@]}")"
  artifact_excluded_offenders "scp-relay" \
    "$(printf 'scp-transport/startup\nscp-transport/webpush')" "$exclusion_rows" >/dev/null; rc=$?
  expect "(excl) scp-relay resolving scp-transport/webpush is REJECTED" "FAIL" "$rc"
  artifact_excluded_offenders "scp-relay" \
    "$(printf 'scp-transport/startup\nscp-transport/push-store')" "$exclusion_rows" >/dev/null; rc=$?
  expect "(excl) scp-relay without scp-transport/webpush is ACCEPTED" "PASS" "$rc"
  artifact_excluded_offenders "scp-node" \
    "$(printf 'scp-transport/startup\nscp-transport/webpush')" "$exclusion_rows" >/dev/null; rc=$?
  expect "(excl) scp-node resolving scp-transport/webpush is ACCEPTED" "PASS" "$rc"
  local row
  for row in "${ARTIFACT_EXCLUDED_FEATURES[@]}"; do
    printf '%s\n' "$PERMITTED_ALLOWLIST" | grep -xF -- "${row#*|}" >/dev/null; rc=$?
    expect "(excl) the allowlist admits ${row#*|}, which '$row' excludes" "PASS" "$rc"
  done

  assert_shipping_invocations_are_gated

  assert_wheel_feature_selection_is_gated "${MATURIN_PROJECT_FILES[@]}"

  assert_maturin_project_files_are_complete

  echo "-------------------------------------------------------------------------------"
  if [[ "$fixture_failures" -eq 0 ]]; then
    echo "FIXTURE HARNESS: all behavioral proofs passed."
    return 0
  fi
  echo "FIXTURE HARNESS: $fixture_failures behavioral proof(s) failed."
  return 1
}

# ---------------------------------------------------------------------------
main() {
  # The print modes write this gate's own declarations and exit without
  # running a check: `--print-artifacts` writes the ARTIFACTS array as bash holds
  # it, `--print-wheel-entries` writes the configuration each
  # MATURIN_PROJECT_FILES file makes maturin build, beside the file it read, and
  # `--print-shipping-entries` writes the configuration each shipping `cargo
  # build` or `cargo run` line compiles (shipping_build_entries). A
  # caller compares the whole output against the entries it expects, so neither
  # mode writes a fixture line. An empty array, or a project file the reader
  # cannot read, exits non-zero. `assert_print_modes_emit_what_this_gate_holds`
  # proves each property.
  case "${1:-}" in
    --print-artifacts)
      if [[ ${#ARTIFACTS[@]} -eq 0 ]]; then
        echo "--print-artifacts: ARTIFACTS is empty" >&2
        exit 1
      fi
      printf '%s\n' "${ARTIFACTS[@]}"
      exit 0
      ;;
    --print-shipping-entries)
      local file entries
      for file in "${SHIPPING_FILES[@]}"; do
        [[ -f "$file" ]] || { echo "--print-shipping-entries: shipping file '$file' does not exist" >&2; exit 1; }
      done
      local cmds
      cmds="$(shipping_commands "${SHIPPING_FILES[@]}")" || { echo "--print-shipping-entries: the shipping-command reader failed" >&2; exit 1; }
      entries="$(shipping_build_entries "$cmds" \
        "$(printf '%s\n' "$DECLARED_NON_SHIPPING_PACKAGE_LINES" "$DECLARED_SHIPPING_FEATURE_FLAG_LINES" "$DECLARED_UNREAD_COMMANDS")")"
      [[ -n "$entries" ]] || { echo "--print-shipping-entries: no shipping line builds a package" >&2; exit 1; }
      printf '%s\n' "$entries"
      exit 0
      ;;
    --print-permitted-features | --print-permitted-crates)
      local permitted="$PERMITTED_ALLOWLIST"
      [[ $1 == --print-permitted-crates ]] && permitted="$PERMITTED_CRATES"
      if ! resolution_is_nonempty "$permitted"; then
        echo "$1: the list is empty" >&2
        exit 1
      fi
      printf '%s\n' "$permitted"
      exit 0
      ;;
    --print-wheel-entries)
      if [[ ${#MATURIN_PROJECT_FILES[@]} -eq 0 ]]; then
        echo "--print-wheel-entries: MATURIN_PROJECT_FILES is empty" >&2
        exit 1
      fi
      local project_file wheel_entry lines=""
      for project_file in "${MATURIN_PROJECT_FILES[@]}"; do
        wheel_entry="$(maturin_artifact_entry "$project_file")" || exit 1
        lines+="$project_file"$'\t'"$wheel_entry"$'\n'
      done
      printf '%s' "$lines"
      exit 0
      ;;
  esac

  # The gate runs beside the fixture harness, each about 45 s of one processor. Its report
  # waits for the harness, because a broken gate must fail loud before it can pass a real
  # (possibly regressed) tree. `if` keeps the harness's rule that no command's status ends
  # the gate early.
  local gate_log="" gate_pid="" gate_rc
  if [[ "${1:-}" != "--self-test" ]]; then
    gate_log="$(mktemp)"
    (if run_gate; then exit 0; else exit 1; fi) >"$gate_log" 2>&1 &
    gate_pid=$!
  fi
  if ! run_fixtures; then
    if [[ -n "$gate_pid" ]]; then
      wait "$gate_pid" || true
      rm -f "$gate_log"
    fi
    exit 1
  fi

  if [[ "${1:-}" == "--self-test" ]]; then
    echo "--self-test: skipping real workspace gate."
    exit 0
  fi

  echo
  gate_rc=0
  wait "$gate_pid" || gate_rc=$?
  cat "$gate_log"
  rm -f "$gate_log"
  if [[ "$gate_rc" -eq 0 ]]; then
    echo
    echo "G1 PASSED: every shipped artifact's SCP-crate feature set ⊆ this permitted-production allowlist (durability-only + real-backend, zero nullifier exceptions)."
    echo "G1 PASSED: the local-path crate set of every ARTIFACTS entry and of every package a shipping file builds ⊆ PERMITTED_CRATES, and every entry there is reached."
    echo "G1 PASSED: no ARTIFACTS entry resolves a feature ARTIFACT_EXCLUDED_FEATURES excludes for its package."
    exit 0
  fi
  echo
  echo "G1 FAILED: a shipped artifact resolves a non-allowlisted (nullifier/test-harness)"
  echo "feature. Fix the dependency edge — do NOT add the feature to the allowlist."
  echo "Or a shipped artifact reaches a local-path crate PERMITTED_CRATES does not name,"
  echo "or that list names a crate no artifact reaches. Or a shipped artifact resolves"
  echo "a feature ARTIFACT_EXCLUDED_FEATURES excludes for its package. The FAIL lines"
  echo "above say which."
  exit 1
}

main "$@"
