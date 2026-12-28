# CI Workflows

Overview of all GitHub Actions workflows in this repository.

## Workflow Map

GitHub Actions runs a file under `.github/workflows/` whose extension is `.yml`
or `.yaml`. Ten files here end in `.disabled` instead, so GitHub reads none of
them. The first table lists thirteen workflows that run; the second lists the
ten that do not, because a reader who meets one of those names in a comment or a
runbook otherwise cannot tell that its triggers never fire.

### Workflows GitHub runs

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| [`ci.yml`](ci.yml) | Pushes to `main`, PRs to `main`, merge-queue entries | Lint, build, and test the Rust workspace. Its `ci` job aggregates every other job in the file, and the Default ruleset requires that one status check. On a change to prose alone it skips once every job that reads prose has succeeded, and GitHub counts the skip as a pass. Job `changes` publishes one output per lane and a `code` output that is false on a pull request changing only prose (`.docs/**`, `.claude/**`, a root-level `*.md`, `docs/guides/**/*.md`), so the jobs that output guards skip on such a pull request. Job docs-checks runs every check a prose file can turn red, on every pull request, the self-test's `--group docs` among them, and ci-workflow-selftest runs the rest (`--group rest`) under `code` |
| [`docs.yml`](docs.yml) | Release tags (`scp-core@*`), pushes to `main`, PRs to `main`, merge-queue entries. Its `changes` job then skips every doc job unless the diff touches `crates/`, `bindings/`, `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` or `.cargo/` | Generate and publish SDK API reference docs |
| [`cache-warm.yml`](cache-warm.yml) | Pushes to `main`, manual dispatch | Write every cache entry that `ci.yml` jobs restore, apart from the bridge artifacts and the Docker layer cache |
| [`cache-prune.yml`](cache-prune.yml) | After each `cache-warm.yml` run on `main`, manual dispatch | Delete the cache entries on `main` that a newer entry replaced, so the current ones stay under GitHub's 10 GB cap |
| [`retry-hung-jobs.yml`](retry-hung-jobs.yml) | After each `ci.yml`, `docs.yml` and `codeql.yml` run of a pull request or of `main` that did not succeed, and after each `ci.yml` run of the merge queue | Run the failed jobs again, once, when each of them hit its time limit or lost its machine. Record each such second run in the issue "CI jobs that hung and ran again", and open an issue for a job whose time limit two such runs of 30 days reached |
| [`codeql.yml`](codeql.yml) | Pushes to `main`, PRs to `main` that change more than prose, Sundays at 00:00 UTC | CodeQL analysis of the JavaScript/TypeScript, Python and Rust sources |
| [`build-matrix.yml`](build-matrix.yml) | Release tags (`scp-*@*`), called by `release.yml` | Build platform-specific release artifacts for all SDKs |
| [`release.yml`](release.yml) | Manual dispatch | 7-step release pipeline: conformance, compiler parity, changelog, build, sign, publish |
| [`toolchain-parity.yml`](toolchain-parity.yml) | Called by `release.yml`, PRs touching `rust-toolchain.toml`, `.github/ci-nightly/`, `.config/nextest.toml` or the comparison itself, manual dispatch | Run every `rust-test` shard on the shipping compiler and on the CI nightly, and fail unless each test has the same outcome on both |
| [`daily-builds.yml`](daily-builds.yml) | Daily at 06:41 UTC, manual dispatch | Compile on `main` what no pull request compiles the way a release does, on a Mac the macOS and iOS libraries and the macOS Python wheel, and the browser package at release optimization, and run the package's suite on a wasm optimized the same way. Open an issue when one fails or reaches its time limit |
| [`fuzz.yml`](fuzz.yml) | Daily at 03:00 UTC, Saturdays at 00:00 UTC, manual dispatch | Run the cargo-fuzz targets in `fuzz/` on the nightly `fuzz/rust-toolchain.toml` names |
| [`compile-timings.yml`](compile-timings.yml) | Manual dispatch | Time `cargo build` of the workspace test target or of one shard and upload the timing reports |
| [`issue-prd-validate.yml`](issue-prd-validate.yml) | Issues opened or edited | Validate a story issue against `.docs/standards/prd.md` |

### Workflows a `.disabled` suffix stops GitHub from reading

Each row names the file as it sits in the tree and the trigger the file declares.
GitHub Actions ignores every one of them, so none of those triggers fires.

| File | Trigger it declares | Purpose |
|------|---------------------|---------|
| `ci-fix.yml.disabled` | After the `CI` workflow completes | Auto-fix CI failures (formatting, etc.) |
| `pr-review.yml.disabled` | PRs touching `crates/`, `bindings/`, `tests/`, `scripts/`, `.docs/` or `Cargo.*` | Automated PR review |
| `pr-story-review.yml.disabled` | PRs opened, synchronized, marked ready, or labeled | Review a pull request against the PRD story it claims |
| `prd-validate.yml.disabled` | PRs touching `.docs/prds/`, `.docs/specs/`, `.docs/adrs/` or `.docs/standards/prd.md` | Validate PRD stories |
| `spec-drift.yml.disabled` | PRs touching `crates/`, `bindings/`, `tests/`, `scripts/`, `.docs/` or `Cargo.*` | Detect drift between specs and implementation |
| `sdk-coverage-verify.yml.disabled` | PRs touching `bindings/` or `.docs/standards/sdk-capability-matrix.json` | Verify the SDK capability matrix against the bindings |
| `artifact-review.yml.disabled` | Daily at 08:00 UTC, manual dispatch | Health review of project artifacts |
| `issue-triage.yml.disabled` | New issues opened | Auto-triage and label new issues |
| `issue-dedup.yml.disabled` | New issues opened | Detect duplicate issues |
| `claude.yml.disabled` | Issue comments, PR review comments, issues opened or assigned | Claude Code integration for automated responses |

## SDK Documentation Generation

**Story:** SCP-139 | **Source:** `.docs/scaffold/shared.md` "SDK Documentation Requirements", `.docs/specs/21-documentation.md` &sect;21.10

API reference docs are generated for all 5 language SDKs. Most generators run from source alone in `docs.yml`. Swift DocC is the exception -- it requires a compiled binary and runs in `build-matrix.yml` instead.

### Where each language's docs are generated

| Language | Generator | Workflow | Job | Artifact | Runner |
|----------|-----------|----------|-----|----------|--------|
| Rust | rustdoc | `docs.yml` | `rust-docs` | `docs-rust` | `ubuntu-latest` |
| Python | Sphinx (autodoc + napoleon) | `docs.yml` | `python-docs` | `docs-python` | `ubuntu-latest` |
| TypeScript | typedoc | `docs.yml` | `typescript-docs` | `docs-typescript` | `ubuntu-latest` |
| Swift | DocC | `build-matrix.yml` | `swift-xcframework` | `docs-swift` | `macos-26` |
| Kotlin | Dokka | `docs.yml` | `kotlin-docs` | `docs-kotlin` | `ubuntu-latest` |

### Why Swift DocC lives in build-matrix.yml

DocC generates documentation from a resolved Swift package. The `SCP` package depends on `ScpFFI`, a binary target backed by `ScpFFI.xcframework`. That XCFramework is built by cross-compiling Rust for all Apple targets (macOS, iOS, iOS Simulator) -- it is not checked into the repo.

The `swift-xcframework` job in `build-matrix.yml` already performs this full cross-compilation. DocC runs as a post-step after the XCFramework is built, when SPM can resolve successfully. Running DocC standalone in `docs.yml` would require duplicating the entire Rust cross-compilation pipeline.

The `swift-xcframework` job uploads the DocC output as the `docs-swift` artifact, one `swift-docs.tar.gz` archive, because DocC writes file names containing `:`, which upload-artifact refuses. Spec 21 §21.10.7 has the documentation site collect it with the other languages' docs. Nothing consumes that artifact today: the `publish-docs` job in `docs.yml` downloads `docs-*` from its own run only, and `build-matrix.yml` is a different run, so the published site carries no Swift docs.

### Runner pinning

The `swift-xcframework` job and (formerly) the `swift-docs` job are pinned to `macos-26`, because `Package.swift` declares `swift-tools-version: 6.2`, which needs Swift 6.2 or later, and the macOS 26 image ships it. A pin keeps the job on such an image whatever `macos-latest` later points to.

### Publishing

The `publish-docs` job in `docs.yml` runs only on release tags (`scp-core@*`). It:

1. Downloads all `docs-*` artifacts from the workflow run
2. Generates an index page linking to each language's docs
3. Deploys to GitHub Pages

It publishes no Swift docs: `docs-swift` is uploaded by a `build-matrix.yml` run, and `actions/download-artifact` without a `run-id` reads only the current run's artifacts.

### Local generation

Most doc generators can be run locally:

```bash
# Rust. Job `rust-doc` in ci.yml runs this command, and a merge waits on it.
# Four intra-doc links in crates/scp-node name items that exist only under the
# features it lists, so a run omitting the list exits 101 over those four. The
# two `cloud-blobs` features compile the PostgreSQL and S3 blob backends in
# crates/scp-transport, whose intra-doc links rustdoc reads under no other feature.
cargo doc --workspace --no-deps --document-private-items \
  --features scp-runtime-core/context-store,scp-ffi-uniffi/testing,scp-ffi/testing,scp-ffi-napi/testing,scp-core/testing,scp-runtime/testing,scp-runtime/saga-witness-test-mint,scp-ffi/outlet-capability-test-grant,scp-ffi-napi/outlet-capability-test-grant,scp-ffi-uniffi/outlet-capability-test-grant,scp-node/cloud-blobs,scp-relay/cloud-blobs

# Python (requires sphinx, furo, sphinx-autodoc-typehints)
cd bindings/python && sphinx-build -b html docs docs/_build/html

# TypeScript (requires typedoc, typescript)
cd bindings/typescript && npx typedoc

# Swift (requires ScpFFI.xcframework to be present)
cd bindings/swift && swift package --allow-writing-to-directory docs generate-documentation --target SCP --output-path docs

# Kotlin (requires Gradle project)
cd bindings/kotlin && ./gradlew dokkaGeneratePublicationHtml
```

For Swift, you must first build the XCFramework (see `bindings/swift/build-xcframework.sh`) or download it from a CI artifact.

## Build Matrix

**Story:** SCP-136 | **Source:** `.docs/scaffold/shared.md` "Build matrix"

The `build-matrix.yml` workflow builds release artifacts for all SDK targets:

| Job | What it builds | Platforms |
|-----|---------------|-----------|
| `rust-build` | The `default-members` crates in release mode; on Windows also the npm addon and uniffi DLLs (`rust-x86_64-pc-windows-msvc`) that `release.yml` signs | Linux (x86_64, aarch64), macOS (x86_64, aarch64), Windows (x86_64) |
| `rust` | Builds nothing it uploads: runs the release-profile workspace tests | Linux (x86_64, aarch64), macOS (x86_64, aarch64), Windows (x86_64) |
| `python-wheels` | maturin-built wheels, one per CPython minor 3.10-3.13 | macOS universal2 (one wheel for x86_64 and aarch64), Windows (x86_64) |
| `python-wheels-linux` | The same wheels, built in the pypa manylinux_2_28 image pinned by digest | Linux (x86_64, aarch64) |
| `python-sdist` | Source distribution | Platform-independent |
| `typescript-napi` | napi-rs native addon | Linux (x86_64, aarch64), macOS (x86_64, aarch64), Windows (x86_64) |
| `swift-xcframework` | XCFramework + DocC docs + Swift sources (`swift-sources`), which `release.yml` commits to `limn-works/scp-swift` | macOS universal2, iOS arm64, iOS Simulator |
| `kotlin-aar` | AAR with bundled `.so` | Android (arm64, armv7, x86_64, x86) |
| `cbindgen` | C ABI shared library, plus the static archive on macOS only | Linux, macOS, Windows (same as Rust) |
| `aggregate` | Combined release bundle | All of the above |

Every job that uploads a client library (`rust-build` on Windows, `python-wheels`, `python-wheels-linux`, `typescript-napi`, `swift-xcframework`, `kotlin-aar`, `cbindgen`) uploads it through `.github/actions/upload-client-artifact`. That action runs `scripts/assert-no-dynamic-libcrypto.sh` on exactly the files it then uploads, opening each wheel, AAR and JAR, and fails unless every library's dependencies are on its platform's list and it neither imports nor exports an OpenSSL symbol. Check `client-upload` of `scripts/tests/ci-gate/ci_gate_selftest.py` reads `build-matrix.yml` and `release.yml`. It fails a direct `actions/upload-artifact` step unless every path is a literal file outside `target/` ending in `.tar.gz` (a glob only in the stem before it), or the step re-uploads only artifacts the action checked, as the signing jobs of `release.yml` do. It fails a package-less `cargo build` that precedes a client-library upload in its job, because that build writes the bridge libraries without `vendored-openssl`. It also fails a job that uses `${{ matrix.target }}` without a literal matrix. `release.yml` job `package-swift` uploads the XCFramework zip through the action. `.docs/standards/sdk-common.md` §OpenSSL in Prebuilt Client Artifacts states the rule.

The `cbindgen` job uploads `libscp_ffi_uniffi.a` for the two macOS targets only. On Linux and Windows the archive would carry the OpenSSL it embeds as global symbols, which collide with a linking program's own OpenSSL, and no document names a static C ABI archive for those platforms, so those legs upload the shared library alone.

On a pull request that changes Rust or `bindings/python/`, `ci.yml` job `python-wheel-build` builds a debug wheel for CPython 3.10 and 3.12 on Linux x86_64 from the same `[tool.maturin]` table, installs it, imports every `scp_sdk` module, and fails when the extension links libcrypto or libssl dynamically.

## Release Pipeline

**Source:** `.docs/scaffold/shared.md` "Release Pipeline"

The `release.yml` workflow enforces an 8-step checklist:

1. Conformance tests pass (100% -- hard gate)
2. Changelog updated with version bump
3. Version tags created (`scp-core@{version}`, per-SDK tags)
4. Build all artifacts via `build-matrix.yml` (workflow_call)
5. Sign artifacts per platform requirements
6. Publish to registries (crates.io, PyPI, npm, Maven Central)
7. GitHub Release with binary attachments
8. Swift package published to `limn-works/scp-swift`: job `publish-spm` runs `scripts/publish-swift-package.sh`, which regenerates that repository and pushes a SemVer tag. The push needs the `SWIFT_MIRROR_TOKEN` secret, with `contents:write` on `limn-works/scp-swift`
