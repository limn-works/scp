# Shared Scaffold

> Source of truth: .docs/specs/, .docs/sketch.md, .docs/adrs/. This file is downstream of those documents.

Build blueprint for the SCP monorepo: crate organization, FFI strategy, cross-language naming, versioning, conformance testing, and documentation requirements. See `.docs/standards/sdk-common.md` for cross-language coding standards (error hierarchy, async patterns, resource lifecycle, CI gates).

## Monorepo Topology

```
crates/
  scp-core/           # Protocol engine
  scp-transport/      # Transport abstraction + native relay + adapters
  scp-platform/       # Platform adapters (key custody, attestation, push, storage)
  scp-mcp/            # MCP adapter (JSON-RPC server/client)
  scp-ffi/
    src/              # Python FFI bridge (PyO3 + maturin); the `scp-ffi` crate root
    uniffi/           # Swift + Kotlin FFI bridge (UniFFI UDL)
    napi/             # Node/Bun TypeScript FFI (napi-rs)
bindings/
  python/             # scp-python (PyPI) — scp_sdk package
  typescript/         # @limn-works/scp-ts (npm, Bun/Node native napi) + @limn-works/scp-ts-wasm (browser/edge, in-tab SCP client over scp-client-wasm, keys on-device, ADR-057)
  swift/              # SCP (Swift Package Manager)
  kotlin/             # works.limn:scp-kt (Maven Central)
```

## Crate Responsibilities

| Crate | Role | Key dependencies |
|-------|------|------------------|
| `scp-core` | All protocol logic: MLS wrapper, identity, envelope, context lifecycle, UCAN, event log, sender keys | openmls, p256, hpke-rs, sha2, hkdf, aes-gcm, serde, thiserror |
| `scp-transport` | Transport trait + adapters. Native relay server/client. Multi-transport routing | tokio, tokio-tungstenite, futures |
| `scp-platform` | Platform abstraction traits + in-memory testing adapters | p256, rand |
| `scp-mcp` | MCP JSON-RPC server/client for tool exposition | serde_json, tokio, axum |
| `crates/scp-ffi/*` | Language-specific FFI bridges. Thin translation layers only — zero protocol logic | pyo3, uniffi, napi-rs |

## FFI Bridge Strategy

Three bridges serve four languages:

| Bridge | Crate | Target languages | Mechanism |
|--------|-------|------------------|-----------|
| **PyO3** | `crates/scp-ffi` (sources in `crates/scp-ffi/src`) | Python | Direct Rust-Python interop via `#[pyfunction]`/`#[pyclass]` |
| **UniFFI** | `crates/scp-ffi/uniffi` | Swift, Kotlin | Single UDL definition generates Swift + Kotlin bindings |
| **napi-rs** | `crates/scp-ffi/napi` | TypeScript (Bun/Node) | Native addon for server-side JS runtimes |

Browser/edge clients run the protocol **in-tab** over the wasm-bindgen surface `scp-client-wasm` (a participant-subset engine, distinct from the three FFI bridges above), with keys on-device and the server untrusted (ADR-057, which amends ADR-055's browser-deployment conclusion; ADR-055's removal of the WASM **bridge** stands).

Every FFI bridge crate:
- Depends on `scp-core`, `scp-transport`, `scp-platform`
- Contains zero protocol logic — only type translation and runtime bridging
- Exposes the same logical API surface (see sketch.md)

## Cross-Language Naming

### Naming table

All SDKs use language-idiomatic casing for the same logical identifiers.

| Concept | Rust | Python | TypeScript | Swift | Kotlin | Go | C# | Java |
|---------|------|--------|------------|-------|--------|-----|-----|------|
| Identity type | `Identity` | `Identity` | `Identity` | `Identity` | `Identity` | `Identity` | `Identity` | `Identity` |
| Context type | `ContextHandle` | `Context` | `Context` | `Context` | `Context` | `Context` | `Context` | `Context` |
| Create identity | `Supervisor::dispatch_identity_create` | `scp.identity_create()` | `scp.identityCreate()` | `scp.identityCreate()` | `scp.identityCreate()` | `scp.IdentityCreate()` | `scp.IdentityCreateAsync()` | `scp.identityCreate()` |
| Load a held identity | `Supervisor::dispatch_identity_load` | `scp.identity_load()` | `scp.identityLoad()` | `scp.identityLoad()` | `scp.identityLoad()` | `scp.IdentityLoad()` | `scp.IdentityLoadAsync()` | `scp.identityLoad()` |
| One identity's handle | `IdentityHandle` | `Identity` | `Identity` | `Identity` | `Identity` | `Identity` | `Identity` | `Identity` |
| Identity-creation config | `IdentityConfig` | `IdentityConfig` | `IdentityConfig` | `IdentityConfig` | `IdentityConfig` | `IdentityConfig` | `IdentityConfig` | `IdentityConfig` |
| Create context | `ContextManager::create` | `Context.create()` | `Context.create()` | `Context.create()` | `Context.create()` | `NewContext()` | `Context.CreateAsync()` | `Context.create()` |
| Send message | `ctx.send_message()` | `ctx.send()` | `ctx.send()` | `ctx.send()` | `ctx.send()` | `ctx.Send()` | `ctx.SendAsync()` | `ctx.send()` |
| Invoke tool | `ctx.invoke_tool()` | `ctx.invoke_tool()` | `ctx.invokeTool()` | `ctx.invokeTool()` | `ctx.invokeTool()` | `ctx.InvokeTool()` | `ctx.InvokeToolAsync()` | `ctx.invokeTool()` |
| Receive messages | `ctx.receive()` | `ctx.receive()` | `ctx.receive()` | `ctx.messages` | `ctx.receiveFlow()` | `ctx.Receive()` | `ctx.ReceiveAsync()` | `ctx.receive()` |
| Leave context | `ctx.leave()` | `ctx.leave()` | `ctx.leave()` | `ctx.leave()` | `ctx.leave()` | `ctx.Leave()` | `ctx.LeaveAsync()` | `ctx.leave()` |
| Close context | `ctx.close()` | `ctx.close()` | `ctx.close()` | `ctx.close()` | `ctx.close()` | `ctx.Close()` | `ctx.CloseAsync()` | `ctx.close()` |
| UCAN validate | `ucan::validate` | `validate()` | `validate()` | `validateUcanToken()` | `ucanValidate()` | `UcanValidate()` | `UcanValidateAsync()` | `ucanValidate()` |
| UCAN mint | `ucan::mint` | `mint()` | `mint()` | `mintUcanToken()` | `ucanMint()` | `UcanMint()` | `UcanMintAsync()` | `ucanMint()` |
| UCAN revoke | `ucan::revoke` | `revoke()` | `revoke()` | `revokeUcanToken()` | `ucanRevoke()` | `UcanRevoke()` | `UcanRevokeAsync()` | `ucanRevoke()` |
| Error base | `ScpError` | `ScpError` | `ScpError` | `ScpError` | `ScpException` | `ScpError` | `ScpException` | `ScpException` |
| Package name | `scp-core` | `scp-python` | `@limn-works/scp-ts` | `SCP` | `works.limn:scp-kt` | `scp-go` | `Limn.Scp` | `works.limn:scp-java` |
| Resolve identity | `Supervisor::dispatch_identity_resolve` | `scp.identity_resolve()` | `scp.identityResolve()` | `scp.identityResolve()` | `scp.identityResolve()` | `scp.IdentityResolve()` | `scp.IdentityResolveAsync()` | `scp.identityResolve()` |
| Publish service record | `IdentityHandle::publish_service_record` | `identity.publish_service_record()` | `identity.publishServiceRecord()` | `identity.publishServiceRecord()` | `identity.publishServiceRecord()` | `identity.PublishServiceRecord()` | `identity.PublishServiceRecordAsync()` | `identity.publishServiceRecord()` |
| Read a node's declared policy | `Supervisor::dispatch_identity_read_policy` | `scp.identity_read_policy()` | `scp.identityReadPolicy()` | `scp.identityReadPolicy()` | `scp.identityReadPolicy()` | `scp.IdentityReadPolicy()` | `scp.IdentityReadPolicyAsync()` | `scp.identityReadPolicy()` |
| Read the fallback set | `Supervisor::dispatch_identity_fallback_set` | `scp.identity_fallback_set()` | `scp.identityFallbackSet()` | `scp.identityFallbackSet()` | `scp.identityFallbackSet()` | `scp.IdentityFallbackSet()` | `scp.IdentityFallbackSetAsync()` | `scp.identityFallbackSet()` |
| Read the accepted node list | `Supervisor::dispatch_identity_node_list` | `scp.identity_node_list()` | `scp.identityNodeList()` | `scp.identityNodeList()` | `scp.identityNodeList()` | `scp.IdentityNodeList()` | `scp.IdentityNodeListAsync()` | `scp.identityNodeList()` |
| Accepted node list type | `AcceptedNodeList` | `AcceptedNodeList` | `AcceptedNodeList` | `AcceptedNodeList` | `AcceptedNodeList` | `AcceptedNodeList` | `AcceptedNodeList` | `AcceptedNodeList` |
| Accepted list's sequence | `list.node_list_sequence()` | `list.node_list_sequence` | `list.nodeListSequence` | `list.nodeListSequence` | `list.nodeListSequence` | `list.NodeListSequence()` | `list.NodeListSequence` | `list.nodeListSequence()` |
| Canonical node URL | `NodeUrl` | `NodeUrl` | `NodeUrl` | `NodeUrl` | `NodeUrl` | `NodeUrl` | `NodeUrl` | `NodeUrl` |
| A context's node address | `NodeAddress` | `NodeAddress` | `NodeAddress` | `NodeAddress` | `NodeAddress` | `NodeAddress` | `NodeAddress` | `NodeAddress` |
| Witness choice (name-bound) | `WitnessChoice::CommunityDefault` | `WitnessChoice.CommunityDefault` | `WitnessChoice.CommunityDefault` | `WitnessChoice.CommunityDefault` | `WitnessChoice.CommunityDefault` | `WitnessChoice.CommunityDefault` | `WitnessChoice.CommunityDefault` | `WitnessChoice.CommunityDefault` |
| Run one self-observation pass | `IdentityHandle::observe_self` | `identity.observe_self()` | `identity.observeSelf()` | `identity.observeSelf()` | `identity.observeSelf()` | `identity.ObserveSelf()` | `identity.ObserveSelfAsync()` | `identity.observeSelf()` |
| Rotate the active key | `IdentityHandle::rotate_active` | `identity.rotate_active()` | `identity.rotateActive()` | `identity.rotateActive()` | `identity.rotateActive()` | `identity.RotateActive()` | `identity.RotateActiveAsync()` | `identity.rotateActive()` |
| Name the witness set | `IdentityHandle::set_witnesses` | `identity.set_witnesses()` | `identity.setWitnesses()` | `identity.setWitnesses()` | `identity.setWitnesses()` | `identity.SetWitnesses()` | `identity.SetWitnessesAsync()` | `identity.setWitnesses()` |
| List a host key | `IdentityHandle::add_host_key` | `identity.add_host_key()` | `identity.addHostKey()` | `identity.addHostKey()` | `identity.addHostKey()` | `identity.AddHostKey()` | `identity.AddHostKeyAsync()` | `identity.addHostKey()` |
| Rotate a host key | `IdentityHandle::rotate_host_key` | `identity.rotate_host_key()` | `identity.rotateHostKey()` | `identity.rotateHostKey()` | `identity.rotateHostKey()` | `identity.RotateHostKey()` | `identity.RotateHostKeyAsync()` | `identity.rotateHostKey()` |
| Retire a host key | `IdentityHandle::retire_host_key` | `identity.retire_host_key()` | `identity.retireHostKey()` | `identity.retireHostKey()` | `identity.retireHostKey()` | `identity.RetireHostKey()` | `identity.RetireHostKeyAsync()` | `identity.retireHostKey()` |
| Begin a recovery | `Recovery::begin` | `recovery.begin()` | `recovery.begin()` | `recovery.begin()` | `recovery.begin()` | `recovery.Begin()` | `recovery.BeginAsync()` | `recovery.begin()` |
| Co-sign a pending event | `IdentityHandle::cosign` | `identity.cosign()` | `identity.cosign()` | `identity.cosign()` | `identity.cosign()` | `identity.Cosign()` | `identity.CosignAsync()` | `identity.cosign()` |
| Abandon a pending event | `IdentityHandle::abandon_pending` | `identity.abandon_pending()` | `identity.abandonPending()` | `identity.abandonPending()` | `identity.abandonPending()` | `identity.AbandonPending()` | `identity.AbandonPendingAsync()` | `identity.abandonPending()` |
| List unfinished creations | `Supervisor::dispatch_identity_unfinished` | `scp.identity_unfinished()` | `scp.identityUnfinished()` | `scp.identityUnfinished()` | `scp.identityUnfinished()` | `scp.IdentityUnfinished()` | `scp.IdentityUnfinishedAsync()` | `scp.identityUnfinished()` |
| Abandon an unfinished creation | `Supervisor::dispatch_identity_abandon_unfinished` | `scp.identity_abandon_unfinished()` | `scp.identityAbandonUnfinished()` | `scp.identityAbandonUnfinished()` | `scp.identityAbandonUnfinished()` | `scp.IdentityAbandonUnfinished()` | `scp.IdentityAbandonUnfinishedAsync()` | `scp.identityAbandonUnfinished()` |
| Attach signatures and publish | `IdentityHandle::attach` | `identity.attach()` | `identity.attach()` | `identity.attach()` | `identity.attach()` | `identity.Attach()` | `identity.AttachAsync()` | `identity.attach()` |
| Obtain the recovery entry points | `let recovery = identity.recovery()` | `recovery = identity.recovery()` | `const recovery = identity.recovery()` | `let recovery = identity.recovery()` | `val recovery = identity.recovery()` | `recovery := identity.Recovery()` | `var recovery = identity.Recovery()` | `var recovery = identity.recovery()` |
| Load a pending recovery | `Recovery::load_pending_recovery` | `recovery.load_pending_recovery()` | `recovery.loadPendingRecovery()` | `recovery.loadPendingRecovery()` | `recovery.loadPendingRecovery()` | `recovery.LoadPendingRecovery()` | `recovery.LoadPendingRecovery()` | `recovery.loadPendingRecovery()` |
| Resume a recovery | `Recovery::resume_recovery` | `recovery.resume_recovery()` | `recovery.resumeRecovery()` | `recovery.resumeRecovery()` | `recovery.resumeRecovery()` | `recovery.ResumeRecovery()` | `recovery.ResumeRecoveryAsync()` | `recovery.resumeRecovery()` |
| Abort a recovery | `Recovery::abort_recovery` | `recovery.abort_recovery()` | `recovery.abortRecovery()` | `recovery.abortRecovery()` | `recovery.abortRecovery()` | `recovery.AbortRecovery()` | `recovery.AbortRecovery()` | `recovery.abortRecovery()` |

Every identity row above that names a Rust method is a Supervisor dispatch or an `IdentityHandle` method of `03-identity.md` §3.10.10, and no SDK hands its caller the backend those dispatches reach. `WitnessChoice` is name-bound, so every binding spells `CommunityDefault`, `Designated` and `NoWitness` verbatim. `NodeAddress` carries `url` and an optional `bridge`, and an SDK reads it from a context's current node address and never constructs one. `AcceptedNodeList` is read-only, and only the acceptance procedure of `09-security-model.md` §9.6.3 constructs one. `NodeUrl` validates its string as a canonical node URL ending `/scp/v1` when it is constructed. The text below reproduces three declarations rather than restating them. <!-- scp:include id="identity-backend-methods" from=".docs/specs/03-identity.md" -->`IdentityBackend` is sealed and carries ten methods and no others, each naming the backend as its receiver: `resolve`, `publish`, `read_service_record`, `publish_service_record`, `read_policy`, `node_list`, `observe`, `publish_private`, `read_private` and `publish_key_packages`.<!-- scp:end id="identity-backend-methods" --> <!-- scp:include id="recovery-handle-declaration" from=".docs/specs/09-security-model.md" -->**`RecoveryHandle` is one enum whose variants are `FixesCommitment` and `Abandons`, each carrying the identity's 32-byte identifier, a `RecoveryPhase`, and the 32-byte preimage digest of the composed event, and `RecoveryPhase`'s six values are `Composed`, `Signed`, `PublishSent`, `Confirmed`, `Discarded` and `Lost`.**<!-- scp:end id="recovery-handle-declaration" --> <!-- scp:include id="recovery-entry-points" from=".docs/specs/09-security-model.md" -->**The four recovery entry points sit on a type named `Recovery`: `begin`, `load_pending_recovery`, `resume_recovery` and `abort_recovery`**, so a binding author reads where they live rather than placing them as free functions on one platform and as statics on another.<!-- scp:end id="recovery-entry-points" -->

**Name-bound enumerations are the exception to language-idiomatic casing of the identifier itself.** `09-security-model.md` §9.7.4.2's definitions state the criterion that decides which enumerations are name-bound, and no list of instances stands beside it: an enumeration added later is name-bound the moment it meets the criterion. Each binding carries the type name and every variant name the defining section spells, verbatim, and `.docs/standards/conventions.md`'s naming table is where that mapping lives. The defining section is the one that introduces the type.

### Casing rules per language

<!-- scp:include id="name-binding-criterion" from=".docs/specs/09-security-model.md" -->**An enumeration this design defines is name-bound — its type name and every variant name identical in every SDK binding — where a binding surfaces it to callers or where it serializes on the wire, and a name is bound as the spec spells it, PascalCase, which every binding carries verbatim.** No binding recases a variant and no rule splits one on word boundaries, so a shared conformance fixture comparing a variant across languages compares one string.<!-- scp:end id="name-binding-criterion" -->

The `Name-bound enum variants` column reads `.docs/standards/conventions.md`'s naming table, which states one spelling for every language, and this file states no per-language spelling of its own.

| Language | Types | Functions/Methods | Constants | Name-bound enum variants | Modules/Packages | Files |
|----------|-------|-------------------|-----------|--------------------------|-------------------|-------|
| Rust | `PascalCase` | `snake_case` | `SCREAMING_SNAKE` | `conventions.md`'s naming table | `snake_case` | `snake_case.rs` |
| Python | `PascalCase` | `snake_case` | `SCREAMING_SNAKE` | `conventions.md`'s naming table | `snake_case` | `snake_case.py` |
| TypeScript | `PascalCase` | `camelCase` | `SCREAMING_SNAKE` | `conventions.md`'s naming table | `camelCase` | `kebab-case.ts` |
| Swift | `PascalCase` | `camelCase` | `camelCase` | `conventions.md`'s naming table | `PascalCase` | `PascalCase.swift` |
| Kotlin | `PascalCase` | `camelCase` | `SCREAMING_SNAKE` | `conventions.md`'s naming table | `lowercase` | `PascalCase.kt` |
| Go | `PascalCase` (exported) | `PascalCase` (exported) / `camelCase` (unexported) | `PascalCase` (exported) | `conventions.md`'s naming table | `lowercase` | `snake_case.go` |
| C# | `PascalCase` | `PascalCase` | `PascalCase` | `conventions.md`'s naming table | `PascalCase` | `PascalCase.cs` |
| Java | `PascalCase` | `camelCase` | `SCREAMING_SNAKE` | `conventions.md`'s naming table | `lowercase` | `PascalCase.java` |

## Streaming Types

`context_receive()` returns a language-appropriate stream:

| Language | Stream type |
|----------|-------------|
| Rust | `Pin<Box<dyn Stream<Item = Message> + Send>>` |
| Python | `AsyncIterator[Message]` |
| TypeScript | `AsyncIterable<Message>` |
| Swift | `AsyncSequence` |
| Kotlin | `Flow<Message>` |
| Go | `<-chan Message` |
| C# | `IAsyncEnumerable<Message>` |
| Java | `Flow.Publisher<Message>` (Reactive Streams) |

## Versioning

All SDKs follow [SemVer 2.0](https://semver.org/):

- **Major:** Breaking API changes (removed functions, changed signatures, incompatible types)
- **Minor:** New features, new functions, backwards-compatible additions
- **Patch:** Bug fixes, security patches, performance improvements

### Version alignment

All SDK packages share the same major.minor version. Patch versions may differ (language-specific fixes). The Rust core crate version is the source of truth.

```
scp-core 0.1.0 → scp-python (Python) 0.1.x, @limn-works/scp-ts 0.1.x, SCP (Swift) 0.1.x, ...
```

### Pre-1.0 stability

During 0.x development, minor version bumps may include breaking changes. The API is unstable until 1.0.

## Conformance Testing

Every SDK must pass the cross-language conformance test suite. The suite is defined in `tests/conformance/` and exercises every operation in sketch.md.

### Conformance test categories

| Category | Tests |
|----------|-------|
| **Identity** | Create, load, resolve, rotate key, verify self-certification |
| **Context** | Create, join, leave, close, TTL expiry, state machine transitions |
| **Messaging** | Send, receive, sequence ordering, MLS encryption, out-of-order delivery reordering, gap detection, suppression alerts |
| **Sender keys** | Sender key create, distribute, rotate, encrypt/decrypt roundtrip, key destruction on leave, wrapping key lifecycle (create, publish in LeafNode extension, rotation on identity key change) |
| **Tools** | Register, invoke, verify test vectors, update, cross-context interfaces |
| **UCAN** | Mint, validate (all 11 steps), delegate, revoke, nonce replay rejection, ceiling enforcement |
| **Transport** | Connect, send envelope, subscribe, query, multi-relay fanout, deduplication |
| **Event log** | Append, prove inclusion, verify proof, consistency checkpoint, absence proof |
| **Error handling** | Every error code is reachable, error messages are actionable |

### Conformance test format

Tests are defined as JSON fixtures:

```json
{
  "test_id": "identity-create-001",
  "category": "identity",
  "description": "Create identity with passkey root custody on a desktop profile",
  "operation": "identity_create",
  "input": { "custody_type": "Passkey", "custody_profile": "Desktop" },
  "expected": {
    "identifier_len": 32,
    "custody_type": "Passkey"
  }
}
```

Each SDK implements a conformance test runner that:
1. Loads JSON fixtures from `tests/conformance/`
2. Maps `operation` strings to SDK calls on one `SCP` instance (e.g., `"identity_create"` → `scp.identity_create()`)
3. Compares actual output against `expected` using deep equality (with tolerance for timestamps and nonces)
4. Reports results with fixture `test_id` for cross-language debugging

The test runner is language-specific; the fixtures are shared.

### CI gate

No SDK release proceeds without 100% conformance test pass rate. Conformance tests run on every PR that touches `crates/` or `bindings/`.

## SDK Documentation Requirements

Every SDK ships with:

1. **README.md** — Quick start (install, create identity, create context, send message) in under 30 lines
2. **API reference** — Generated from source (rustdoc, pydoc, typedoc, DocC, KDoc, godoc, xmldoc, javadoc). Note: Swift DocC requires the `ScpFFI.xcframework` binary target and runs as a post-step of the XCFramework build in `build-matrix.yml`, not in the standalone `docs.yml` workflow.
3. **Type stubs / declarations** — For IDE autocompletion and static analysis (`.pyi`, `.d.ts`, etc.)
4. **Examples directory** — Runnable examples covering: basic messaging, tool invocation, MCP integration, multi-agent coordination

## Release Pipeline

Binary artifact build, sign, and distribute workflow. Conformance gate (100% pass) is a prerequisite — no release without it.

### Build matrix

| Platform | Architectures | Artifact types |
|----------|--------------|----------------|
| Linux | x86_64, aarch64 | manylinux_2_28 wheels (Python), .so (native) |
| macOS | universal2 (x86_64 + arm64) | wheels (Python), .dylib (native), .xcframework (Swift) |
| Windows | x86_64 | wheels (Python), .dll (native) |

### Distribution channels

| Language | Package | Registry | Artifact |
|----------|---------|----------|----------|
| Rust | `scp-core`, `scp-transport`, `scp-platform` | crates.io | Source crate |
| Python | `scp-python` | PyPI | maturin-built wheel (includes compiled Rust) |
| TypeScript (Node/Bun) | `@limn-works/scp-ts` | npm | napi-rs native addon (full-capability `ScpClient`) |
| TypeScript (browser/edge) | `@limn-works/scp-ts-wasm` | npm | In-browser SCP client over `scp-client-wasm` (wasm-bindgen), keys on-device, participant subset (ADR-057) |
| Swift | `SCP` | Swift Package Manager | XCFramework binary target |
| Kotlin | `works.limn:scp-kt` | Maven Central | AAR with bundled .so |

### Version pinning

All SDK packages pin to the exact `scp-core` version they were built against. The `scp-core` crate version is the source of truth (see §Versioning above). SDK packages encode the core version in their metadata (e.g., Python wheel metadata, npm `engines`, Swift Package.swift).

### Signing

All release artifacts are signed. Rust crates are verified by crates.io's built-in checksums. Platform packages use the platform's native signing mechanism (Apple codesigning for .xcframework, Authenticode for .dll, GPG for Maven artifacts). PyPI wheels use Trusted Publishers (GitHub Actions OIDC).

### Release checklist

1. All conformance tests pass (100%) across all target platforms
2. Changelog updated with version bump and summary of changes
3. Version tags created: `scp-core@{version}`, per-SDK tags (`scp-python@{version}`, etc.)
4. CI builds artifacts for all platforms in the build matrix
5. Artifacts signed per platform signing requirements
6. Publish to registries (crates.io, PyPI, npm, SPM, Maven Central, NuGet, Go proxy)
7. GitHub Release created with binary attachments and changelog
