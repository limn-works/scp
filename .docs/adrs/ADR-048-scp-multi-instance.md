# ADR-048: SCP as First-Class Multi-Instance SDK Object

**Status:** Accepted
**Date:** 2026-04-18 (re-scoped 2026-04-19 — façade deleted in PR 4, no deprecation window)
**Phase:** Phase 4 remainder (issue #1549)
**Amended by ADR-055 (2026-06-29):** the WASM bridge is removed (browser clients are remote thin clients to a server-side `scp-node`); this ADR's multi-instance model now spans three bridges (PyO3, UniFFI, napi-rs). The §1 per-SDK idiom WASM bullet and the §7b WASM-only semantic-divergence entries (which described behavior in the now-deleted `crates/scp-ffi/wasm/`) have been removed accordingly.
**Amended 2026-09-10 (the P-256 curve ruling):** ADR-063, inception-derived self-certifying identity over a key-event log, makes every SCP key an ECDSA key on NIST P-256 in its §The curve and the root's custody, which carries the ruling and its reason. Two statements in this ADR named the superseded curve and both now name P-256. The `Identity` struct's `verifying_key_hex` field carries the hex encoding of a 33-byte SEC1 compressed P-256 verifying key, and the `testing_seed` parameter's deterministic generator produces byte-identical P-256 keys across the three bridges. The multi-instance model this ADR decides is unaffected, because it concerns instance lifetime and handle affinity and not the signature algorithm.
**Amended 2026-10-04 (§5, supervisor drain before storage close):** the bounded shutdown wait covers the Supervisor's tracked tasks (ADR-049, the actor-per-context concurrency model, Decision 16), and bridge storage `close()` runs only after that wait completes.
**Amended 2026-12-19 (§5, process exit without a completed shutdown):** each SDK instance, node, and relay tracks every SQLCipher connection it opens in one `ConnectionFence`, which its store keeps and which fences those connections at process exit; the fence's constructor initializes libcrypto so that libcrypto registers no exit handler; an executable runs through one entry function that passes its fence to the body and fences before `main` returns, and a fence enters its fenced state only at process exit; and every NAPI async export clones the instance and each handle it reads before it spawns its future (spec 17 §17.6 "Connections at Process Exit").
**Amended 2026-10-11 (SDK wrappers drop `testingSeed`):** the Swift and Kotlin SDK wrappers no longer expose a `testingSeed` parameter. The custody request vocabulary of `03-identity.md` §3.2.2 keeps `in_memory` out of every SDK custody type, and a seed is meaningful only for `in_memory`, so a seed passed with either SDK custody value could only return `SCP-VALID-7009`. Each bridge's `testing_seed` parameter stays, with the codes §3.2.2 assigns, and a test harness passes it to the bridge directly.
**Amended 2026-11-02 (§1, §5, §6, node-backed identity):** `03-identity.md` §3.10.10, the `IdentityBackend` resolution trait and its construction, makes every identity operation a Supervisor dispatch, and the instance's Supervisor owns the identity registry and the one `NodeNetwork`. §1 states where the SDK identity methods land in the core, §5 adds the identity-actor drain to the shutdown order, and §6 adds the self-observation cadence task to the covered long-lived tasks.
**Amended 2026-12-19 by ADR-071 (a running context is its context's authority):** an instance's context state is its member clients, each holding its own leaf's group state and a verified copy of its context's chain, and no `ContextManager` or other copy of a context's state (`05-contexts.md` §5.16.7). On a computer, an instance may also start a node whose context host runs running contexts; its member side reaches them over context links (`05-contexts.md` §5.16.1). The lifetime, handle-affinity and shutdown decisions below are unchanged; §7a's context-id paragraph is amended where it stands.
**Related:** ADR-021 (UniFFI Bridge), ADR-022 (Language Bindings), ADR-028 (Kotlin SDK), ADR-034 (WASM Constraints), ADR-043 (Scope Registration as Handle Convention, phase-3), ADR-046 (Bridge Parity Harness, sibling), ADR-047 (Bridge Symmetry Enforcement, sibling), ADR-055 (WASM bridge removal)

## Context

Phase 4a (PR #1628, augmented by #1672) consolidated dozens of per-identity singletons across the three FFI bridges (PyO3, NAPI, UniFFI) into a single `BridgeInstance` struct accessed via `BRIDGE_INSTANCE: OnceLock<Arc<BridgeInstance>>`. The consolidation eliminated the worst of the cross-module state drift but left the `OnceLock` itself. Three structural problems followed from that choice:

1. **Tests must serialize.** `BRIDGE_LIFECYCLE_SERIAL` in `crates/scp-ffi/napi/src/runtime.rs:536` and the documented poisoning at `bindings/typescript/tests/lifecycle.test.ts:39-43` force process-wide serial execution of any test that touches bridge state. pytest-xdist, Gradle parallel tests, and XCTest concurrency are all forbidden. Builds are minutes slower than they need to be.
2. **Multi-identity and multi-relay coexistence are impossible.** One process, one bridge, one identity, one relay. A single Node hosting multiple SCP identities (the spec says nothing prohibiting this; operationally it is the natural shape of agent gateways and integration suites) cannot be expressed.
3. **Shutdown is terminal.** `BRIDGE_INSTANCE` is a `OnceLock` — once initialized, it cannot be replaced. `shutdown()` is infallible and one-shot. There is no mechanism to supply a timeout, cancel outstanding work cleanly, or tear down and restart within the same process.

The H1 chicken-and-egg pattern remains: callers write to process-global registries (identity_custody_registry, identity_link_attestation_registry) before `BridgeInstance::new()` runs, and the fresh empty registries installed by `new()` silently orphan those writes. Phase 4a patched the resolver case with a deferred setter; the rest of the pattern persists.

Phase 4b was collapsed into this remainder (per `scripts/close-reasons.md` and the 2026-04-17 audit). The remaining work — migrate every per-identity singleton, delete the fallback registries, delete the serialization mutex, and enable multi-instance coexistence — cannot be done in place under `OnceLock<Arc<BridgeInstance>>`. The `OnceLock` has to go.

## Decision

### 1. `SCP` is the first-class SDK-level opaque object in all four language SDKs

Every language SDK exposes a class named exactly `SCP`:

- Python: `scp_sdk.SCP` (`#[pyclass(name = "SCP")] PyScp`)
- TypeScript: `SCP` (`#[napi] class Scp`)
- Swift: `SCP` (`#[derive(uniffi::Object)] Scp`, renamed in UDL)
- Kotlin: `SCP` (same UniFFI object, Kotlin binding)

**Amendment 2026-11-02: identity operations are Supervisor dispatches in the core.** Each bridge's `CoreFields::new` takes the instance's encrypted storage and node client as required arguments and builds the Supervisor before it returns (`03-identity.md` §3.10.10). The Supervisor holds the instance's `IdentityRegistry`, its one `Arc<NodeNetwork>` and its one `RecordLock`. `scp.identity_create` calls `Supervisor::dispatch_identity_create` and returns an `IdentityHandle` wrapped as the SDK `Identity` object. `scp.identity_load`, `scp.identity_resolve`, the node-list read, the fallback-set read, the policy read, `unfinished`, `abandon_unfinished` and SCPID verification are also `SCP` methods, and each calls one registry dispatch. Every act on one identity is a method on the SDK `Identity` object, and each calls one `dispatch_identity_*` method that the identity's `IdentityActor` serves (ADR-049, the actor-per-context concurrency model, 2026-11-02 amendment). No SDK exposes a free `Identity.create`, and no caller-facing argument names an identity backend, a store or a node list. **Amended 2026-12-20:** identity operations run in the bridge instance's identity registry, and the bridge instance drains identity actors before the store closes (`03-identity.md` §3.10.10; ADR-049 Decision 17's amendment of that date).

`SCP` wraps an owned `Arc<BridgeInstance>`. Instance state — ContextManager, identity registry, UCAN registry, MCP registries, transport manager, known-contexts cache, rate limiters, economy trackers, petname/handle/scope registries — lives on that instance. Operations that touch instance state become methods on `SCP`:

```python
scp = scp_sdk.SCP(storage={"type": "in_memory"})  # storage selection is mandatory (spec §17.6)
identity = scp.identity_create(…) # method, not module-level function
context = scp.context_create(…)
```

**Pure protocol helpers that touch no registry stay as free functions at the FFI Rust layer.** This rule is normative and non-negotiable. A function that takes `&self` but never reads `self` is a lie about its dependency surface — handle affinity (§4) becomes dead weight, lifecycle coupling (§5, §6) becomes spurious, and multi-instance neutrality (the central goal of this ADR) becomes inverted: `scp_a.X()` and `scp_b.X()` produce identical bytes for any pure helper, making the instance receiver meaningless variance. The compiler can express the difference between `pub fn` and `&self`; the FFI source must use it honestly.

Examples of pure helpers that stay free at the FFI layer:
- Protocol-constant lookups (`template_get_params` — maps a template ID enum to its canonical `ContextParams` struct)
- Shape validators (`validate_against_template`, `validate_context_params`, `metadata_record_from_json`)
- Pure builders (`discovery_create_query`)
- Process-scoped resolvers (`context_discover` — uses `crate::runtime()` and a per-call `IdentityBackend`; reads zero per-instance state)

Detection heuristic during code review: if a `&self` method body never references `self`, or if the helper takes `_bi: &BridgeInstance` with the leading underscore (compiler-enforced unused-parameter elision), the helper is pure and belongs at module scope.

**SDK wrapper layer is governed by §7, not §1.** Each SDK (Python, TypeScript, Swift, Kotlin) chooses whether to surface a pure helper as an `SCP` class method or as a module-level export based on its own language idiom. §1 governs the FFI Rust source; §7 governs the language-specific wrapper layer above it.

The class is named after the protocol, not after internal plumbing. This matches the prevailing SDK convention (`OpenAI()`, `Anthropic()`, `Stripe()`) and avoids the collisions that `Node`, `Bridge`, or `Client` would create with existing application-layer classes (`server.py:125`, `server.ts:223`).

### 2. `BridgeInstance` splits into three per-bridge concrete structs behind a shared trait

`BridgeInstance` stops being a single struct hosting four `Box<dyn Any>` slots. It refactors into:

- `PyBridgeInstance`, `NapiBridgeInstance`, `UniffiBridgeInstance` — concrete per-bridge structs holding typed fields for all bridge-specific registries (FFI_BRIDGE_STATE, MCP server/client registries, identity_custody_registry, identity_link_attestation_registry, context_handle_registry, etc.).
- `BridgeInstanceCore` — a shared trait in `scp-ffi-common` exposing the bridge-agnostic fields (ContextManager, transport manager, known_contexts, rate_limiters, economy trackers, persistence, relay_url, shutdown_hooks, petname/handle/scope maps, MCP stdio allowlist) and lifecycle helpers (`suspend()`, `resume()`, `shutdown(timeout)`, `check_ready()`).

Every shared helper in `scp-ffi-common` operates on `&dyn BridgeInstanceCore`. Per-bridge callers pass their concrete instance. The four `Box<dyn Any>` slots introduced in Phase 4a are removed. Type safety is compile-time; there are no runtime downcasts. This satisfies the CLAUDE.md rule "enforce mechanically — type system over documentation."

**Approved exemption — shared-variant types for storage-backed repositories.** The rule "per-bridge concrete structs, no shared type-erased slots" has one deliberate carve-out: types that enumerate a **closed, protocol-level** set of storage backends. `ProtocolRepoVariant { InMemory(…), Sqlite(…) }` is the canonical case. It is not bridge plumbing — the variants are dictated by `StorageConfig` (itself protocol-shaped: in-memory vs. persistent SQLCipher), the `Storage` trait is `scp_platform`-level, and every bridge dispatches identically over the same arms. Duplicating the enum into `NapiProtocolRepoVariant` + `UniffiProtocolRepoVariant` + `PyProtocolRepoVariant` produces three identical match statements with no extra type safety — each bridge already owns its own concrete instance type, so the enum lives on a per-bridge field without ambiguity. The exemption is **narrow**: it applies only to closed-set enums whose variants trace to a protocol-level configuration type (today: `StorageConfig`). It does not re-admit `Box<dyn Any>`, runtime downcasts, or open-ended trait objects — those remain rejected per Phase 4a. `ProtocolRepoVariant` has been promoted into `scp-ffi-common` so the three bridges share the single definition; the carve-out is documented here so future maintainers do not re-litigate the decision.

### 3. Default-instance façade is DELETED in PR 4 (no deprecation window)

**Re-scoped 2026-04-19 per builder tenet "no deferral" and pre-release posture (no external consumers).** The earlier draft of this ADR called for `DEFAULT_BRIDGE_INSTANCE` and every free-function façade to remain in place for a two-release-cycle sunset window. That plan is abandoned.

The façade is **removed in PR 4 alongside the `SCP` migration**:

- `DEFAULT_BRIDGE_INSTANCE: OnceLock<Arc<{Py,Napi,Uniffi}BridgeInstance>>` — deleted in all three bridges.
- Every free-function export that forwarded to the default instance — deleted (`py_context_create`, `napi context_create`, UniFFI `context_create`, and every sibling on all three bridges).
- `SCP.default()` factories on all four SDKs — deleted.
- Deprecation scaffolding (`_deprecation.py`, `internal/deprecation.ts`, `@available(*, deprecated)`, `@Deprecated` annotations) — deleted. No `DeprecationWarning` is emitted because there is no façade left to deprecate.
- `scripts/check-no-default-in-tests.sh` and every `SCP-DEFAULT-INSTANCE-OK: <reason>` opt-in tag — deleted. The gate exists to police use of a façade that no longer exists; the tags are attached to tests that no longer call deleted functions. Both are removed together.

**Rationale for the re-scope.** SCP is pre-release. There are no external callers of the free-function façade — every consumer lives in this repository. A deprecation window buys nothing a redundant migration cannot buy better: it adds a second round of churn (first to deprecated, then to deleted), keeps the test-serialization scaffolding live for the duration, and defers enforcement gates that the codebase was designed around. The builder tenet "no deferral" applies — the work is done now, in one PR, not split across two release cycles.

Every call site that previously used the façade routes through a fresh `SCP()` instance per test, or through an application-owned `SCP` instance in long-lived code. Phases A-D of PR 4 migrated all four SDKs and all ~200 test files mechanically. Phase E (this phase) deletes the enforcement gate and opt-in tags that the migration made obsolete.

### 4. Handle affinity enforced via `instance_id: u64`

Every `SCP` is assigned a monotonic `instance_id: u64` at construction. Every handle type (`ContextHandle`, `Identity`, `UcanToken`, `TransportManager`, `Message`, `MessageReceiver`, `RelayHandle`, `NodeHandle`) carries the `instance_id` of its owning `SCP`. Every `SCP` method that takes a handle begins with a runtime check:

```rust
if handle.instance_id != self.instance_id {
    return Err(ScpError::HandleAffinity { ... });  // SCP-PERM-3030
}
```

Mismatch returns the new error code **`SCP-PERM-3030`**. The check is a single integer comparison at every FFI entry — noise-level overhead. A new gate script `scripts/check-handle-affinity.sh` verifies every handle-accepting FFI function contains the corresponding macro invocation.

Compile-time affinity via phantom lifetime was rejected: not expressible across Python / TypeScript / Swift / Kotlin. Runtime checks catch the real misuse (handle from `SCP` instance A used on `SCP` instance B) with a clear, actionable error.

### 5. `shutdown(timeout: Duration)` replaces terminal infallible shutdown

`BridgeInstance::shutdown` gains a `timeout: Duration` argument and becomes async. Internally it uses a `tokio_util::sync::CancellationToken` propagated into every long-running task, a `JoinSet` of spawned workers, and a bounded wait. Outstanding work gets the full timeout to drain; a task in the bridge's own `JoinSet` that is still running at the deadline is aborted with `JoinSet::abort_all`.

Signature across bridges:

- PyO3: `scp.shutdown(timeout_ms: int)` — async via the bridge's tokio runtime
- NAPI: `await scp.shutdown(timeoutMs)` — async NAPI function
- UniFFI: `suspend fun shutdown(timeoutMs: Long)` (Kotlin) / `func shutdown(timeoutMs: UInt64) async` (Swift)

This is a breaking change versus the Phase 4a `shutdown()` that took no arguments. Migration is mechanical: pass a sensible default (e.g. 30 seconds). Documented in the Phase 4 migration guide (PR 4).

**Amendment 2026-10-04: the bounded wait drains the Supervisor before storage closes.** The bounded wait covers the Supervisor's tasks as well as the bridge's own `JoinSet`. `shutdown(timeout)` awaits `shutdown_all_contexts`, which awaits every task the Supervisor's task tracker spawned (ADR-049, the actor-per-context concurrency model, Decision 16), inside the same deadline. The bridge's storage `close()` runs only after that wait completes. The bridge first awaits its own `JoinSet` and, when the deadline passes, aborts the tasks still running; it then flushes every context and awaits `shutdown_all_contexts` within the budget that remains.

- **The drain finishes before the deadline.** `shutdown_all_contexts` returns before the deadline, so every Supervisor task has exited. The bridge closes the store, which releases the store's advisory file lock and its database connection. It returns the outcome of its `JoinSet` wait: `ShutdownOutcome::GracefulWithin` when those tasks finished before the deadline, and `ShutdownOutcome::TimedOut` with `drain` set to `DrainState::Finished` and `durable_store_open` false when the bridge aborted them. An instance with no Supervisor attached closes its store the same way, whatever budget remains. An open of the same directory in the same process then succeeds on its first attempt (§17.6 of the persistence and storage spec, One Opener per Durable Directory).
- **The deadline expires before the drain finishes.** The bridge returns `ShutdownOutcome::TimedOut` with `drain` set to `DrainState::Running`, and with `durable_store_open` set when the instance has a durable store. A `JoinSet` wait that uses the whole budget leaves none for the flush and the drain, so the bridge skips the flush and reports `ShutdownOutcome::TimedOut` even when no Supervisor task runs. The drain keeps running past the deadline and is never aborted; when the last tracked task exits, the drain closes the store, and a close that succeeds releases the lock. Until the store releases its lock, a same-process open of the same directory fails with the typed lock-still-held error, so no moment exists at which two openers hold one directory (red-hat finding RED-1002).
- **The drain finishes before the deadline, and the store refuses to close.** The bridge returns `ShutdownError::DurableStoreClose`. The store keeps its lock and its connection, so a same-process open of the same directory fails with the typed lock-still-held error.
- **The drain task panics before the deadline.** The bridge returns `ShutdownOutcome::TimedOut` with `drain` set to `DrainState::Panicked`, and with `durable_store_open` set when the instance has a durable store. `panicked_tasks` counts only the bridge's own `JoinSet` tasks. The bridge does not close the store, and no later task closes it, so the store keeps its lock until the last reference to the store drops, and until then a same-process open of the same directory fails with the typed lock-still-held error. A drain that panics after the deadline likewise leaves the store unclosed. An SDK `shutdown` on an instance with no durable store therefore returns normally after a drain panic.

**Amendment 2026-11-02: identity actors drain before the store closes.** The Supervisor's drain includes every `IdentityActor` the instance's `IdentityRegistry` spawned. Each identity actor flushes its pending writes to the instance store and exits inside the drain, and the bridge closes the store and releases `scp.db.lock` only after the last identity actor exits. Each of the four drain cases above therefore covers the identity actors with the other tracked tasks. Once the Supervisor's shutdown begins, `SupervisorHandle::live()` refuses every `dispatch_identity_*` call with `ContextError::SupervisorShutDown`, so no identity act starts a write after the drain begins. **Amended 2026-12-20:** identity operations run in the bridge instance's identity registry, and the bridge instance drains identity actors before the store closes (`03-identity.md` §3.10.10; ADR-049 Decision 17's amendment of that date).

An SDK `shutdown` returns no `ShutdownOutcome`. It returns normally on `ShutdownOutcome::GracefulWithin`, on a `ShutdownOutcome::TimedOut` whose `durable_store_open` is false, and on a `ShutdownError::AlreadyShutDown` whose `durable_store_open` is false. It raises `SCP-STORAGE-8005` when the instance's own store keeps its lock: a `ShutdownOutcome::TimedOut` whose `durable_store_open` is true, a `ShutdownError::DurableStoreClose`, or a `ShutdownError::AlreadyShutDown` whose `durable_store_open` is true (an earlier shutdown has not closed the store by the time this call's timeout passes).

**Amendment 2026-12-19: process exit without a completed shutdown.** `shutdown(timeout)` remains the only path that flushes contexts and closes the store. A host that exits without it, or after it timed out, is protected by the instance's `ConnectionFence` from `scp-sqlite-pools`. The instance constructs one fence for its store, after the inputs it can check cheaply, and the store keeps it; a node the instance starts opens its blob backend under the store's fence, and a server started by an instance that has no store fence constructs its own. `scp_sqlite_pools::open` takes the fence, the path, and the at-rest choice (keyed with a 32-byte key, or unkeyed) in one configuration, so no store opens a connection the fence does not track, and the open itself turns `cipher_memory_security` on, reads it back, and runs the key statement before it returns the connection. The fence keeps its state in the object, never in process-global state. Before SQLite starts, the fence's constructor initializes libcrypto with `OPENSSL_INIT_NO_ATEXIT` on every target other than Apple, so libcrypto registers no exit handler: that handler frees every thread's libcrypto state without a lock, and a thread ending while it runs frees the same memory twice. Only a process's first libcrypto initialization honors the option (persistence spec §17.6 states the limits). On Linux, Android and Apple, the constructor then opens SQLite's probe connection, which makes SQLCipher register its exit handler, and registers its own exit handler with `__cxa_atexit`, passing a weak reference to its state and a null DSO handle; a build for any other Unix target fails to compile. C runs exit handlers newest first, so the fence's handler runs before SQLCipher's handler and the static finalizers. The handler returns when the fence was dropped; otherwise it fences, waits one second for operations in progress, interrupts the rest, waits until ten seconds in total, and calls `_exit(70)` if a connection lock is still held; it closes nothing. A fence enters its fenced state only when the process is ending: in that handler, and at the end of the executable entry function `scp_sqlite_pools::run_executable`. No other code path compiled into a shipped artifact fences. An executable (`scp-node`, `scp-relay`, the personal-relay template, the website example) runs through `run_executable`, which builds the runtime and the fence, passes the fence to the body, runs the body, shuts the runtime down with a bounded wait, and fences before `main` returns. `host_site` and `host_site_until` open every store under the fence their caller supplies in `HostSiteConfig`, a required field, and close those stores themselves when the site stops; `scp-node` re-exports `ConnectionFence` and `run_executable`, so a crate that depends only on `scp-node` writes its `main` through `run_executable` and passes on the fence it receives. On Windows, where exit registration takes no argument, that entry function is the only fence of an executable, and a DLL host relies on process exit terminating every other thread before SQLCipher's `DllMain` runs. The bridges register no exit hook of their own for SQLCipher. A host that exits with SDK calls in flight also frees the bridge objects those calls use: Bun and Node free every NAPI object when their environment tears down, whether or not a call still uses it. Each call therefore runs on state it owns, and every NAPI async export clones the instance and each handle it reads before it spawns its future (`.docs/standards/sdk-common.md` §FFI Async Bridging Risks, rule 5).

### 6. Long-lived background tasks capture `Weak<BridgeInstance>`, not `Arc`

Every long-lived task spawned on the shared tokio runtime that needs access to the per-instance state captures a `std::sync::Weak<BridgeInstance>`, not a strong `Arc`. Inside the task, the reference is upgraded per event; a `None` upgrade signals that the caller dropped the `SCP` and the task exits cleanly. Each task body also selects on `bridge_instance.core.cancel_token().cancelled()` so `emergency_cancel_tasks` (invoked by `impl Drop for BridgeInstance`) terminates them promptly.

Rationale: without this, a `tokio::spawn(async move { ... bi: Arc<BridgeInstance> ... })` keeps the bridge alive as long as the task is scheduled, even after the caller drops the owning `SCP`. The cycle would leak `ContextManager`, identity custody, relay connections, and MLS group state for the life of the process.

Covered spawn sites (all three bridges):

- `spawn_suppression_scoring_task` — transport suppression scoring (PyO3, UniFFI; NAPI already used `Weak` pre-PR).
- `FfiBridgeProvider.bi` / `McpUniFfiBridgeProvider.bi` — MCP server providers — `Weak<BridgeInstance>` field; every `ContextProvider` trait method `upgrade()`s and returns safe defaults when the upgrade fails.
- `py_mcp_serve` / `mcp_server_create` — stdio/SSE server loops capture `sse_bi: Weak<BridgeInstance>`, select on `cancel_token.cancelled()` alongside `read_line().await`.

**Amendment 2026-11-02: the self-observation cadence task.** The task that runs each identity's self-observation cadence (`09-security-model.md` §9.7.4.2 R10) captures a `SupervisorHandle`, which wraps `Weak<Supervisor>`, and never a strong `Arc`. It calls `dispatch_identity_observe_self` once per pass. The task exits when a dispatch returns `ContextError::SupervisorShutDown`, which `SupervisorHandle::live()` returns for a dropped Supervisor and for one whose shutdown has begun. The task stops when the instance suspends and restarts when the instance resumes, as the other tasks this section covers do. **Amended 2026-12-20:** the task captures the registry handle, calls the registry's `observe_self` at least once per `SELF_OBSERVATION_INTERVAL`, and exits when a call returns `IdentityError::InstanceShutDown` (`03-identity.md` §3.10.10; `09-security-model.md` §9.18.17).

Short-lived tasks (single-await-then-return) are allowed to hold an `Arc` for the duration of their work; they cannot delay Drop by more than one event. Outlet-invocation paths are bounded by `FFI_OUTLET_TIMEOUT_MS` (30 s) at the sync `recv_timeout` barrier, so a misbehaving outlet handler delays Drop by at most one invocation's timeout.

Regression tests at `crates/scp-ffi/src/transport.rs::tests`, `crates/scp-ffi/src/mcp.rs::tests`, and `crates/scp-ffi/uniffi/src/bridge.rs::tests` assert (a) `Arc::strong_count(&bi) == 1` while the task is parked, and (b) `weak.upgrade().is_none()` once the caller-held `Arc` drops — proving `impl Drop for BridgeInstance` runs and `emergency_cancel_tasks` propagates.

### 7. Per-SDK idiomatic shape — language constraints stay local

**The rule.** Each SDK chooses its method-vs-free-function shape based on
its own language semantics and binding-tool constraints. Cross-language
symmetry is not a value when it requires importing another language's
constraints. The FFI Rust layer follows §1 strictly (pure helpers stay
free functions at FFI); the SDK wrapper layer above is per-language.

**Stateful operations are methods on `SCP` in every SDK.** Lifecycle,
content, governance, economy, attestation, sync, MCP, relay, node,
identity-registry-touching, and any operation that reads or mutates the
per-instance `BridgeInstance` state lives as `scp.contextCreate(...)`,
`scp.ucanMint(...)`, etc. Handles are owned by the issuing `SCP` and
enforced via `instance_id` per §4. The pre-Phase-4 namespace classes
(`Identity`, `Context`, `Transport`, `EventLog`, `McpServer`,
`McpClient`, `Relay`, `Node`) collapsed to pure handle types with no
methods.

**Pure helpers' SDK-side shape is per-language**:

- **Kotlin** (`bindings/kotlin/scp-kt/...`): pure helpers are methods on `SCP`. Driven by `CoroutineBridge`'s requirement for object-bound coroutine scope inheritance — Kotlin's structured concurrency makes module-level functions awkward to compose with `SupervisorJob` cancellation. This is a Kotlin-local language-runtime constraint.

- **Python** (`bindings/python/scp_sdk/`): pure helpers stay as module-level functions (`scp_sdk.context.template_get_params`, `scp_sdk.discovery.context_discover`, etc.). Python idiom favors module-level functions for pure operations; forcing them onto `SCP` creates false instance dependencies and forces consumers to instantiate `SCP()` (which spins up the tokio runtime, identity registry, semaphores) just to call deterministic shape validators.

- **TypeScript** (`bindings/typescript/src/scp.ts`): pure helpers MAY be exposed as `SCP` methods or as module-level exports — the choice is TS-local ergonomic. When exposed as methods on `SCP`, the method body routes to a module-level NAPI export, NOT to a method on the underlying `napi-rs` `Scp` class (which does not exist for pure helpers per §1). The class shape is decoration over a free-function FFI.

- **Swift** (`bindings/swift/Sources/SCP/`): per-object UniFFI-generated wrappers retained alongside `Scp.swift`. Per ADR-021, UniFFI's generator constraints prevent collapsing `#[uniffi::Object]` receivers into methods on an unrelated outer class without hand-written shims on both sides — so the SDK surface follows the generator's natural shape. Pure helpers surface as free top-level functions; per-object methods stay on their `#[uniffi::Object]` types. The FFI Rust layer for these helpers is governed by §1 (free `pub fn`) and is unaffected by this Swift-side shape choice.

When a cross-bridge audit or symmetry check flags a function as "missing
in X but present in Y," the ADR is the reference — both X and Y may be
wrong. Read §1, then this section, then prescribe.

**Cross-references**:
- `.docs/lessons/per-sdk-idiom-not-cross-language-dogma.md` — full lesson and the principle that triggered this amendment.
- §1 above — the FFI Rust layer rule (pure helpers stay free fns).
- ADR-034 — WASM bridge constraints (no scp-platform; constrained surface).
- ADR-021 — UniFFI binding constraints.
- ADR-047 — bridge-symmetry enforcement (matrix supports both alias forms; symmetry is per-bridge, not per-SDK).

The original §7 collapse landed under issue #1549, the phase-4 facade deletion, in seven units of work: a Python class scaffold, a TypeScript class scaffold, the TypeScript namespace-class collapse, the TypeScript `Proxy` mock-bridge rewrite, the Python handle collapse with its test rewrite, the large TypeScript test rewrites, and the WASM and examples pass. The 2026-04-25 amendment that introduced the per-SDK framing is on the same issue, as the batch-3a follow-up of issue #1543, the cross-bridge operation batch. **This paragraph names the work and no commit hash**, because the branch was squash-merged and every hash it carried resolves to nothing.

**Round-2 and round-3 hardening (post-§7 review loop, 2026-04-21).** After the §7 migration landed the full review roster surfaced three classes of finding, and four follow-up commits on the same branch addressed them. The decisions those commits carry supersede naïve readings of the earlier §7 framing:

- **Test-hook realm hardening (red-hat RED-PR5-001/007, black-hat BLACK-PR5-003).** The initial B-track landed `[NATIVE_HANDLE]` / `[NATIVE_SET]` Symbol-keyed accessors on the `SCP` prototype so `createMockNativeScp` could swap the native handle post-construction. `Object.getOwnPropertySymbols(SCP.prototype)` surfaced both — any in-realm import could overwrite the native handle. Round-2 replaced the Symbol accessors with two **module-local WeakMaps** (`nativeHandles` for the real handle, `nativeTestOverrides` for test-only swaps); neither is exported. The only reach-in helpers (`__getNativeScp`, `__constructScpWithNativeForTests`) hold WeakMap references by closure. Round-3 additionally gates `__constructScpWithNativeForTests` behind a runtime `NODE_ENV === "production"` guard so a deep import of `dist/scp.js` from a compromised transitive dep cannot swap the native bridge in a production deployment. `__setNativeForTests` and its companion `replaceNativeWithMock` were deleted outright — the post-construction swap was invisible to the ~180 SCP class methods that dispatch through the private `#native` field, so any test using it would have seen half-mocked state. The sole supported mock path is `mountMockScp` (constructs via `__constructScpWithNativeForTests` at `new SCP()` time).
- **Identifier ownership + DoS cap on recovery / custody migration (red-hat RED-PR5-003/004).** `identity_execute_recovery` and `identity_execute_custody_migration` on `NapiScp` now reject identifiers absent from the bridge instance's identity registry with `SCP-IDENT-1020` / `SCP-IDENT-1024`. Without this gate any realm-local caller could drive unmetered recovery work on `crate::runtime()` against arbitrary identifiers. Both methods also enforce `MAX_CONTEXT_IDS_PER_{RECOVERY,MIGRATION} = 1024` at the FFI boundary; over-cap requests return `SCP-VALID-7120` before the orchestrator runs. The equivalent PyO3 and UniFFI surfaces inherit the same ownership gate through the shared identity registry.
- **NAPI crypto methods stay sync (bug-catcher HIGH).** The round-1 commit flipped the TypeScript wrappers for `identityExecuteRecovery` and `identityExecuteCustodyMigration` to `async` under the misreading that the Rust methods were async. They are not — the Rust side runs on `crate::runtime()` via `block_on`, matching every other sync bridge function. The round-2 commit reverted the TypeScript wrappers back to sync; the SDK surface is `string` (not `Promise<string>`). The JSON payload remains the return type; callers parse it as needed.
- **Per-test `SCP` isolation in the TS integration suite.** The restored real-NAPI integration suite initially shared a single `new SCP()` + in-memory relay across every test in each `describe` via `beforeAll`/`afterAll`. Two tests (`identityExecuteCustodyMigration rejects an unknown target`, `identityExecuteRecovery rejects an unknown tier synchronously`) were only passing because fabricated identifiers happened to round-trip through the identity registry populated by earlier tests. The round-3 commit switched to `beforeEach`/`afterEach` with a fresh `SCP` + bridge + relay per test; the two affected tests now create real identities via `scp.identityCreate` so the validation branch they claim to exercise is actually reached. This is the canonical pattern documented in `.docs/migration/phase-4.md` — post-PR-5 the suite enforces it, not just recommends it.

Concurrency cap on recovery / migration: a per-instance **semaphore**
(`NapiBridgeInstance::recovery_semaphore`, cap =
`RECOVERY_CONCURRENCY_CAP`) bounds concurrent `block_on`-backed
orchestrator dispatches so a flood of valid-identifier recovery or migration
requests cannot saturate the libuv worker pool
(RED-PR5-002 / BLACK-PR5-002). `try_acquire_owned` is non-blocking —
exhausted permits return `SCP-VALID-7140` immediately rather than
queue on the wait (a queued caller would still pin a libuv worker).
The 1024-entry `context_ids` cap and the semaphore compose: the first
bounds per-call amplification, the second bounds invocation
concurrency.

No round-3 findings remain open against §7.

### 7a. Post-merge integration with ADR-046 bridge parity + ADR-047 bridge symmetry

After §7 landed on the branch, `origin/main` advanced with three PRs that needed to integrate atomically with the façade-delete surface:

- **#1682** — ADR-046 bridge-parity harness + ADR-047 bridge-symmetry enforcement.
- **#1697** — retro review-fix consolidation.
- **#1699** — P0/P1 review follow-up.

The two workstreams touched the same bridge surfaces from opposite ends: §7 moved free-function façade exports to `Scp::*` instance methods, while ADR-046 added new parameters (`seed`, `signed_at_override`) and fields (`verifying_key_hex`) to those same façade functions. Integration required porting ADR-046's parity features onto §7's per-instance methods rather than resurrecting the façade. Scope of the merge integration:

**Identity construction — `verifying_key_hex` field.** The `Identity` struct in every bridge gains a `verifying_key_hex: Option<String>` field (hex-encoded 33-byte SEC1 compressed P-256 verifying-key bytes for the identity's root key, not the `#active` key). Exposing the identity key gives byte-exact parity across all three bridges under a deterministic `seed`. Populated at every constructor site across PyO3 (`PyIdentity::new` / `PyIdentity::from_document` factory methods, 8+ sites), NAPI (`NapiIdentityInner` literal, 13 sites), and UniFFI (`Identity { ... }` literal, 7 sites). Populated via `custody.public_key(&identity.identity_key).await.ok().map(|pk| hex::encode(pk.as_bytes()))` — an ADR-046 stability contract, not an exposed API at the SDK layer (read via `identity.verifying_key()`).

**Identity creation — `testing_seed: Option<Vec<u8>>` parameter.** `Scp::identity_create(custody, testing_seed)` on every bridge accepts an optional 32-byte deterministic RNG seed. When `Some(bytes)`, `InMemoryKeyCustody::from_seed_bytes(bytes)` replaces the default `OsRng`-backed `InMemoryKeyCustody::new()`, making subsequent `generate_keypair` calls produce byte-identical P-256 keys across bridges. Rejected with `SCP-VALID-7007` for length ≠ 32 bytes and with `SCP-VALID-7009` for non-`in_memory` custody (Platform/Software paths reject the parameter — seeded determinism is only meaningful for in-process testing custody).

No SDK wrapper exposes the seed (amended 2026-10-11). The custody request vocabulary of `03-identity.md` §3.2.2 keeps `in_memory` out of every SDK custody type, and the bridge answers a seed with any other custody value with `SCP-VALID-7009`. A test that needs deterministic keys passes the raw `in_memory` string and the seed to the bridge's `identity_create`.

**SCPID signing — `signed_at_override: Option<u64>`.** `Scp::scpid_sign(identity, signing_key_id, challenge_json, signed_at_override)` accepts a Unix-millisecond timestamp that substitutes for the wall clock in the canonical hash. Only accepted when scp-core is built with the `testing` feature; production builds reject non-`None` values with `SCP-VALID-7008`. This affordance drives the cross-bridge parity harness's byte-exact SCPID signatures — two bridges signing the same challenge under the same seed with the same `signed_at_override` produce identical signatures. The feature gate is compile-time — a `testing`-enabled artifact reaching production is the threat model and is addressed by release-channel discipline (no `testing` feature on production wheels / jars / xcframeworks).

**§18.4.1 context_id alignment.** *Amended 2026-12-19 by ADR-071: a context's `context_id` is now `"ctx-"` followed by the lowercase hex of `SHA-256("SCP-CONTEXT-ID-V1:" ‖ genesis_hash)`, derived from its genesis record and drawn from no random source (`05-contexts.md` §5.16.6); this paragraph records the earlier random 64-hex form.* Main's fix to emit 64-char lowercase hex context IDs across all three bridges (`hex::encode(32 random bytes)`, matching PyO3's reference `generate_context_id`) is preserved in `Scp::context_create` on every bridge. The UniFFI per-instance method regressed to `ctx-<uuid>` during the merge because PR 5 had authored the per-instance `Scp::context_create` before main's fix landed on free-function `context_create`; the regression was caught by the preserved `context_create_returns_active_context` test and fixed in the post-merge SDK follow-up commit.

**Enforcement alignment.**

- `scripts/check-call-invariants.py` rule `did-resolver-init-on-identity-create` expected callee `ensure_did_resolver_initialized`; NAPI and UniFFI had renamed to `_on` suffix (per-instance helper convention), PyO3 had not. Unified PyO3 on `_on` and updated the matrix rule's `required_callee`. Rule ID unchanged; `required_rule_ids_digest` unchanged — the rule-level contract is unchanged, only the implementation pattern tracked a rename.
- `scripts/bridge-aliases.json` PyO3 alias lists contained `py_*` free-function names; PR 5 renamed to PyScp method form. Extended each PyO3 alias list to include both forms (97 operations). Per-bridge symmetry check still independent — adding method-form aliases to PyO3 does not mask missing coverage in NAPI/UniFFI.

**Swift `ScpId` unbound closures.** The free `scpidSign` / `scpidVerify` UniFFI exports were deleted in PR 5 (per-instance `Scp::scpid_sign` / `Scp::scpid_verify` replace them, routing the Identity handle-affinity check and the identity backend through the caller's own `SCP`). `ScpId.unboundSign` / `unboundChallenge` / `unboundVerify` in `bindings/swift/Sources/SCP/Auth/ScpId.swift` consequently cannot delegate to the deleted free functions; they throw `SCP-IDENT-1046` pointing at `SCP.scpidSign` / `SCP.scpidChallenge` / `SCP.scpidVerify`. No consumer code in `Sources/` / `Tests/` / `examples/` depends on these closures — the exported `ScpId.sign(scp:identity:signingKeyId:challenge:)` / `ScpId.verify(scp:response:challenge:)` methods already require an explicit `SCP` parameter.

**Integration state at merge (this stack).** The Python harness driver and every helper runner (`bindings/python/tests/bridge_parity/helpers/{node,swift,kotlin}_bridge_runner/`) are rewritten for the per-instance surface — the driver constructs `SCP` instances and calls `scp.identity_create(...)` / `scp.context_create(...)` / `scp.scpid_*(...)`; each helper runner drives the same per-instance methods on its bridge. Rust-side parity plumbing (`testing_seed`, `verifying_key_hex`, `signed_at_override`) is live across all three bridges. `scp-ffi-common::generate_context_id()` (`crates/scp-ffi/common/src/context_id.rs`) is the shared helper all three `Scp::context_create` implementations use, preventing the class of divergence this ADR documents — a regression in any single bridge would now require deleting the shared call, not silently re-rolling the 32-byte draw.

**Resolved — `transport_status` handleless probe across UniFFI.** UniFFI's per-instance `Scp.transportStatus(manager: Arc<TransportManager>)` previously required a non-optional `TransportManager` handle, while PyO3's `PyScp::transport_status()`, NAPI's `Scp::transport_status()`, and WASM's equivalent kept the handleless probe that returns `{ connected: false, relay_url: None, latency_ms: None }` when no transport was attached. The parity harness's `transport_status_disconnected` op (`bindings/python/tests/bridge_parity/seed_operations.py`) was xfailed for `uniffi-kotlin` and `uniffi-swift`; PyO3/NAPI/WASM compared exactly. Resolved by adding a handleless `Scp::transport_manager_status()` to the UniFFI bridge that returns the same disconnected-state struct when no `TransportManager` has been attached — the handleless shape is a property of the disconnected state, not a capability gap, so the parity harness now runs against the common surface without needing a relay fixture on the UniFFI runners. The xfails on `uniffi-kotlin` and `uniffi-swift` for `transport_status_disconnected` are lifted; the parity harness now matches exactly across all three bridges. UniFFI retains both `transportStatus(manager)` and `transportManagerStatus()` methods because the UniFFI type system cannot emit Kotlin/Swift overloads with `Option<Arc<TransportManager>>`; the two-method pair is a deliberate bridge-aliases divergence recorded in `scripts/bridge-aliases.json`.

### 7b. Cross-bridge semantic divergence registry

Operations registered in `scripts/bridge-aliases.json` under the same canonical name where bridge implementations differ in semantics. When two bridges run the same canonical with measurably different outputs, this registry is the reference; bridge-symmetry passes by alias name only — semantic equivalence is not enforced mechanically.

The registry is intentionally narrow: it lists operations where the *behavior* differs across the three bridges (PyO3, UniFFI, napi-rs) under the same canonical, not operations that are merely missing in one bridge (those live in `scripts/bridge-aliases.json`'s per-bridge `exemptions` arrays with reasons). Adding an entry here is a load-bearing claim that two bridges run the same canonical with measurably different outputs; removing one requires evidence that the divergence is gone (test parity, behavioral fuzz, etc.).

The registry currently has no live entries. The three bridges share the real engine, so identity rotation, link-attestation signing, and signed checkpoints all run the one native code path — there is no per-bridge semantic divergence to register. (Historically this section recorded `identity_rotate_key`, `identity_create_link_attestation`, and `event_log_checkpoint`/`event_log_checkpoint_by_did` divergences against a separate WASM bridge that re-implemented the protocol; that bridge was removed by ADR-055, so those entries no longer apply.)

## Consequences

- **Tests parallel-safe on every bridge.** Per-test `SCP` fixtures eliminate `BRIDGE_LIFECYCLE_SERIAL`, per-test `beforeAll` in NAPI, and the module-scope poisoning on every SDK. pytest-xdist, Gradle parallel tests, and XCTest concurrency all work.
- **Multi-identity and multi-relay coexistence work.** A single process may hold multiple `SCP` instances, each with its own identity and its own relay connection. No shared mutable state leaks across them.
- **Handle misuse is caught at the boundary.** Cross-instance handle reuse returns `SCP-PERM-3030` immediately, rather than corrupting silently.
- **Shutdown is bounded and recoverable.** `shutdown(timeout)` drains outstanding work deterministically. Callers no longer deadlock on stuck tasks.
- **A completed shutdown frees the storage directory.** After `shutdown(timeout)` returns `ShutdownOutcome::GracefulWithin`, no Supervisor task holds the store, so the same process can reopen the same directory at once. After it returns `ShutdownOutcome::TimedOut` with `durable_store_open` set, a reopen fails with a typed error while the store holds its lock (§5 amendment, 2026-10-04).
- **No deprecation window.** The free-function façade is deleted in PR 4. There is no one-release-cycle tolerance period; every call site migrates in the same change that removes the façade. SCP is pre-release with no external consumers, so the cost of dropping the sunset window is zero and the benefit is eliminating a migration that would have to happen anyway two releases later.
- **Breaking change to `shutdown` signature.** Documented in the migration guide with a minimal upgrade example.

## Rejected alternatives

- **Thread-local bridge registry.** Doesn't scale across async runtimes. `tokio::spawn` moves work off the originating thread; thread-local state is invisible to the spawned task. Would require every async boundary to manually re-plumb state.
- **Per-call `context: &Scp` parameter on every function.** Too invasive. Every FFI function would grow a first parameter. The SDK surface becomes unergonomic for the common single-instance case that accounts for the vast majority of usage.
- **Serialization mutex around the global.** Fixes nothing. Multi-identity coexistence is still impossible; throughput is pessimized even in the single-instance case.
- **Naming the SDK class after FFI internals (`Bridge`, `BridgeInstance`).** The user-facing class should carry the protocol name (`SCP`), not the internal plumbing vocabulary. Matches the SDK convention set by peers (`OpenAI`, `Anthropic`, `Stripe`). `BridgeInstance` remains the internal Rust type — it is the FFI bridge's instance, and that vocabulary is correct for contributors.
- **`Box<dyn Any>` with per-bridge `clear_fn` callbacks (the Phase 4a pattern).** Replaced by per-bridge concrete structs behind a shared `BridgeInstanceCore` trait. Compile-time type safety over runtime downcasts, per the AGENTS.md rule "enforce mechanically."

## Notes

### Shutdown-timeout integer width across FFI bridges

At the FFI boundary the `shutdown(timeout)` argument is carried as
milliseconds in an unsigned 64-bit integer uniformly across all three
bridges:

- **NAPI**: `u64`, exposed as JS `BigInt` (widened from `u32` in #1692).
- **UniFFI**: `u64`.
- **PyO3**: `u64` via Python `int`.

The user-facing API is uniform — seconds at the SDK layer in every language
(`TimeInterval` in Swift, `Duration` in Kotlin, `float` in Python, `number`
in TypeScript). Each SDK wrapper clamps non-finite and out-of-range inputs
to a safe representable maximum before crossing FFI (TypeScript uses
`Number.MAX_SAFE_INTEGER` ms; Swift uses `>= Double(UInt64.max) / 1000.0`
to avoid an IEEE-754 rounding trap at the exact boundary — round-3
bug-catcher finding).

The earlier NAPI/UniFFI asymmetry (`u32` on NAPI to avoid forcing JS
callers onto `BigInt`) was rejected in #1692 in favor of uniform
semantics. The cost of `BigInt` at the NAPI boundary for a shutdown
timeout is trivial — the TypeScript SDK wrapper always accepts a plain
`number` and coerces once before the FFI call — and the benefit of
cross-bridge uniformity (one code path, one cap, one invariant) outweighs
the ergonomic tax.

Any SDK caller passing a value larger than the clamp cap gets
deterministic clamping at the boundary, not silent truncation.

### ADR numbering disambiguation (ADR-043)

Two existing ADR-043 entries coexist in-tree:

- `.docs/adrs/phase-3.md` § "Scope Registration as Handle Convention"
- `.docs/adrs/phase-6.md` § "Protocol Constants Reclassification"

When this ADR or the plan references ADR-043, the intended sense is the **phase-3** one (Scope Registration as Handle Convention). The later duplicate will be renumbered in a separate chronicler follow-up — tracked out of band, not blocking this ADR.

### Related PR sequence

Phase 4 remainder is four sequential PRs:

1. **PR 1 — Foundation.** This ADR, the `SCP` class scaffold in all three bridges, `BridgeInstanceCore` trait + per-bridge concrete struct refactor, rename `BRIDGE_INSTANCE` → `DEFAULT_BRIDGE_INSTANCE`, deprecation scaffold on the free-function façade, `instance_id`-backed handle affinity, `shutdown(timeout)` signature change and plumbing. No singletons migrated yet — free functions still forward to the default instance.
2. **PR 2 — Migrations + deletions + #1646.** Move every remaining per-identity singleton into typed fields on its per-bridge struct. Delete `EMPTY_IDENTITY_REGISTRY`, `EMPTY_UCAN_REGISTRY`, `BRIDGE_LIFECYCLE_SERIAL`. Fix `flush_all_contexts_sync` (AC3 bugs). Exhaustive security-reviewer audit of every path reaching ContextManager state.
3. **PR 3 — Persistence + multi-relay + real UniFFI crypto.** [LANDED 2026-04-18.] Expose `SqliteStorage` via `SCP::with_storage`. Thread persistence provider through UniFFI `ContextManager::new()` (#1260). Make `resume()` async; restore contexts + reconnect transport using stored `pending_relay_url` (#1678). Wire real `NodeMlsFactory` through UniFFI (#1342). Integration tests for multi-relay + suspend-kill-resume-restore. See **PR 3 actualized** section below for the final shape.
4. **PR 4 — Façade deletion + method migration + test codemod + enforcement.** (Re-scoped 2026-04-19.) (a) Every operation previously exposed as a free-function façade becomes an instance method on `PyScp` / `NapiScp` / `UniffiScp`. (b) Those methods are exposed in all four SDK wrappers. (c) Every free-function façade export is deleted, every `_deprecation.*` helper module removed, every `@available(*, deprecated)` / `@Deprecated` annotation stripped, `DEFAULT_BRIDGE_INSTANCE` `OnceLock` deleted in all three bridges, `SCP.default()` factory deleted in all four SDKs. (d) Every SDK test is rewritten to instantiate a fresh `SCP()` per test via the per-test fixture; the ~200-file mechanical codemod happens in this PR. (e) `scripts/check-no-default-in-tests.sh` gate and every `SCP-DEFAULT-INSTANCE-OK:` opt-in tag are deleted — the gate policed a façade that no longer exists. (f) This ADR is updated to reflect the outcome (façade DELETED in PR 4, no sunset window), and §3.7 / §22.3.1 / §22.3.5 carry the "per-identity/per-context within a single `SCP` instance" clarification. (g) Remaining CI gates stay in place and are verified to pass: `check-no-bridge-globals.sh` (with `DEFAULT_BRIDGE_INSTANCE` removed from the allowlist), `check-once-lock-ratchet.sh`, `check-no-fallback-registry.sh`, `check-handle-affinity.sh`. SDK capability matrix updated. CLAUDE.md enforcement-file list updated.

PR 2 and PR 3 touch independent axes and may run concurrently after PR 1. PR 4 depends on all prior.

### Spec clarifications to land in PR 4 (not this ADR)

- **§3.7 petnames.** Clarify that the per-identity petname cache is per-`SCP` instance. Two `SCP` instances holding the same identity converge via the identity-level sync protocol, not via a process-global cache. The spec does not mandate the cache; the current process-global is an implementation detail, not protocol.
- **§22.3.1 handle registries.** Clarify that handle registries are per-context within a given `SCP` instance — same as the existing semantics, just stated explicitly.
- **§22.3.5 scope registries** (ADR-043, phase-3 sense). Same clarification: per-context within an `SCP` instance.

None of these are breaking changes. They are disambiguations that were globally ambiguous and are now explicit.

### Updates to related ADRs (PR 1 scope)

- **ADR-021 (UniFFI Bridge).** Note that `SCP` is a first-class `uniffi::Object`; the 172 `#[uniffi::export]` functions that touch instance state become methods on `Scp`.
- **ADR-028 (Kotlin SDK).** Note that `NativeBindings` methods move onto `SCP`; `CoroutineBridge` refactors to own the `SCP` instance directly rather than wrapping sub-bridges.

## PR 3 actualized (2026-04-18)

PR 3 of the Phase 4 remainder — **Persistence + multi-relay reconnect + real UniFFI crypto** — has landed on branch `refactor/scp-phase4-persistence`. The decisions captured above remain binding; this section records how PR 3 was actually shaped, the breaking changes it introduced, and the issues it closed.

### Async `resume()` semantics (BREAKING CHANGE)

`BridgeInstanceCore::resume` is now `async fn` across the trait, the `CoreFields::resume` helper, and every per-bridge override. The lifecycle contract previously flipped only the `suspended` flag; it now chains real work on top of that flip: reconnect every URL in the pending set, then restore persisted contexts.

- `CoreFields::resume` — `pub async fn`; body still flag-only, with `reconnect_transport_if_pending` and `restore_all_persisted_contexts` invoked by per-bridge overrides.
- `PyScp::resume(&self, py)` / `scp_resume(py)` — PyO3 releases the GIL via `py.allow_threads(|| rt.block_on(async { ... }))`, matching the existing `shutdown` pattern.
- `Scp::resume` on NAPI — native `async fn`, driven by the Tokio worker pool.
- `Scp::resume` on UniFFI — `pub async fn`, surfacing as Kotlin `suspend fun` and Swift `async throws` on the generated bindings.

SDK wrappers match:

- Python: `async def resume(self)` — awaits the PyO3 async path.
- TypeScript: `resume(): Promise<void>` — the NAPI-native bridge.
- Swift: `func resume() async throws` — forwards `try await`.
- Kotlin: `suspend fun resume()` — routed through `CoroutineBridge.ffiCallSuspend` (promoted from fire-and-forget `ffiCall`). `shutdown()` moved to the same path for the same reason.

**Error contract.** Reconnect failures surface as a new `LifecycleError::ReconnectFailed { url, reason }` variant. The first failure is returned; successfully-connected URLs stay in the pending set so callers may retry individually.

Lifecycle tests across all four SDKs converted to `#[tokio::test]` / the idiomatic async test form in each language.

### `suspend()` flushes on a runtime and fails closed (amended 2026-10-23)

`CoreFields::suspend(&self, deadline)` and the `BridgeInstanceCore::suspend(self: Arc<Self>, deadline)` default are `async fn` returning `Result<(), SuspendError>`. `suspend` takes the instance's lifecycle lock, sets the suspended flag, cancels the reconnect generation, awaits `Supervisor::flush_all_contexts` within what is left of `deadline`, and then clears transport. `SuspendError` has four variants:

- `FlushFailed(ContextError)`: a context snapshot did not persist.
- `DeadlineElapsed { deadline }`: the flush, or the wait for the lifecycle lock, did not finish within `deadline`.
- `Interrupted`: the runtime cancelled the suspend task, as when the runtime shuts down.
- `TransportLock(TransportLockError)`: the transport lock is poisoned.

On every variant `suspend` clears the suspended flag and leaves the transport connected, so the instance stays running. Each bridge reports the first three with `SCP-STORAGE-8014` and `TransportLock` with `SCP-TRANS-5001` (`classify_suspend_failure`, one total match the three bridges share). The unflushed actors stay dirty (ADR-049, actor per context, Decision 9 "Persistence: coalesced by default, sync for safety-critical"), so a retried `suspend` flushes them again. `flush_all_contexts` skips a context whose actor left its run loop on purpose between the id lookup and its reply: the actor records a Shutdown, a claimed PrepareForReplace or a TTL expiry on the handle the Supervisor's registry holds before its inbox drops. An actor that dropped the reply without that record, as a panic does, fails the sweep, and so does a full mailbox.

Before this amendment, `suspend` was synchronous and called `flush_all_contexts_sync`, which returns an error outside a tokio runtime. A Swift, Kotlin, TypeScript or Python caller has no tokio runtime on its thread, so every SDK `suspend` skipped the flush, and `suspend` discarded the error and reported success.

**Transitions serialize and run to completion; shutdown supersedes them.** `suspend`, `resume` (including its reconnect and restore) and `shutdown_core_async` each hold the lifecycle lock for their whole body, so a resume that starts during a suspend's flush waits for it, and two suspends cannot interleave. `shutdown_core_async` sets its shutdown flag, cancels the reconnect dial and cancels the instance's transition token before it takes the lock, so a losing concurrent shutdown waits only on the winner's store close. A suspend or resume selects on that token at every await: a suspend that a shutdown supersedes, while it waits for the lock or mid-flush, returns `Ok(())` and leaves the flush to the shutdown, and a resume returns `AlreadyShutDown`. The shutdown's wait for the lock is bounded by its own deadline; when the wait expires, the cleanup still runs without the lock and with no budget left, and the outcome is `ShutdownOutcome::TimedOut` with `ShutdownFlush::TimedOut`. A shutdown therefore never runs past its caller's deadline because a suspend or resume holds the lock, which also bounds Kotlin's `NonCancellable` wait on it. The trait defaults run each transition on a spawned task and await its handle, so a caller that drops the future, such as a cancelled Swift task, Kotlin coroutine or Python task, does not stop a transition half done: the suspend finishes or reverts. Kotlin `CoroutineBridge.ffiCallSuspend` fails fast for a coroutine cancelled before the call, then awaits the transition under `NonCancellable` and returns its real result, so a cancellation that arrives mid-call does not replace a suspend that succeeded.

The bridges call `suspend` the way they call `resume`, with the deadline in milliseconds as `shutdown` takes it:

- `PyScp::suspend(&self, py, timeout_millis)` — waits through `actor_wait::block_on_released`, which releases the GIL.
- `Scp::suspend(timeout_millis: BigInt)` on napi — native `async fn`.
- `Scp::suspend(timeout_millis: u64)` on UniFFI — `pub async fn` on the tokio async runtime, surfacing as Kotlin `suspend fun` and Swift `async throws`.

SDK wrappers take the deadline in seconds, default 5, clamped as each SDK's `shutdown` clamps its own: Python `async def suspend(self, timeout: float = 5.0)` through `asyncio.to_thread`, TypeScript `suspend(timeoutSecs = 5): Promise<void>`, Swift `func suspend(timeout: TimeInterval = 5.0) async throws`, and Kotlin `suspend fun suspendInstance(bridge, timeout: Duration = 5.seconds)` through `CoroutineBridge.ffiCallSuspend`. Each SDK raises its storage error for `SCP-STORAGE-8014`; Python and TypeScript export it as `SUSPEND_FLUSH_FAILED_CODE`.

**Background recipe.** A mobile host suspends while the OS still lets the process run, and gives `suspend` a deadline shorter than that window:

- iOS: take an identifier from `UIApplication.shared.beginBackgroundTask(expirationHandler:)` when the scene enters the background, await `suspend(timeout:)` with a `timeout` below `backgroundTimeRemaining`, then call `endBackgroundTask(_:)`.
- Android: call `suspendInstance` from `ProcessLifecycleOwner.get().lifecycleScope` in `onStop`, a scope that outlives the activity, with a `timeout` below the time before the process is frozen.

When `suspend` raises `SCP-STORAGE-8014`, the instance is still running and connected; the host retries, or lets the OS suspend the process and accepts that the unflushed contexts restore from their last persisted snapshot.

**Shutdown reports its flush.** The synchronous `CoreFields::shutdown` is deleted, because it also flushed through `flush_all_contexts_sync` and skipped the flush outside a runtime. Every shutdown goes through `CoreFields::shutdown_core_async`, which awaits `flush_all_contexts` inside the caller's deadline and records how it ended in `ShutdownOutcome`'s `flush` field: `ShutdownFlush::Flushed`, `Failed { message }`, `TimedOut`, or `Skipped` when no Supervisor was attached. `sdk_shutdown_result` raises `SCP-STORAGE-8015` for `Failed` or `TimedOut` when the store was released; the instance is shut down either way, and the unflushed contexts restore from their last persisted snapshot. A shutdown that also left the store holding its lock raises `SCP-STORAGE-8005`, whose message names the flush failure; `ShutdownError::DurableStoreClose { error, flush }` and `ShutdownError::Interrupted { flush }` carry the flush result (`Interrupted`'s is `None` when the runtime stopped the shutdown before its flush ended), and their messages name a flush that failed, timed out or had not finished. Each SDK `shutdown` documents both codes; Python and TypeScript export 8015 as `SHUTDOWN_FLUSH_FAILED_CODE`.

### Multi-URL reconnect via `HashSet`

`CoreFields::relay_url: Mutex<Option<String>>` is replaced with `relay_urls: Mutex<HashSet<String>>`. `TransportManager` already supports multi-adapter routing; the single-URL state was artificially narrow.

New accessors on `CoreFields`:

- `add_relay_url(url)` — inserts into the pending set.
- `remove_relay_url(url)` — removes on explicit disconnect.
- `pending_relay_urls()` — snapshot for resume iteration.

The old `set_relay_url` / `clear_relay_url` / `pending_relay_url` trio is deleted. Each per-bridge `resume()` override iterates the set, reconnects each URL via `reconnect_transport_if_pending`, and returns `LifecycleError::ReconnectFailed { url, reason }` on the first failure.

`reconnect_transport_if_pending` builds a single `TransportManager::builder()` outside the loop, `add_adapter`s every successful reconnect, and calls `set_transport` once — preserving every reconnected adapter. An earlier draft constructed one `TransportManager::new(adapter)` per iteration and `set_transport`'d each; because `set_transport` replaces (not appends), only the last adapter survived. The corrected single-manager wiring matches the pre-suspend multi-relay invariant: if `TransportManager` carried N adapters before suspend, it carries N adapters after resume.

### Removal of `FfiBridgeCrypto` (closes #1342)

The UniFFI bridge no longer constructs an identifier-less `ContextManager` with a no-op `FfiBridgeCrypto` stub. Every entry point that attaches a manager — `context_create`, `context_join`, `context_import`, `register_local_did`, `is_local_did` — now carries a local identifier into `init_context_manager_with_did`, which wires `NodeMlsFactory::new(did)`. UniFFI now matches the PyO3 and NAPI bridges.

**Amended 2026-12-19 by ADR-071:** `context_import` is no member operation (`05-contexts.md` §5.16.7, "What it keeps"); the list reads `context_create`, `context_join`, `register_local_did`, `is_local_did`.

Concrete deletions:

- `FfiBridgeCrypto` struct, `FFI_CRYPTO` static, `context_manager_crypto()` accessor — gone.
- `build_default_context_manager` / `build_default_context_manager_reusing_repo` and the identifier-less `init_context_manager()` — gone.
- `context_manager_expect()` now returns `Result<&'static Arc<ContextManager>, ScpError>`; with no identifier registered it fails with `ScpError::Context { code: CTX_2000, msg: "bridge not ready: no local DID registered" }`. Callers MUST invoke `register_local_did()` first. `register_local_did` itself now returns `Result<(), ScpError>` so validation failures surface directly.
- `context_close`'s `CloseOrchestrator` constructs a fresh `NodeMlsFactory` scoped to the initiator's identifier.
- `context_join` generates a real MLS key package via `generate_mls_key_package_bytes` (mirrors NAPI) — the stub used to accept `None`; real MLS rejects it.

Platform-specific key custody continues to flow through the existing `KeyCustodyProvider` callback — nothing new was wired there.

### Strategy B for #1342 — rationale vs. the master plan's literal wording

The master plan for #1342 described the fix as "wire real OpenMLS via UniFFI callback interface **or** direct Rust-side linking." Both approaches are valid in isolation; this section documents why the landed implementation (Strategy B: direct Rust-side `NodeMlsFactory::new(did)` + required identifier on UniFFI `ContextManager`) was the right call.

- **Strategy A (callback interface) would have been worse.** It would require a UniFFI callback trait that ferries MLS operations (`create_group`, `add_members`, `encrypt`, `decrypt`, `stage_commit`, `merge_staged_commit`, sender-key derivations, Welcome handling) across the FFI boundary into Swift/Kotlin. OpenMLS has no Swift or Kotlin implementation — the only real provider would be the Rust one — so callbacks would loop back across the FFI to call the same `NodeMlsFactory` the Rust side already has. This is pure overhead (two FFI hops per MLS call) and adds a concurrency hazard: UniFFI callbacks are `Send + Sync` but the MLS state machine is not, so every call would need serialization the Rust-side provider already handles internally.
- **Strategy B (direct linking) matches the reference bridges.** The PyO3 bridge (`crates/scp-ffi/src/runtime.rs`) constructs `NodeMlsFactory::new(local_did)` directly. The NAPI bridge (`crates/scp-ffi/napi/src/runtime.rs`) does the same. UniFFI now does the same: `init_context_manager_with_did(local_did)` constructs `NodeMlsFactory::new(local_did)` at attach time. Three bridges, one pattern, zero divergence.
- **Making the identifier required closes the stub.** The old path allowed the bridge to attach a no-op `FfiBridgeCrypto` and defer identity resolution. That created two classes of `ContextManager`, one identifier-less and one identifier-bound, and forced every caller to handle the `None` case. Strategy B folds the identifier requirement into the attach precondition, deleting `FfiBridgeCrypto` and making `register_local_did` the single entry point. Every `ContextManager` now carries a real MLS credential from the moment it exists.
- **Test shape confirms parity.** `crates/scp-testing/tests/multi_relay_uniffi_swift_kotlin_smoke.rs` exercises the UniFFI-through-Rust path end-to-end; behaviour matches `crates/scp-testing/tests/multi_relay_smoke.rs` (PyO3) and the NAPI multi-relay test. If Strategy A had been used, those tests would have to inject a Rust-provided callback harness to avoid the double FFI hop — effectively re-implementing Strategy B on top of a useless trait.

The master plan's "or direct Rust-side linking" clause is what landed; the callback path was rejected during execution on the grounds above. No scope was reduced — all #1342 acceptance criteria are covered, just via the second branch of the plan's original choice.

### `SqliteStorage` FFI exposure (closes #1491, closes #1260)

`StorageConfig` gains a `Sqlite { path: String, key: Vec<u8> }` variant across all three bridges. The 32-byte SQLCipher key is validated at the boundary; length mismatches return `ScpError::Validation`.

- **UniFFI.** `#[derive(uniffi::Enum)]` generates a Swift enum and a Kotlin sealed class. Swift: `StorageConfig.sqlite(path:key:)`. Kotlin: `StorageConfig.Sqlite(path, key)`.
- **NAPI.** Accepts `{ type: "sqlite", path: string, key: string | Uint8Array }` — the `key` field is hex-decoded when a string is supplied, used raw when a `Uint8Array`.
- **PyO3.** `SCP.with_storage({"type": "sqlite", "path": str, "key": bytes})` — Python `bytes` for the key.

Wiring: `with_storage_py` / `with_storage_napi` / `with_storage_uniffi` open a `SqliteStorage`, wrap it in a `ProtocolRepositoryContextBridge`, and attach the resulting `Arc<dyn ContextPersistence + Send + Sync>` to `CoreFields::persistence` via the new `with_persistence_arc` constructor. The `init_context_manager*` family picks up the same shared `Arc` via `persistence_arc_clone()` and hands it to `ContextManager::with_persistence` wrapped in a bridge-local `ArcContextPersistence` adapter — so the `ContextManager`'s internal `Arc` and the `CoreFields` mirror point at the same `rusqlite::Connection`. One connection backs both the suspend/resume flush path and per-request persistence.

PyO3 additionally routes the same `Arc<SqliteStorage>` into the existing `StorageProvider` enum so identity, trust, MCP, and event log reads/writes share that connection instead of opening a second one.

The in-memory paths of all three bridges persist snapshots through the same kind of provider: a `ProtocolRepositoryContextBridge` over the encrypted in-memory storage that also backs the event log and `DurableProviders` (spec §17.6). No bridge keeps a separate process-local snapshot store, and an instance with no attached provider attaches no supervisor (spec §17.17).

SDK convenience constructors:

- Swift: `SCP.withStorage(sqliteDir: URL, key: Data)` — forwards to `.sqlite(path:key:)`.
- Kotlin: `SCP.withSqlite(dir: File, key: ByteArray)` — companion factory on `SCP`.
- Python: `SCP(storage={"type": "sqlite", ...})` accepted directly.
- TypeScript: `SCP.withStorage({ type: "sqlite", path, key })` on the NAPI backend.

### Reference closures

PR 3 closes the following issues:

- **#1491** — `SqliteStorage` FFI exposure.
- **#1260** — UniFFI `ContextManager` persistence threading.
- **#1678** — Async `resume` + multi-relay reconnect.
- **#1342** — UniFFI real crypto; `FfiBridgeCrypto` deleted.

### Per-handle host-visible `instanceId` is NOT exposed on any bridge (PROHIBITION)

**Rule.** Non-`SCP`/`Scp` handle types (`ContextHandle`, `Identity`, `UcanToken`,
`TransportManager`, `RelayHandle`, `NodeHandle`, the MCP server/client handles, the
testing handle, …) MUST NOT expose a host-visible `instanceId` to JS, Swift, Kotlin, or
Python. Concretely:

- NAPI: no `#[napi(getter, js_name = "instanceId")]` on any handle type except the `Scp`
  class itself.
- UniFFI: no `#[uniffi::export]` on any per-handle `instance_id()` method except the
  `Scp` class's. The inherent Rust method stays (un-exported, `pub(crate)`) wherever an
  affinity call site consumes it; where no call site exists yet it is retained as
  affinity substrate under `#[allow(dead_code)]`.
- Only the `SCP`/`Scp` class exposes `instanceId` — the real, tested per-instance
  identifier used to correlate handles to the instance that minted them.

**Why affinity does not need host exposure.** Handle affinity is enforced entirely on the
Rust side: every `SCP` method that accepts a handle calls
`CoreFields::check_handle(handle.instance_id())` (NAPI: the `napi_check_handle!` macro),
where `handle.instance_id()` is the *inherent* Rust method reading the
`pub(crate) instance_id: u64` field. A mismatch surfaces to the host as
`SCP-PERM-3030`. None of this requires the value to be readable from the host language —
the host never needs to see the `u64`, only to receive the `SCP-PERM-3030` error when it
misuses a handle across instances.

**Supersedes the prior "the getter stays" note.** An earlier revision of this ADR
documented the NAPI per-handle `instanceId` getters as a "known low-risk enumeration
surface" and concluded they should stay, on the reasoning that an in-process attacker
already has FFI reach so enumeration yields no new capability. That note is **superseded**.
The getters/exports are removed because they were never designed (no plan or story
specified them), had **zero production consumers** (the only NAPI consumer was a single
tautological SDK test asserting `handle.instanceId === scp.instanceId`; UniFFI had none),
and are **not affinity-load-bearing** (the inherent method + `check_handle` do all the
work). Removing an undesigned, unconsumed, non-load-bearing surface is strictly better
than retaining it — the "no new capability" argument justified keeping it but never
required it. The history is preserved here so future reviewers see the reversal and its
rationale rather than re-litigating. PR #1690 retro LOW (original note); superseded by the
per-handle `instanceId` removal.

### `check-no-bridge-globals.sh` widened to function-local sharing primitives (PR #1699 review follow-up)

The original ratchet walker ignored any `static` declaration at brace depth > 0 — the rationale was that function-local statics are "naturally scoped." A PR #1699 review correctly rejected that framing for the sharing primitives: a `static NETWORK: OnceLock<Mutex<…>>` inside a helper fn has the same `'static` lifetime, same single-init semantics, and same cross-invocation process-global behavior as a module-level one. Function scope changes only the namespace, not the sharing semantics.

The walker now scans function-local `static` declarations too, but only when their type starts with or contains one of the process-global sharing primitives — `OnceLock<…>`, `LazyLock<…>`, `Mutex<…>`, `RwLock<…>`, `parking_lot::Mutex<…>`, or `parking_lot::RwLock<…>`. These get a `COUNT_FN_LOCAL` tag (still counted against the same per-bridge ratchet total as module-level globals) or `ALLOW` if their name is on the allowlist. Function-local statics of naturally function-scoped types — atomics (`AtomicU64`, `AtomicBool`, …), `Cell`, `RefCell`, `std::sync::Once` init guards, thread-local macros — remain ignored.

The `NETWORK` slot in `crates/scp-ffi/napi/src/testing.rs` — a function-local `OnceLock<Mutex<Option<FullStackNetwork>>>` used by the cross-test-file full-stack harness — is allowlisted by name because the `testing` module is feature-gated behind `allow_in_memory_custody` and is never compiled into production builds. The doc-comment on the declaration carries the full rationale. Any future function-local sharing static in a bridge must either move onto the per-bridge instance struct or extend the allowlist with the same kind of justification; bumping the ratchet count alone is not a valid fix.
