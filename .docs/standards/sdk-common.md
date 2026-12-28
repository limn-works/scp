# SDK Common Standards

Cross-language coding standards for all SCP SDK implementations. Every language-specific standards file references this document. For project structure, FFI strategy, naming conventions, versioning, and conformance testing, see `.docs/scaffold/shared.md`.

## Error Hierarchy

All SDKs implement the same error hierarchy. Language-specific idioms (exceptions, Result types, error interfaces) differ, but the categories are identical.

```
ScpError (root)
├── IdentityError        — Identity creation, resolution, key rotation failures
├── ContextError         — Context lifecycle (create, join, leave, close) failures
├── UcanPermissionError  — UCAN capability validation failures (avoids shadowing `builtins.PermissionError` in Python and the global `PermissionError` in TypeScript)
├── CryptoError          — Encryption, decryption, signature failures
├── TransportError       — Network, relay, connection failures
├── OutletError          — Outlet registration, invocation, verification failures
├── ValidationError      — Input validation, schema, parameter failures
├── StorageError         — Persistent-storage operation failures (SCP-STORAGE range)
├── AttestationError     — Device and identity attestation failures (SCP-ATTEST range)
├── McpError             — MCP protocol and tool-invocation failures (SCP-MCP range)
├── GovernanceError      — Context governance proposal and voting failures (SCP-GOV range)
└── EconomyError         — Payment, budget, and economic-policy failures (SCP-ECON range)
```

### Error requirements

- Every error includes a human-readable message and a machine-readable error code
- Error codes are stable across SDK versions (for programmatic handling)
- Errors propagate context: what failed, why, and what to do about it
- Crypto errors never leak key material or internal crypto state in messages

### Error code format

`SCP-{CATEGORY}-{NUMBER}` where category matches the hierarchy above:

| Category prefix | Range |
|-----------------|-------|
| `SCP-IDENT-` | 1000-1999 |
| `SCP-CTX-` | 2000-2999 |
| `SCP-PERM-` | 3000-3999 |
| `SCP-CRYPTO-` | 4000-4999 |
| `SCP-TRANS-` | 5000-5999 |
| `SCP-OUTLET-` | 6000-6999 |
| `SCP-VALID-` | 7000-7999 |
| `SCP-STORAGE-` | 8000-8999 |
| `SCP-ATTEST-` | 9000-9999 |
| `SCP-MCP-` | 10000-10999 |
| `SCP-GOV-` | 11000-11999 |
| `SCP-ECON-` | 12000-12999 |
| `SCP-SAGA-` | 13000-13999 |

**The `SCP-IDENT-` band is partitioned between two identity models.** `SCP-IDENT-1000` through `SCP-IDENT-1099` are allocated against the superseded identity model, and the shipped bridge constants in `crates/scp-ffi/common/src/error_codes.rs` occupy 1000 through 1063 of that sub-block, 1063 being the `OperatorIdentityUnavailable` row below. **`SCP-IDENT-1100` through `SCP-IDENT-1199` are the inception-derived key-event-log model's**, and `03-identity.md` §3.10.10 registers every `IdentityError` variant inside that sub-block, currently 1100 through 1139 with 1123 through 1126 retired; the bridge constants ship 1100 and 1116 from it. A redesign variant reusing a number from the first sub-block would fire a caller's handler for a condition it never named, so the two sub-blocks stay disjoint and the first is retired rather than reused as the superseded model's code leaves the tree.

### Registered SCP-SAGA- codes (cross-context tool-invocation saga, §6.2.4)

The `SCP-SAGA-` band (`13000-13999`, ADR-049 §3a) is partitioned into
sub-blocks by *which layer* raises the error, so a code is unique to one
distinct condition and `grep`-disambiguates a log line to a single call site.
`check-error-codes.sh` only range-checks the band; uniqueness within the band
is maintained by keeping each distinct error's number disjoint from every other
distinct error's number. When adding a new error, take the next free number
**inside the owning sub-block** — never reuse a number assigned to a different
condition, even across files.

| Sub-block | Owner | Purpose |
|-----------|-------|---------|
| `13000-13009` | `scp-protocol` `cross_context_saga.rs` | Saga-type signing / verification (pure, sync) |
| `13010-13099` | `scp-runtime` saga handler + supervisor FSM | Prepare / Commit / Abort phase coordination |
| `13100-13999` | *(reserved)* | Future cross-context saga families |

Within `13010-13099`, the handler (`actor/handlers/saga.rs`, the per-context
authorization + freshness + Commit-B execute/settle path) holds `13010-13049`,
and the supervisor (`supervisor/supervisor.rs`, the cross-actor FSM driver)
holds `13050-13099`, so the two layers never contend for the same number.

| Code | Layer | Condition |
|------|-------|-----------|
| `SCP-SAGA-13000` | protocol | Canonical preimage construction exceeded the length-prefix ceiling |
| `SCP-SAGA-13001` | protocol | Saga signature failed verification |
| `SCP-SAGA-13002` | protocol | Malformed P-256 verifying key |
| `SCP-SAGA-13010` | handler | Caller lacks `outlet:interface` capability (outbound) |
| `SCP-SAGA-13011` | handler | Caller not in outbound `allowed_callers` |
| `SCP-SAGA-13012` | handler | `ucan_proof_id` not resolvable in target proof store, or `null` for an outlet whose registration declares a capability |
| `SCP-SAGA-13013` | handler | UCAN re-validation failed (confused-deputy re-bind) |
| `SCP-SAGA-13014` | handler | `target_context_id` mismatch |
| `SCP-SAGA-13015` | handler | Inbound policy requires a spending UCAN; the saga envelope carries no §19.5 spending capability, so every saga invocation of such an interface is refused |
| `SCP-SAGA-13016` | handler | Tool not found in target registry |
| `SCP-SAGA-13017` | handler | Input schema specificity floor not met |
| `SCP-SAGA-13018` | handler | Invocation timestamp outside §9.14 skew tolerance |
| `SCP-SAGA-13019` | handler | Invocation nonce already seen in target dedup cache (replay) |
| `SCP-SAGA-13020` | handler | Incoming chain depth reaches the depth budget of the invoked outlet's kind (`max_chain_depth` for Query, `max(1, max_chain_depth / 2)` for Action) |
| `SCP-SAGA-13021` | handler | Input does not conform to registered schema |
| `SCP-SAGA-13022` | handler | Prepare-B — a Query-origin UCAN chain presented at an Action outlet (chain amplification, slug `amplification-violation`) |
| `SCP-SAGA-13023` | handler | Per-interface §6.2.0.2 rate limit exceeded |
| `SCP-SAGA-13024` | handler | Per-caller §6.2.0.2 rate limit exceeded |
| `SCP-SAGA-13025` | handler | Caller role not in inbound `allowed_source_roles` |
| `SCP-SAGA-13026` | handler | Per-interface §6.2.0.2 INBOUND rate limit exceeded at Prepare-B |
| `SCP-SAGA-13027` | handler | Configured inbound rate exceeds the cache-eviction-safe ceiling (§6.2.4 sizing-vs-ceiling) |
| `SCP-SAGA-13030` | handler | Commit-B reserve found no staged cross-context invocation |
| `SCP-SAGA-13031` | handler | Commit-B settle found no staged cross-context invocation |
| `SCP-SAGA-13032` | handler | Commit-B tool output is not valid JSON |
| `SCP-SAGA-13033` | handler | Commit-B receipt output JCS canonicalization failed |
| `SCP-SAGA-13034` | handler | Commit-B receipt signing failed |
| `SCP-SAGA-13035` | handler | Commit-B receipt serialization failed |
| `SCP-SAGA-13036` | handler | Divergence-marker signing failed |
| `SCP-SAGA-13037` | handler | Divergence-marker serialization failed |
| `SCP-SAGA-13038` | handler | Saga phase reached the wrong dispatch helper |
| `SCP-SAGA-13050` | supervisor | Initiator is not a member of the named caller context (caller-axis authorize-before-reserve) |
| `SCP-SAGA-13051` | supervisor | Prepare — `CrossContextOutletInvocation` reached `start_saga` without an executor context |
| `SCP-SAGA-13052` | supervisor | Prepare-A — caller context is not a co-resident actor |
| `SCP-SAGA-13053` | supervisor | Prepare-B — target context is not a co-resident actor |
| `SCP-SAGA-13054` | supervisor | Commit — `CrossContextOutletInvocation` reached `start_saga` without an executor context |
| `SCP-SAGA-13055` | supervisor | Commit-B — target context is not a co-resident actor |
| `SCP-SAGA-13056` | supervisor | Commit-B — executor already consumed but no output stashed (coordinator bug) |
| `SCP-SAGA-13057` | supervisor | Commit-B — the target's outlet failed; the saga aborts and the caller receives the outlet's `SCP-OUTLET-*` error, wrapped by the caller's context (spec 05 §5.4.4), not this code |
| `SCP-SAGA-13058` | supervisor | Commit-B — tool output is not serializable |
| `SCP-SAGA-13059` | supervisor | Commit-A — no held reservation and witness absent (Commit-A did not durably land) |
| `SCP-SAGA-13060` | supervisor | Commit-B settle — target context is not a co-resident actor |
| `SCP-SAGA-13061` | supervisor | Commit-A — caller context is not a co-resident actor |
| `SCP-SAGA-13062` | supervisor | No established interface for the (caller, target, tool) triple (target-axis authorize-before-reserve) |
| `SCP-SAGA-13063` | supervisor | Commit — target receipt missing for saga |
| `SCP-SAGA-13064` | supervisor | Commit — target receipt signature invalid |
| `SCP-SAGA-13065` | supervisor | `NeedsRepair` terminal — Commit-retry exhausted; saga diverged and requires operator repair (carries `saga_id`) |
| `SCP-SAGA-13066` | supervisor | `Busy` terminal — participant context set overlaps an in-flight saga (per-participant-context-set gating, §5.15.4) |
| `SCP-SAGA-13067` | supervisor | Generic saga terminal abort with no specific sub-code (e.g. Prepare-phase 30s timeout, journal I/O failure) — the message string carries the specific cause |
| `SCP-SAGA-13068` | supervisor | `ParticipantUnavailable` — Prepare-phase abort: participant actor unavailable to complete the Prepare exchange — inbox closed/terminated (transient, retryable) |
| `SCP-SAGA-13069` | handler | Prepare-B (unary or streaming) — the invocation guard's caveat layer denied the call (time-box, value caveat or caveat counter) on the token the target resolved |
| `SCP-SAGA-13070` | handler | Prepare-A (unary or streaming) — the request input's canonical encoding exceeds `OutboundPolicy.max_payload_bytes`, or the input has no canonical encoding |
| `SCP-SAGA-13071` | handler | Commit-B — the response's canonical encoding exceeds `InboundPolicy.max_response_bytes` (the saga aborts; escrow voided, no leaf); in a stream, the terminal chunk code of the first chunk that would take the canonical bytes of every payload the target forwards (data values, the end aggregate, progress notes, error messages) past the limit. The message carries the limit, not the refused length |
| `SCP-SAGA-13072` | handler | Commit-B — `OutboundPolicy.require_provenance` is set and the target cannot produce a receipt that verifies (the saga aborts; escrow voided, no leaf); in a stream, the terminal chunk code of a chunk whose signature does not verify under the operator key |

### Registered SCP-OUTLET- codes: the 6100-6199 sub-block (outlet error taxonomy, §5.4.4)

Within the `SCP-OUTLET-` band (`6000-6999`) the **`6100-6199` sub-block** is the
compact outlet-error taxonomy defined by spec §5.4.4. Unlike the free-form
remainder of the band, this sub-block is a **registry**: the single source of
truth is `crates/scp-protocol/src/context/outlets/error_codes.rs`, where every
allocated code is a `pub const CODE_* = "SCP-OUTLET-61NN"` constant (collected in
the `ALL_CODES` array). The taxonomy is deliberately *compact* — roughly one to
two codes per class — because fine-grained distinctions are carried by a
dot-separated **slug**, not by minting new codes. New failure conditions become
new slugs under an existing code; a new *code* is minted only when a condition
needs a distinct machine-actionable number.

Every `OutletError` carries exactly one of **eight** root classes
(`OutletErrorClass`, defined in `outlets/errors.rs`). Each class owns a
contiguous decimal sub-range inside `6100-6199`:

| Class | Code sub-range | Meaning |
|-------|----------------|---------|
| `Protocol` | `6100-6109` | Registration, validation, classification, session-lifecycle violations |
| `Authorization` | `6110-6119` | UCAN / caveat / capability / attenuation / amplification denials |
| `Input` | `6120-6129` | Input schema, size, type, range violations |
| `Execution` | `6130-6139` | Handler panic, timeout, non-determinism, credit / stream exhaustion, cancel-ack timeout |
| `Output` | `6140-6149` | Output schema, size, serialization violations |
| `Economic` | `6150-6159` | Budget, insufficient funds, adapter failure, pricing, escrow overflow |
| `Transport` | `6160-6169` | Relay unavailable, cross-context bridge failure, rate limiting, concurrency caps |
| `Governance` | `6170-6179` | Deregistration, suspension, ceiling exceeded, active consequence |

The reserved tail `6180-6199` and every intra-class gap (`6111`, `6134`, …) are
**unallocated**: `error_code_to_class`, `error_code_to_default_slug`, and
`error_code_to_retry_policy` all return "none" for them. Reserving the gaps lets
a future condition that genuinely needs its own code take a stable number
without renumbering. The one cross-class slug is `protocol.interface-spam-cost`,
which carries a `protocol.` prefix but maps to the **`Economic`** class (code
`SCP-OUTLET-6150`) — the fee-insufficient rejection is economic, but the rule
lives at the protocol layer (§6.2.0.1). See spec §5.4.4 for the authoritative
per-code default-slug and retry-policy table.

**Rust code MUST reference the `CODE_*` constants — never a raw
`"SCP-OUTLET-61NN"` string literal.** The registry file is the single place a
raw sub-block literal may appear (it defines the consts, and its `#[cfg(test)]`
module exercises reserved ranges). Everywhere else in Rust — production or test
— the code is named via its `CODE_*` constant. This gives one source of truth
and makes the gate sound-by-construction without any source lexing.

`scripts/check-error-codes.sh` **Phase 4** (SCP-OUT-030) enforces the sub-block.
It is deliberately split by language so each half is sound and trivial:

- **(0) Allocated set.** Extract the allocated `6100-6199` codes from the
  registry's `CODE_*` const definitions (a positive, closed-by-construction
  whitelist).
- **(1a) Rust — no raw literals outside the registry.** Any raw double-quoted
  `"SCP-OUTLET-61NN"` literal in *any* `.rs` file except the registry — test or
  not — is a violation. Because no raw literal exists elsewhere, the check needs
  **no** `#[cfg(test)]`/comment discrimination (no brace-counting, no lexer): it
  is a plain grep. A rare legitimate exception (a code named in a block/doc
  comment, or a fixture that genuinely needs a reserved literal) opts out with
  an `SCP-CODE-OK:` marker on the line.
- **(1b) SDK bindings — allocated-set membership.** The language SDKs
  (Kotlin/Swift/Python/TypeScript) legitimately *restate* the codes as string
  literals and cannot reference the Rust consts, so every restated literal must
  be in the allocated set. This is a genuine cross-language drift check that
  `cargo test` cannot provide. SDK **test** files are excluded by path glob
  (never by comment/brace parsing).
- **(3) Class list.** The 8 `OutletErrorClass` variants are printed on every run
  for operator legibility. This is a printout only.

The "every allocated code maps to a class" invariant is **not** re-checked in
shell (parsing a compile-time `match` with awk would be redundant and could only
rot). It is enforced soundly in Rust, in `error_codes.rs`: the exhaustive
`error_code_to_class` match, plus two unit tests —
`all_codes_lists_exactly_the_defined_code_constants` (every defined `CODE_*` is
in `ALL_CODES`) and `every_allocated_code_resolves_class_default_slug_retry_policy`
(every `ALL_CODES` entry resolves to a class/slug/retry) — together pin it at
compile/test time.

Adding a code is therefore a single edit: add its `pub const CODE_*` to the
registry (which, by construction, expands the allowed set) and wire it into
`error_code_to_class`. No gate edit is required.

### Outlet error contract (all four SDKs, §5.4.4)

Python, TypeScript, Swift and Kotlin read an outlet error the same way. `tests/conformance/vectors/outlet_error_fixtures.json` holds a case for each rule below, and each SDK's conformance test reads every section of it.

- **Bridge text.** A bridge reports an outlet error as its code and the text `[<code>] <class>: <slug>`, which the napi-rs and PyO3 bridges carry inside their own `[<code>] outlet error: ` and `[<code>] context error: ` envelopes with the same code. The `bridge_envelopes` entry of `tests/conformance/vectors/outlet_error_fixtures.json` states each envelope, and each bridge's test asserts it byte for byte. An SDK builds one of the eight `Outlet*Error` types only when the whole text matches that form: the code is allocated, the class is the wire name of the class that owns the code's range, and the slug matches the §5.4.4 slug regex. Any other text with an `SCP-OUTLET-` code yields the SDK's generic outlet error: the base `OutletError` in Python and TypeScript, and the generated `ScpError.Outlet` in Swift and `ScpException.Outlet` in Kotlin, because those two model the eight classes as a closed sum. The generic error carries the code and the redacted message, and no class, slug, retry, detail or chain. Saga terminals and codes outside the eight class ranges keep their own types and never become one of the eight.
- **Fields the bridge does not carry.** The bridge text carries no retry policy, detail, source chain, pad nonce or registration event id, so an error built from it reports each as absent (`None`, `undefined`, `nil`, `null`), never as a default the producer did not send.
- **Redaction.** The base constructor of each SDK's outlet error passes the message through the email and DID redactor, for every outlet error and saga terminal. The redactor's running time is linear in the text's length, because it reads bridge- and outlet-supplied text: it finds emails in one forward scan, never with a backtracking regular expression, which tries every start in a long run of local-part characters. The `redaction` entries of the fixture file state the result for each SDK. No public API returns the unredacted text; descriptor export, which writes it back, is internal to the SDK and its tests. No object reachable from the error the SDK raises holds the unredacted text either: a translated error chains to the bridge error (Python `__cause__` and `__context__`, Kotlin `cause` and suppressed exceptions, TypeScript `cause`, a Swift `NSError`'s underlying error) only when the redactor changes none of that bridge error's text, so a logged traceback or stack trace prints only redacted text.
- **Descriptor caps.** A descriptor is refused with `SCP-VALID-7005` when any of these fails: the source chain holds at most 16 hops; each hop's `hop_index` equals its slot; each `wrapped_code` matches `SCP-OUTLET-61NN`; each `context_id` is 64 lowercase hex characters; the message is at most 1024 UTF-8 bytes; each detail string is at most 1024 UTF-8 bytes; a backoff's `min` is at most its `max`.

### Registered SCP-CTX- / SCP-CRYPTO- / SCP-TRANS- / SCP-VALID- codes (native registry vs. browser participant)

The native FFI-common registry (`crates/scp-ffi/common/src/error_codes.rs`) is
the Rust materialization of the per-number meanings for the **native** bridges
(`PyO3`, napi-rs, `UniFFI`). The browser participant surface
(`crates/scp-client-wasm/src/error.rs`, plus the `@limn-works/scp-ts-wasm` SDK
wrapper) **cannot** import that registry — the ADR-057 wasm/tokio fence keeps
`scp-client-wasm` off `scp_ffi_common` — so it hand-writes its
`[SCP-{CATEGORY}-{NUMBER}]` literals, which MUST agree with this ledger.

**Scope of the guarantee (be precise — #2144).** Error codes are emitted from
FIVE surfaces: the native registry, the Swift SDK (`bindings/swift/**`), the
Kotlin SDK (`bindings/kotlin/**`), the ts-native SDK (`bindings/typescript/src/**`),
and this ts-wasm surface. `scripts/check-error-codes.sh` machine-checks band
ranges and native-registry uniqueness, but its Phase-2 cross-surface collision
detector has a documented KNOWN LIMITATION: it does **not** inspect the
SDK-wrapper literals (Swift/Kotlin/TS/Python), which "must be reviewed manually
against error_codes.rs to prevent collisions." A **full cross-surface
`SCP-<band>-<n>` union** was computed by hand across all five surfaces, and every
**browser-owned** code registered below was assigned a number **absent from that
union** — i.e. cross-surface-unique as of this change. The ONE deliberate
exception is `SCP-CTX-2095`, whose meaning (pseudonym-registry-empty) is
identical on native + Swift + Kotlin + ts-native + this surface.

This is NOT a claim that *every* SCP code has one meaning across all surfaces:
pre-existing cross-language overlaps predate and are out of scope for #2144 (e.g.
`SCP-VALID-7010`/`7011`/`7012` mean UCAN-validation in the native registry but
are reused by the ts-native SDK's outlet guards for their own validation
conditions; the content path, MIME type and deploy ID validators of every SDK
moved to `SCP-VALID-7500`/`7501`/`7502`, and
`SCP-CTX-2003` is overloaded — see below). #2144 fixes only the browser
participant's own allocations so they stop colliding; the broader cross-language
reconciliation — auditing the full cross-surface namespace and strengthening the
compliance mechanism (`check-error-codes.sh` Phase-2 does not machine-check
SDK-wrapper or match-arm literals; see its documented KNOWN LIMITATION) — is
tracked in discussion #2208, not addressed here.

This table documents the allocation; it is not a new enforcement mechanism. The
scp-client-wasm mapping is additionally guarded by an exhaustive positive
allowlist test in `crates/scp-client-wasm/src/error.rs` (which also pins the
`lib.rs` direct-emitter literals via the shared `WASM_INPUT_VALIDATION_CODE`
constant).

| Code | Owner | Condition |
|------|-------|-----------|
| `SCP-CTX-2001` | native FFI-common registry (also Swift/Kotlin/ts-native SDKs) | Context operation failed (generic) — native meaning; `scp-client-wasm` emits it only for an event or payload that cannot be serialized (`EventLogError::SerializationFailed`, the code the bridges report) |
| `SCP-CTX-2002` | native FFI-common registry | Context not found — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2003` | native FFI-common registry — **cross-surface OVERLOADED (pre-existing, out of #2144 scope)** | native = "Context already exists"; Swift = "message stream already active"; Kotlin = "not a member". NOT reused by `scp-client-wasm` precisely because of this overload |
| `SCP-CTX-2004` | native FFI-common registry | Context creation failed — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2005` | native FFI-common registry | Context join failed — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2009` | native FFI-common registry | Governance execution refused because no earlier Commit recorded the `ModifyCeiling` or `SetEconomicPolicy` proposal; no Commit is sent and no state changes (`ContextError::ProposalNotRecorded`, spec 05 §5.3.2 item 4, spec 19 §19.3) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2010` | native FFI-common registry | A parent refused to record or execute a `CreateChildContext` whose proposal carries no `child_params` hashing to its `match_hash`; no Commit is sent and no state changes (`ContextError::ChildParamsUnmatched`, spec 05 §5.9.1 item 7, §5.13.2 item 2 (a)) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2029` | native FFI-common registry | A parent refused to record or execute a `CreateChildContext` whose `c_child` ceiling holds capabilities its own ceiling does not cover; no Commit is sent and no state changes (`ContextError::ChildCeilingExceedsParent`, spec 05 §5.13.2 item 2 (a), §5.3.1) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2040` | native FFI-common registry | Context operation error (native `CTX_2040`) — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2047` | native FFI-common registry | A parent refused to record or execute a `CreateChildContext` whose `c_child` does not list it among `parents`; no Commit is sent and no state changes (`ContextError::ChildParentNotListed`, spec 05 §5.13.2 item 2 (a)) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2048` | native FFI-common registry | A child creation proposal's `child_params` fail spec 05 §5.9.1 check 3, and the proposal is not recorded (`ProposalInputError::ChildParams`) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2082` | `scp-client-wasm` (browser participant) | Unknown / not-held context (`ClientError::UnknownContext`) |
| `SCP-CTX-2083` | `scp-client-wasm` (browser participant) | Context already exists in this client (`ClientError::ContextAlreadyExists`) — browser-owned; does NOT reuse the overloaded native `2003` |
| `SCP-CTX-2084` | `scp-client-wasm` (browser participant) | Unsupported membership change — a received Commit removes a member (out of ADR-057 Slice 2 convergent scope) (`ClientError::UnsupportedMembershipChange`) |
| `SCP-CTX-2085` | `scp-client-wasm` (browser participant) | Driver invariant violation / malformed driver argument (`ClientError::Driver`) |
| `SCP-CTX-2086` | `scp-client-wasm` (browser participant) | No retained pending join material — join must reconstruct from the durable snapshot (`ClientError::NoPendingJoinMaterial`). (Sits at 2086 because 2080/2081 are taken by the Kotlin SDK.) |
| `SCP-CTX-2095` | native FFI-common registry + Swift + Kotlin + ts-native + `scp-client-wasm` (**shared meaning, all surfaces**) | Pseudonym registry empty — peers have not announced routing IDs (§9.10.4); native `ContextError::PseudonymRegistryEmpty`, browser `ClientError::PseudonymRegistryEmpty` |
| `SCP-CTX-2138` | native FFI-common registry | Operation refused because the owning Supervisor began shutdown or dropped (`ContextError::SupervisorShutDown`, ADR-049 Decision 16 items 2 and 4) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2139` | native FFI-common registry | Outlet stream or streaming saga that the Supervisor had opened, dropped unregistered because bridge shutdown began; the operation had started (ADR-049 Decision 16 item 2) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2140` | native FFI-common registry | Encrypt refused because a sender-key distribution of the current epoch to a current member has no accepted publish (`ContextError::SenderKeyDistributionPending`, spec 09 §9.16.9 step 5); the send succeeds once a relay accepts the distribution — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2141` | native FFI-common registry | Encrypt refused because a sender-key rotation that a membership or access change owes has not landed (`ContextError::SenderKeyRotationPending`, spec 09 §9.16.9 "A rotation that fails"); the governance timer retries the rotation and the send succeeds once it lands — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2142` | native FFI-common registry | Governance execution refused because the approved proposal's action does not hash to its stored identifier (`ContextError::ProposalIdMismatch`, ADR-031 acceptance criterion 7 as ADR-066 amends it); the action is neither executed nor recorded and the proposal leaves the approved set — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2143` | native FFI-common registry | Signer refused because the context's ceiling in effect lacks `governance:vote`: an `AddSigner`, the creation of a `Threshold` context, or a `ModifyCeiling` under `Threshold` that drops it (`ContextError::CeilingExcludesSignerCapability`, ADR-031 §6 amendment) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2144` | native FFI-common registry | Governance action refused because the context's governance model is not one the action's row of the model table permits: `AddSigner`, `RemoveSigner`, `ModifyThreshold` or `ReconfigureGovernance` outside `Threshold` (`ContextError::GovernanceModelForbidsAction`, ADR-031 §6 amendment) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2145` | native FFI-common registry | Import or restore refused a snapshot whose role state breaks a rule its genesis params or governance model set (`ContextError::RoleStateRejected`, spec 07 §7.2.2) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2146` | native FFI-common registry | Governance execution refused because a proposal decided under the `Majority` model holds fewer than `floor(eligible / 2) + 1` approvals from the members holding `governance:vote` (`ContextError::MajorityFloorNotMet`, spec 07 §7.3.1.1) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2149` | native FFI-common registry | A context's genesis parameters have no RFC 8785 form `c`, or bytes offered as `c` fail its acceptance checks (`ContextError::GenesisParamsRefused`, spec 05 §5.12.3.5) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2152` | native FFI-common registry | A Welcome join, an import or a restore refused the MLS group because its `scp_context_params` (`0xFF02`) extension fails the binding check against the presented context (`ContextError::ContextBindingRefused`, spec 05 §5.13.3 rules 1-10); nothing is installed — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2153` | native FFI-common registry | A received Commit was refused before merge because its `GroupContextExtensions` proposal changes a genesis field of the `0xFF02` extension (`ContextError::GenesisExtensionChanged`, spec 05 §5.13.3 rule 11) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2154` | native FFI-common registry | A received Commit was refused before merge because its `GroupContextExtensions` proposal drops the `0xFF02` extension (`ContextError::ContextExtensionRemoved`, spec 05 §5.13.3 rule 11) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2155` | native FFI-common registry | A received Commit was refused before merge because the `0xFF02` extension its `GroupContextExtensions` proposal carries, or the one it replaces, does not decode (`ContextError::CommitContextExtensionUndecodable`, spec 05 §5.13.3 rules 1 and 11) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2156` | native FFI-common registry | A received Commit was refused before merge because its `GroupContextExtensions` proposal changes the group's `RequiredCapabilities` or leaves no context extension type of a known rule set (`ContextError::GroupContextExtensionsRefused`, spec 05 §5.13.3 rule 11) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2157` | native FFI-common registry | A received Commit was refused before merge because the `0xFF02` extension its `GroupContextExtensions` proposal carries commits `genesis_hash`, `context_leaf_index`, `context_leaf_key`, `join_key_hash`, `operator_set_hash`, `governance_epoch`, `governance_actor` or `context_update_run` other than rule 11 derives (`ContextError::CommitRunningFieldsRefused`, spec 05 §5.13.3 rule 11, §5.16.3 "Reserved fields") — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2148` | native FFI-common registry | Context creation refused a non-empty genesis `outlets` list: a header carries no body to seed a registry (`ContextError::GenesisOutletsUnsupported`, spec 05 §5.12.3.5; SCP-342 accepts them) — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2147` | native FFI-common registry | `context_subscribe` refused because the `UniFFI` bridge has no path that delivers a context's messages to a listener; raised only by the `UniFFI` bridge (Swift, Kotlin) until RCTX-042 routes subscribe through the member client — NOT emitted by `scp-client-wasm` |
| `SCP-CTX-2150` | native FFI-common registry | Absence claim refused: the context's event log holds the claimed event at its `sequence`, so no absence proof exists (`EventLogError::AbsenceProofForPresentEvent`, mapped by `scp_protocol::error_codes::classify_event_log_error` in every bridge and in `scp-client-wasm`); the SDKs class it as a context error by its `SCP-CTX-` prefix (Python, TypeScript, TypeScript-wasm) or its `ScpError.Context` case (Swift, Kotlin) |
| `SCP-CTX-2151` | native FFI-common registry | Inclusion proof or checkpoint refused: the context's event log holds no leaf; an absence claim on an empty log is provable (`EventLogError::EmptyLog`, mapped by `scp_protocol::error_codes::classify_event_log_error` in every bridge and in `scp-client-wasm`); the SDKs class it as a context error by its `SCP-CTX-` prefix (Python, TypeScript, TypeScript-wasm) or its `ScpError.Context` case (Swift, Kotlin) |
| `SCP-CTX-2158` | `scp-client-wasm` (browser participant) | A browser node-list refresh was asked for while another refresh over the same client's node inbox runs (`ClientError::NodeListRefreshInFlight`, spec 09 §9.6.3 "The fetch") — browser-owned |
| `SCP-CTX-2159` | `scp-client-wasm` (browser participant) | The browser client was closed: a node-list refresh in flight at the close, and every refresh after it, is refused (`ClientError::ClientClosed`, spec 09 §9.6.3 "The fetch") — browser-owned |
| `SCP-CTX-2160` | native FFI-common registry | Event-log proof refused: a prune that renumbered the retained events produced the context's log, so no absence claim, inclusion proof or consistency proof holds against any of its heads until SCP-337 keeps the root (`EventLogError::LogRenumberedByPrune`, mapped by `scp_protocol::error_codes::classify_event_log_error` in every bridge and in `scp-client-wasm`; `07-trust-validation-and-capabilities.md` §7.3.1 "A log a renumbering prune produced"); the SDKs class it as a context error by its `SCP-CTX-` prefix (Python, TypeScript, TypeScript-wasm) or its `ScpError.Context` case (Swift, Kotlin) |
| `SCP-IDENT-1138` | `scp-identity` (`IdentityError::ReleasePointerRefused`), the native FFI-common registry (`PyO3`, napi-rs, `UniFFI`; `IDENT_1138`, which every bridge's client construction raises in its identity error class: `IdentityError` on `PyO3`, `ScpNapiError::Identity` on napi-rs and `ScpError::Identity` on `UniFFI`, so each SDK's prefix table reads it as its identity error), and `scp-client-wasm` (browser participant, `ClientError::ReleasePointerRefused`) | The build's `NODE_LIST_POINTER` breaks a bootstrap rule of spec 09 §9.6.3 "The record" or carries a `min_list_sequence` of 0, so neither the node network nor the browser reader is built and the SDK does not start (spec 09 §9.6.4; **shared meaning** across both surfaces) |
| `SCP-CRYPTO-4006` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`), the ts-native, Python and `UniFFI` host custody contracts, and the Kotlin SDK key custody interface | Key not found: the key handle is unknown or its key was destroyed (`PlatformError::KeyNotFound`). A host custody callback signals key-not-found with this code, and the bridge maps a host failure with any other code to `SCP-CRYPTO-4060`. ADR-006's 2026-09-29 amendment fixes this mapping. The Kotlin SDK key custody interface (`AndroidKeyCustody`) throws this code for every key-not-found |
| `SCP-CRYPTO-4010` | native FFI-common registry (also Kotlin SDK) | MLS group create error — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-CRYPTO-4020` | `scp-client-wasm` (browser participant) | Sender-key (§9.16) layer failure (`ClientError::SenderKey`) |
| `SCP-CRYPTO-4040` | `scp-client-wasm` (browser participant) | Convergent committer-timestamp AAD failure — missing or malformed (ADR-057) (`ClientError::Mls(ConvergentTimestampMissing \| ConvergentTimestampMalformed)`) |
| `SCP-CRYPTO-4041` | `scp-client-wasm` (browser participant) | Generic MLS group operation failure — create/add/join/encrypt/decrypt/commit catch-all (`ClientError::Mls(_)`) |
| `SCP-CRYPTO-4060` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Key custody error: a key custody provider or a host custody callback failed for a reason that has no more specific code. Covers every custody failure except `KeyNotFound` (`SCP-CRYPTO-4006`), `PseudonymRejected` (`SCP-IDENT-1055`), `StorageLockHeld` (`SCP-STORAGE-8005`), `StorageClosed` (`SCP-STORAGE-8006`), `AttestationError` (`SCP-ATTEST-9001`), `Unsupported` (`SCP-CRYPTO-4061`), a custody sign past the ADR-049 Decision 7a budget (`CustodyFailureKind::TimedOut`, `SCP-CRYPTO-4062`) and `PushError` (`SCP-TRANS-5080` to `SCP-TRANS-5084`), whether it reaches the bridge as a `PlatformError` or as a `CustodyFailure` (ADR-006 2026-09-29 and 2026-10-12 amendments) |
| `SCP-CRYPTO-4061` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Unsupported platform operation: the backend does not support an optional operation, such as an HSM-backed custody asked for an extractable Ed25519 seed or a signature it cannot make (`PlatformError::Unsupported`, bare or wrapped in a `CustodyFailure`; ADR-006 2026-10-12 amendment) |
| `SCP-CRYPTO-4062` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Key custody timeout: a custody sign did not answer within the ADR-049 Decision 7a budget (`CustodyFailureKind::TimedOut`) (ADR-006 2026-10-11 amendment) |
| `SCP-CRYPTO-4063` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | No key custody is registered for the identity's wrapping key (09-security-model.md §9.16.1); maps from `ContextError::WrappingKeyCustodyUnavailable` |
| `SCP-CRYPTO-4064` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | The stored wrapping key handle is not held by the identity's custody, or the custody's public key differs from the recorded one (§9.16.1); maps from `ContextError::WrappingKeyHandleInvalid` |
| `SCP-CRYPTO-4065` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | The KeyPackage owner's `#active` key does not resolve, so a KeyPackage attestation (§9.7.1) can be neither signed nor checked; maps from `ContextError::AttestationSignerActiveKeyUnresolved` |
| `SCP-CRYPTO-4066` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | The handle offered to sign a KeyPackage attestation is not the owner's resolved `#active` key (§9.7.1); maps from `ContextError::AttestationSignerNotActiveKey` |
| `SCP-CRYPTO-4067` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | A KeyPackage is rejected (§9.7.1): it does not validate, its credential names another identity, it lacks `0xFF01` or `0xFF03`, its `0xFF01` is not a valid HPKE public key (§9.5), or its attestation does not verify against the owner's resolved `#active` key; maps from `ContextError::InvalidKeyPackage` |
| `SCP-CRYPTO-4068` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | A leaf's `0xFF03` attestation body does not decode (§9.5.2); maps from `MlsError::LeafAttestationDecode`, and in the browser from `ClientError::Mls(MlsError::LeafAttestationDecode)` |
| `SCP-CRYPTO-4069` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | Retired: no error maps to it, and the code is not reused. The signer an attested leaf mint takes reports a composite `#active` key by type (§9.5.2 fields 7 and 8), so no signer holds a key of another algorithm |
| `SCP-CRYPTO-4070` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | The signer handed to an attested leaf mint failed to sign; maps from `MlsError::AttestationSign` with any `SignError` but `SignError::Custody`, which reports the custody failure's own code in the native bridges; the browser maps every `ClientError::Mls(MlsError::AttestationSign(_))` here |
| `SCP-CRYPTO-4071` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | A replacement leaf mint was asked of a group whose own leaf carries no `0xFF03` attestation, so it has no identifier and role to copy (§9.7.1); maps from `MlsError::OwnLeafNotAttested`, and in the browser from `ClientError::Mls(MlsError::OwnLeafNotAttested)` |
| `SCP-CRYPTO-4072` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | An in-group signature is rejected under the tree-key arm (§9.7.1), for one `TreeKeyError` variant: no leaf-map entry (`NoEntry`), a closed, stale or contested entry (`Closed`, `Stale`, `Contested`), a signer the leaf does not bind (`SignerMismatch`), a governance record whose `leaf_key_hash` does not name the sender leaf's `signature_key` (`LeafKeyHashMismatch`, `05-contexts.md` §5.9.1), a sender leaf whose `signature_key` is not a composite public key (`LeafKeyInvalid`), a governance proposal or vote signature that does not verify under that key (`LeafSignatureInvalid`), a key id other than `#active` (`NotActive`), a signature that does not verify (`SignatureInvalid`), an inner envelope whose `epoch` field is not the epoch that decrypted it (`EpochMismatch`, §9.8.1), a payload whose signed preimage cannot be encoded (`PreimageUnencodable`), or an inner envelope whose carried `context_id` or `provenance_hash` is not the signed value (`ContextMismatch`, `ProvenanceHashMismatch`) or whose major version is not this implementation's (`VersionIncompatible`, `13-versioning-and-protocol-evolution.md` §13.5); maps from `MlsError::TreeKey`, and in the browser from `ClientError::Mls(MlsError::TreeKey)` |
| `SCP-CRYPTO-4073` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | A leaf map could not be built, read or written, the key positions it is built under are not those the group context commits (`05-contexts.md` §5.13.3), or the merge it rides failed (§9.7.1, "The leaf map"); the group is unchanged. A failure before a received Commit is consumed returns the Commit to the caller; one after it loses the Commit to the group, which recovers the epoch through Welcome-based fast-forward or a group state reset (`23-sync-and-offline-strategy.md` §23.4.1 source 3, §23.5); maps from `MlsError::LeafMap`, and in the browser from `ClientError::Mls(MlsError::LeafMap)` |
| `SCP-CRYPTO-4074` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | A signature is rejected under a class arm that reads the signer's key state (§9.7.1: attestation, log-anchored, content outside the group, or broadcast), for one `ClassArmError` variant: the key cannot be read (`Key`), a watched or retired key is not the signer's `Current` `#active` key at its position (`KeyNotHeld`), the signature does not verify (`SignatureInvalid`), the key state is older than the §9.18.7 freshness bound (`StaleKeyState`), a `Compromised` key has no first-seen record (`CompromisedWithoutFirstSeen`), content under a retired key reached the party at or after its boundary (`AfterBoundary`), or the preimage cannot be built (`PreimageUnencodable`); maps from `ContextError::ClassArm` and from `TrustError::ChallengeRequestClassArm` (a challenge request refused under the attestation arm), and in the browser from `ClientError::ClassArm` |
| `SCP-CRYPTO-4075` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) and `scp-client-wasm` (browser participant) | A member refused to install a tree it did not build (§9.7.1, "a member that installs a tree it did not build"), for one `TreeInstallError` variant: the recorded key positions were refused (`Positions`: a `key_positions_hash` mismatch, a held chain no node served by the Welcome's TTL end, a chain or Contested branch that fails verification, or a ranking or structure the chains do not reproduce), a leaf other than the installer's own fails a key-state-free check (`LeafCheck`), or the tree gives the positions no leaf map (`LeafMap`); the Welcome's group state is deleted; maps from `MlsError::TreeInstall`, and in the browser from `ClientError::Mls(MlsError::TreeInstall)` |
| `SCP-CRYPTO-4076` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`), each bridge's `mlkem1024p384_decapsulate` host helper, and `scp-client-wasm` (browser custody) | A KEM `enc` handed to a custody's `decapsulate` is malformed: not 1,665 bytes, or its P-384 part is not a point (§9.5, ADR-073 decision 7); maps from `PlatformError::InvalidEnc` (`CustodyFailureKind::InvalidEnc`) and `MlKemHostError::InvalidEnc`, and the Swift, Kotlin, Python, TypeScript and browser custodies report it for the same input |
| `SCP-TRANS-5005` | `scp-client-wasm` (browser participant) | Injected outbound `Socket`/`RelaySink` failed to enqueue a relay frame — WebSocket closed / JS exception (`ClientError::Transport`) |
| `SCP-TRANS-5080` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake payload invalid: a received push payload is not the platform's wake signal (`PlatformError::PushError` with `PushFailureKind::WakePayloadInvalid`; ADR-006 2026-10-12 amendment) |
| `SCP-TRANS-5081` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push registration rejected: the relay found the registration's signature, key state or encoding invalid (`PushFailureKind::RegistrationRejected`; ADR-006 2026-10-12 amendment) |
| `SCP-TRANS-5082` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push verifier unavailable: the relay cannot verify a registration's signature yet (`PushFailureKind::VerifierUnavailable`; ADR-006 2026-10-12 amendment) |
| `SCP-TRANS-5083` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push platform unavailable: the relay has no push sender for the registration's platform (`PushFailureKind::PlatformUnavailable`; ADR-006 2026-10-12 amendment) |
| `SCP-TRANS-5084` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push provider failure: the device's push provider (APNs, FCM) failed, such as a failed token registration (`PushFailureKind::ProviderFailed`; ADR-006 2026-10-12 amendment) |
| `SCP-TRANS-5085` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: the instance is shut down (`WakeFailure::ShutDown`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5086` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: the instance holds no supervisor (`WakeFailure::NoSupervisor`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5087` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: the instance holds no local member DID (`WakeFailure::NoLocalIdentity`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5089` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: restoring or reading the persisted contexts failed (`WakeFailure::Restore`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5090` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: a persisted Active context is not resident after the restore (`WakeFailure::Unrestored`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5091` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: listing the Active contexts' relays and routing IDs failed (`WakeFailure::Targets`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5092` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: a suspend or shutdown cancelled the relay dial (`WakeFailure::DialCancelled`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5093` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: one or more contexts' pulls failed, each named with its cause (`WakeFailure::Pull`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5094` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake failed: the 25-second wake deadline expired with nothing delivered (`WakeFailure::DeadlineExpired`; ADR-029 §2 push-wake pull mode step 7) |
| `SCP-TRANS-5096` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake context failed: the context's persisted relay set is empty (`WakePullError::NoRelays`; ADR-029 §2 push-wake pull mode steps 6 and 7) |
| `SCP-TRANS-5097` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake context failed: a relay in the context's relay set was not dialed (`WakePullError::RelayUnavailable`; ADR-029 §2 push-wake pull mode steps 6 and 7) |
| `SCP-TRANS-5098` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake context failed: reading the context's stored `last_relay_contact` failed (`WakePullError::ContactRead`; ADR-029 §2 push-wake pull mode steps 6 and 7) |
| `SCP-TRANS-5099` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake context failed: the Phase 1 query on a relay of the context's relay set failed (`WakePullError::Query`; ADR-029 §2 push-wake pull mode steps 6 and 7) |
| `SCP-TRANS-5100` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake context failed: writing the context's `last_relay_contact` after Phases 2 and 4 failed (`WakePullError::ContactWrite`; ADR-029 §2 push-wake pull mode steps 6 and 7) |
| `SCP-TRANS-5101` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push wake context failed: the actor reached no verdict on a blob of the context's buffer, so the context keeps its stored `last_relay_contact` (`WakePullError::Undelivered`; ADR-029 §2 push-wake pull mode steps 6 and 7) |
| `SCP-TRANS-5102` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Reconnect context failed: no `last_relay_contact` is stored for the context, so no tier was classified and `needs_reconnect` stays set; the other contexts reconnect (`ContextReconnectResult::failure_code`; ADR-029 Implementation) |
| `SCP-TRANS-5103` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Reconnect context failed: reading the context's stored `last_relay_contact` failed, so no tier was classified and `needs_reconnect` stays set; the other contexts reconnect (`ContextReconnectResult::failure_code`; ADR-029 §2 sync-state keys and Implementation) |
| `SCP-TRANS-5104` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push registration unavailable: `push_enable` or `push_disable` was called, and the device has no `#active` signing key to sign a `PushRegistration` or `PushDeregistration` with, so the export returned before it called the provider, addressed any relay or recorded anything (`PushRegistrationError::SigningKeyUnavailable`; `10-infrastructure-and-self-hosting.md` §10.7.1 step 3). Story PUSH-037 deletes the stub that returns it; the code is then retired and never reused |
| `SCP-TRANS-5105` | native FFI-common registry (`PyO3`, napi-rs, `UniFFI`) | Push not enabled: `push_handle_wake` was called on an instance that holds no enabled push platform, so it called no `handle_notification`, checked no payload and opened no relay connection (`WakeError::NotEnabled`; ADR-025 acceptance criterion 4, ADR-027 acceptance criterion 10) |
| `SCP-TRANS-5106` | `scp-client-wasm` (browser participant) | A page of the reconnect catch-up of one routing ID ended in an error, and the error names the routing ID: the node answered the page's `QUERY` with `ERR`, or the page held more blobs than its `limit` or fewer distinct (`stored_at`, `blob_id`) pairs above the previous cursor than its `query_complete` `count` (`09-security-model.md` §9.10.2, "The page walk"; `ClientError::CatchUpPageFailed`) |
| `SCP-TRANS-5010` | native FFI-common registry (also Kotlin SDK) | Transport subscription error — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-VALID-7010` | native FFI-common registry (**pre-existing cross-language overlap**: reused by the ts-native SDK's outlet guards for their own validation conditions) | UCAN token validation error — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-VALID-7011` | native FFI-common registry (**pre-existing cross-language overlap** with the ts-native SDK's outlet guards) | UCAN mint validation error — native meaning; NOT emitted by `scp-client-wasm` |
| `SCP-VALID-7500` | SDK-wrapper content guard (**one meaning in every SDK**; never minted by a bridge). Swift SDK: `Governance.swift`. Kotlin SDK: `Types.kt`. Python SDK: `scp_sdk/context.py`. ts-native SDK: `src/context.ts` | A content path breaks the spec 18 §18.11.9 rule `ContentPath::new` applies; raised before any bridge call by the asset publishes and the site projection's `index_path` (SCP-297). The message names the rule |
| `SCP-VALID-7501` | SDK-wrapper content guard (**one meaning in every SDK**; never minted by a bridge). Swift SDK: `Governance.swift`. Kotlin SDK: `Types.kt`. Python SDK: `scp_sdk/context.py`. ts-native SDK: `src/context.ts` | A MIME type breaks the spec 18 §18.11.9 rule `MimeType::new` applies; raised before any bridge call by the asset publishes (SCP-297). The message names the rule |
| `SCP-VALID-7502` | SDK-wrapper content guard (**one meaning in every SDK**; never minted by a bridge). Swift SDK: `Governance.swift`. Kotlin SDK: `Types.kt`. Python SDK: `scp_sdk/context.py`. ts-native SDK: `src/context.ts` | A deploy ID breaks the spec 18 §18.11.9 rule `validate_deploy_id` applies; raised before any bridge call by the asset publishes, the deploy commit and the deploy rollback (SCP-297). The message names the rule |
| `SCP-VALID-7028` | `scp-client-wasm` (browser participant) | Browser participant wire/input (de)serialization or byte-shape validation failure — `ClientError::Codec` (MLS wire codec) plus the wasm free-function input validators (`requestId`/`operatorPk`/`caveatsBinding` length, `OutletStreamChunk` decode, event-log & wrapping-key MessagePack serde). Emitted via the shared `WASM_INPUT_VALIDATION_CODE` constant |
| `SCP-VALID-7029` | `scp-client-wasm` (browser participant) | Frame content type did not match its relay channel — §9.10.4 mis-routed frame, defense-in-depth (`ClientError::ChannelContentMismatch`) |
| `SCP-VALID-7025` | `@limn-works/scp-ts-wasm` (browser SDK wrapper) | wasm module not initialized — `initScp()` (or `ScpBrowserClient.connect`) must be awaited before constructing/using a client |
| `SCP-VALID-7026` | `@limn-works/scp-ts-wasm` (browser SDK wrapper) | `WebSocketRelaySocket` (the managed transport) passed to `create()` instead of `ScpBrowserClient.connect()` — it would be left unattached |
| `SCP-VALID-7081` | SDK-wrapper native-loader guard (**one meaning in every SDK that loads a native bridge**; never minted by a bridge). ts-native SDK: `src/internal/native.ts`. Python SDK: `scp_sdk/_extension.py` | No native bridge is installed for the platform; in the ts-native SDK, no napi addon package resolves; in the Python SDK, no `scp_sdk._scp_core` extension file is present. The only native-load failure a test skip guard may treat as absence |
| `SCP-VALID-7140` | native FFI-common registry | Recovery or custody-migration concurrency cap reached; back off and retry |
| `SCP-VALID-7141` | Swift SDK (`Governance.swift`) | Site hostname is empty |
| `SCP-VALID-7142` | Swift SDK (`Governance.swift`) | Site hostname exceeds 253 characters |
| `SCP-VALID-7143` | native FFI-common registry | A challenge request or response exceeds its size bound (`TrustError::ResponseTooLarge`) |
| `SCP-VALID-7144` | native FFI-common registry | Two capability definitions with one URI disagree (`TrustError::DefinitionEquivocation`) |
| `SCP-VALID-7146` | native FFI-common registry | The challenger cannot grade now and the attempt is not used: every grading permit is held, or an evaluator's reserve refused the call for its rate limit or budget; resubmit the attempt (`TrustError::GradingCapacityExhausted`) |
| `SCP-VALID-7147` | native FFI-common registry | An identifier is not the canonical spelling of its key (`TrustError::NonCanonicalIdentifier`, `AdmissionError::NonCanonicalIdentifier`) |
| `SCP-VALID-7148` | native FFI-common registry | A context names more than `MAX_CAPABILITY_REQUIREMENTS_PER_CONTEXT` capability requirements (`AdmissionError::TooManyCapabilityRequirements`) |
| `SCP-VALID-7149` | native FFI-common registry | A grading's lease expired or was replaced before its commit; nothing was written (`TrustError::GradingLeaseLost`) |
| `SCP-VALID-7150` | native FFI-common registry | A capability requirement breaks a shape rule of spec 07 §7.3.4.4 (`AdmissionError::InvalidRequirement`) |
| `SCP-VALID-7151` | native FFI-common registry | The challenger's last challenge to this subject for this capability is inside its window; retry at that challenge's `expires_at` (`TrustError::ChallengeWindowOpen`, spec 07 §7.3.4 step 1) |
| `SCP-VALID-7152` | Swift SDK (`Governance.swift`) | Site `deployRetentionCount` is outside 1 to 8 |
| `SCP-VALID-7153` | native FFI-common registry | An attempt was graded at or before its challenge's `created_at`; resubmit it at `created_at + 1` (`TrustError::ChallengeNotYetGradable`, spec 07 §7.3.4 step 3) |
| `SCP-VALID-7160` | native FFI-common registry | A node list holds fewer or more URLs in `entries` or `bootstrap` than `09-security-model.md` §9.6.3 "The record" allows: 3 to 16 entries, 1 to 15 bootstrap URLs (`NodeListRuleError::Count`) |
| `SCP-VALID-7161` | native FFI-common registry | A node list URL is longer than `MAX_NODE_URL_BYTES`, 128 bytes (`NodeListRuleError::TooLong`) |
| `SCP-VALID-7162` | native FFI-common registry | A node list URL is not a node URL (`NodeListRuleError::NotNodeUrl`) |
| `SCP-VALID-7163` | native FFI-common registry | A node list URL is not written in its canonical form, spec 09 §9.18.2 (`NodeListRuleError::NotCanonical`) |
| `SCP-VALID-7164` | native FFI-common registry | A node list entry's host is an address literal `check_global` refuses (`NodeListRuleError::LocalEntry`) |
| `SCP-VALID-7165` | native FFI-common registry | A node list bootstrap URL's host is a host name, not an address literal (`NodeListRuleError::BootstrapHostName`) |
| `SCP-VALID-7166` | native FFI-common registry | A node list bootstrap URL's host is an address literal `check_global` refuses (`NodeListRuleError::LocalBootstrap`) |
| `SCP-VALID-7167` | native FFI-common registry | A node list names one URL twice in `entries` or in `bootstrap` (`NodeListRuleError::Repeated`) |
| `SCP-VALID-7168` | native FFI-common registry | A node list lists a URL out of strictly ascending byte order (`NodeListRuleError::Order`) |
| `SCP-VALID-7169` | native FFI-common registry | Two URLs of one node list name one node: one port, one path, and one host name or one address as `check_global` judges it (`NodeListRuleError::SameNode`) |
| `SCP-VALID-7082` | SDK-wrapper native-loader guard (**one meaning in every SDK that loads a native bridge**; never minted by a bridge). ts-native SDK: `src/internal/native.ts`, `src/scp.ts`. Python SDK: `scp_sdk/__init__.py`, `scp_sdk/_extension.py`, `scp_sdk/scp.py` | A native bridge is installed and failed to load (`dlopen` error, ABI or architecture mismatch, missing shared library), or it loaded without an export the SDK calls. A test skip guard fails on it |

The browser participant reuses `SCP-CTX-2095` from the shared band — its
condition is semantically identical on all five surfaces. An event-log failure
(`ClientError::EventLog`) is not browser-owned either: the browser reports the
code the native bridges report for its `EventLogError` variant, read from the one
mapping both sides share, `scp_protocol::error_codes::classify_event_log_error`
(`SCP-VALID-7020`, `SCP-VALID-7022`, `SCP-CTX-2001`, `SCP-CTX-2150`,
`SCP-CTX-2151`, or the custody code `custody_failure_code` gives a
`CustodyFailure`). `SCP-VALID-7022` is the code of a verify claim the bridge refuses: a missing or malformed claim field, a leaf index at or past the claim's `tree_size`, a `tree_size` past the end of the log, event bytes that are not canonical `rmp_serde(Event)`, or event bytes canonical in the other leaf form than the log holds (`EventLogError::ClaimEventWrongLeafForm`; `07-trust-validation-and-capabilities.md` §7.3.1 "The form of E"). `scp-protocol` holds those codes and both mappings because
the native registry's crate cannot cross the ADR-057 wasm fence; the native
registry defines its constants of the same names as the `scp-protocol` ones.
Every other browser condition took a distinct browser-owned number (`2082-2086`,
`4020/4040/4041`, `5005`, `7028/7029`, and the SDK-wrapper `7025/7026`),
each verified absent from the native/Swift/Kotlin/ts-native union so no
browser-owned code string collides with any other surface as of this change.
Notably `SCP-CTX-2083` (already-exists) does **not** reuse native `2003`, because
`2003` is already overloaded across native/Swift/Kotlin.

### Registered SCP-STORAGE- codes

The `SCP-STORAGE-` band (`8000-8999`) is shared across the storage-selection
layer and several platform/adapter storage backends, so a code is unique to one
distinct condition. `8000` is the storage-selection error (§17.6 "Storage
Selection Is Mandatory"). The remaining numbers are allocated per-owner below;
when adding a new storage code, take the next free number **inside the owning
sub-block** — never reuse a number assigned to a different backend, even across
languages. (This table is documentation of the existing allocation, not a new
enforcement mechanism.)

| Code | Owner | Condition |
|------|-------|-----------|
| `SCP-STORAGE-8000` | selection layer (all bridges) | No storage backend selected (mandatory selection missing) |
| `SCP-STORAGE-8001` | `scp-kt-android` `AndroidStorage` | Storage key not found |
| `SCP-STORAGE-8002` | `scp-kt-android` `AndroidStorage` | Storage operation failed |
| `SCP-STORAGE-8003` | `scp-kt-android` `AndroidStorage` | Key derivation failed |
| `SCP-STORAGE-8004` | selection layer (all bridges) | Selected durable storage backend failed to open |
| `SCP-STORAGE-8005` | selection layer, SDK `shutdown`, and `From<PlatformError>` and `CustodyFailure` translation (all bridges) | Durable storage directory's advisory lock is still held: at open, by another store; at shutdown, by the instance's own store; or `PlatformError::StorageLockHeld` from a custody backend, bare or wrapped in a `CustodyFailure` (§17.6 "One Opener per Durable Directory") |
| `SCP-STORAGE-8006` | `From<PlatformError>` and `CustodyFailure` translation (all bridges) | `PlatformError::StorageClosed`, bare or wrapped in a `CustodyFailure` (§17.6 "One Opener per Durable Directory") |
| `SCP-STORAGE-8007` | node start (all bridges) | Node start configuration invalid; §"Node start error codes" below lists the variants |
| `SCP-STORAGE-8008` | node start (all bridges) | Node start blob storage failed to open, or its directory could not be created |
| `SCP-STORAGE-8009` | node start (all bridges) | Node start core storage error (`NodeError::Storage`) |
| `SCP-STORAGE-8010` | `scp-client-wasm` (browser participant) | Injected `Storage` backend I/O fault (`get`/`put`/`delete`/`list_keys`) |
| `SCP-STORAGE-8011` | `scp-client-wasm` (browser participant) | Corrupt snapshot — bad decode / unknown version / context-id-vs-key mismatch / §9.9.3 checkpoint mismatch |
| `SCP-STORAGE-8012` | `scp-client-wasm` (browser participant) | Snapshot / pending-join blob belongs to a different identity (owner-identifier mismatch) |
| `SCP-STORAGE-8013` | `scp-client-wasm` (browser participant) | Context poisoned — a persist failed after the in-memory ratchet advanced; close the client and build one over the store to restore the last durable snapshot |
| `SCP-STORAGE-8014` | SDK `suspend` (all bridges) | `suspend` did not suspend: a context snapshot did not persist, or the flush missed the caller's deadline, so the instance stays running with its transport connected; a retried `suspend` flushes the unflushed contexts again (ADR-049 Decision 9) |
| `SCP-STORAGE-8015` | SDK `shutdown` (all bridges) | `shutdown` shut the instance down and released its store, but a context snapshot did not persist within the deadline; the unflushed contexts restore from their last persisted snapshot (ADR-048 `suspend()` amendment) |
| `SCP-STORAGE-8016` | UniFFI store-set hosts (`SyncedStoreProvider`, `CredentialBlobProvider`) | A store-set host call failed: the platform store did not answer a `get`, `put`, `read_blob` or `write_blob`. The host throws it as `ScpError.Storage` with the platform's error text, and the Rust adapter reads only that text (ADR-054 §Assertion-arm and store-set host interfaces) |
| `SCP-STORAGE-8017` | `scp-client-wasm` (browser participant) | A conditional write was refused: the stored record is not the one this client last read or wrote, which only an adapter that breaks the one-holder rule allows (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage In-Process"); the node-list reader then holds the stored state, and a context is poisoned |
| `SCP-STORAGE-8018` | `scp-client-wasm` (browser participant) | The store has another holder: another client holds the storage object, or another tab, worker, page or open of this tab holds the browser database, or the platform has no Web Locks API (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage In-Process"); close the other holder first |

The browser participant codes (`8010-8013`, `8017`, and `8018`) start at `8010` specifically to avoid
colliding with the Android backend's `8001-8003`, which were allocated first.

The selection layer owns `8000` and `8004`, and shares `8005` with each bridge's SDK `shutdown` and its translation of `PlatformError::StorageLockHeld`, whether that error arrives bare or wrapped in a `CustodyFailure`. `8000` reports that the caller
named no storage backend; `8004` reports that the backend the caller did name
failed to open — a wrong `SQLCipher` key or passphrase, an unwritable directory, a
corrupt file, or a salt-sidecar fail-closed condition. At open, `8005` reports that another
store, in this process or another, holds the directory's advisory lock. An SDK `shutdown` raises `8005` when it
leaves the instance's own store holding its lock: the Supervisor drain did not finish
(`ShutdownOutcome::TimedOut` with `drain` set to `DrainState::Running` and `durable_store_open`),
the drain task panicked or was cancelled (`ShutdownOutcome::TimedOut` with `drain` set to
`DrainState::Panicked` or `DrainState::Cancelled`, and `durable_store_open`), the store refused to close
(`ShutdownError::DurableStoreClose`), or an earlier shutdown had not closed it by the
time this call's timeout passed (`ShutdownError::AlreadyShutDown` with
`durable_store_open`) (ADR-048 §5, amendment 2026-10-04). The `PyO3`, NAPI and `UniFFI` bridges all raise
the same code for each of these conditions. The second selection-layer code took `8004`
rather than `8001` because the Android backend already owns `8001-8003`: an
Android app links `AndroidStorage` and the `UniFFI` bridge into one process, so
reusing `8001` would make one code string mean both "storage key not found" and
"durable backend failed to open" inside that app.

### Registered SCP-ATTEST- codes

| Code | Description |
|------|-------------|
| `SCP-ATTEST-9001` | Device attestation provider call failed: a Play Integrity token request failed, Apple's App Attest service answered with an error no narrower code names, or the caller's task was cancelled while its App Attest call was queued or waiting for Apple. Every native bridge (`PyO3`, napi-rs, `UniFFI`) reports `PlatformError::AttestationError` with this code, bare or wrapped in a `CustodyFailure` (ADR-006 2026-10-12 amendment) |
| `SCP-ATTEST-9006` | Attestation verification requires raw JSON, which is absent |
| `SCP-ATTEST-9010` | Identity link attestation create bridge function not yet exported |
| `SCP-ATTEST-9011` | Identity link attestation list bridge function not yet exported |
| `SCP-ATTEST-9012` | Identity link attestation remove bridge function not yet exported |
| `SCP-ATTEST-9013` | Identity link attestation renew bridge function not yet exported |
| `SCP-ATTEST-9014` | Identity link attestation verify bridge function not yet exported |
| `SCP-ATTEST-9015` | Attestation JSON bytes are not valid UTF-8 |
| `SCP-ATTEST-9016` | Attestation list JSON bytes are not valid UTF-8 |
| `SCP-ATTEST-9017` | Failed to re-serialize attestation to UTF-8 JSON |
| `SCP-ATTEST-9018` | Cryptographic-class attestation not verifiable via browser fetch |
| `SCP-ATTEST-9019` | Apple App Attest is unsupported on this device: `DCAppAttestService.isSupported` is `false`, or an App Attest call answered with `DCError.featureUnsupported` |
| `SCP-ATTEST-9020` | No App Attest key ID is stored, so no assertion is possible |
| `SCP-ATTEST-9021` | Apple already attested this App Attest key |
| `SCP-ATTEST-9022` | Apple refused an `assertRequest` assertion with a stored App Attest key that carries no attestation record |
| `SCP-ATTEST-9023` | Apple's App Attest service rejected this device's key |
| `SCP-ATTEST-9024` | Apple App Attest `attestKey` or `generateAssertion` answered with `DCError.serverUnavailable`; the Apple adapter keeps the key for a retry |
| `SCP-ATTEST-9025` | The App Attest adapter reached a state no caller input produces: Apple's service answered a completion handler with neither a value nor an error |
| `SCP-ATTEST-9026` | The attestation challenge or the assertion request hash is not 32 bytes |
| `SCP-ATTEST-9027` | Apple App Attest did not answer one serialized call (one `attest` or one `assertRequest`) within 25 seconds of the call's start; the adapter runs the next queued call and discards any later answer |

### SCP-IDENT-1017 and its cross-bridge contract

This section documents `SCP-IDENT-1017` (missing signing custody) and the
per-bridge contract for how that one condition surfaces across the bridges. It
is **not** the full registry of `SCP-IDENT-` codes — other `SCP-IDENT-` codes
exist (for example, the pseudonym-derivation family `SCP-IDENT-1054`..`1056`)
and are documented with their own features.

| Code | Description |
|------|-------------|
| `SCP-IDENT-1017` | Operation requires retained signing custody (identity loaded externally with no retained custody, or handle is sign-only). Surfaced by handle-borne bridges for UCAN **mint** (NAPI + UniFFI), event-log **checkpoint** (NAPI + UniFFI), and **broadcast publish** (NAPI + UniFFI). UCAN **delegate** surfaces `SCP-IDENT-1001`, not `SCP-IDENT-1017`, on every bridge: PyO3, NAPI, and UniFFI each read a delegator's key from their identity registry, because a delegation signs with a delegator's own key and never with a context creator's key, so a missing delegator is a registry miss. |

**Cross-bridge note.** PyO3 surfaces the analogous failure as `SCP-IDENT-1001` (registry-based key resolution per ADR-048 §7 — a registered identity always retains custody, so the "registered-but-no-custody" condition cannot arise); NAPI's and UniFFI's UCAN **delegate** paths are registry-based for that same structural reason and surface `SCP-IDENT-1001` as well (see that table above). On all three bridges (PyO3, NAPI, and UniFFI → Swift / Kotlin / TS-via-NAPI), consumers that catch the `IdentityError` category are safe for the missing-custody condition; only code that switches on the exact code string must account for the per-bridge code splits described above.

### Node start error codes

`node_start` starts a production node from an `SCP` instance, and `construction.md` §"Node start — `NodeStartConfig`" gives its config. One shared function pair in `crates/scp-ffi/common/src/error_codes.rs`, `server_error_code` and `server_error_class`, maps every `ServerError` to its code, following the `custody_failure_code` precedent. The PyO3, napi-rs and UniFFI bridges all map through that pair, so each failure returns the same code on every bridge. No bridge returns an uncoded runtime error for a `ServerError`.

| `ServerError` variant | Code | Condition |
|---|---|---|
| `InvalidConfig`, `Node(MissingField)`, `Node(InvalidConfig)`, `Node(WebPushWithoutWellKnown)` | `SCP-STORAGE-8007` | The node start configuration is invalid: a required field is missing, a field value is invalid, or `scp_node::validate_reach_and_tls` rejected the reach and TLS pair. The check runs before `node_start` creates any directory or file. `Node(WebPushWithoutWellKnown)`: the push selection names `WebPush` for a node that serves no `/.well-known/scp`. A node without a domain refuses it before it opens any store or binds any listener. A domain node whose TLS provisioning fell back to NAT-traversed mode refuses it after its relay listener bound, and shuts that listener down. Not reachable through FFI `node_start` (no push field) |
| `Storage`, `Io` | `SCP-STORAGE-8008` | The blob storage backend failed to open (`Storage`), or `node_start` could not create the blob storage directory (`Io`) |
| `Node(Storage)` | `SCP-STORAGE-8009` | The core node returned a storage error |
| `OperatorIdentityUnavailable`, `Node(Identity(_))` | `SCP-IDENT-1063` | The operator identity is not available to the node: the identity is not registered on this `SCP` instance, the config's identity DID differs from the handle's, or the core node's identity operation failed |
| `Node(IdentityCreation(e))` | `SCP-IDENT-1100` | The code is `e.code()`, which is `SCP-IDENT-1100` for every variant a node returns today. The node refused to create its identity under the key-event-log model of `03-identity.md` §3.10.10, before any key exists. A shipped node returns `IdentityError::NoIndependentSubstrate`, because no substrate satisfies the independent-residence requirement of `09-security-model.md` §9.7.4.1 item 3a. The class is the identity class |
| `Node(Relay)`, `Node(OwnAddresses)` | `SCP-TRANS-5051` | The node's relay failed to start, such as a failed bind on `bind_addr` (`Relay`). `Node(OwnAddresses)`: a `WebPush` node could not resolve, after TLS provisioning and the startup publish, the host of a relay URL it reserves into its own-address set, so the start fails and the relay listener shuts down. Not reachable through FFI `node_start` (no push field) |
| `Node(Tls)` | `SCP-TRANS-5052` | TLS provisioning failed |
| `Node(Serve)`, `Node(Nat)` | `SCP-TRANS-5054` | The HTTP server failed to bind or hit a fatal I/O error (`Serve`), or NAT traversal failed (`Nat`) |
| `Relay` | `SCP-TRANS-5050` | An SDK relay start failed: the relay server could not bind or accept |
| `DhtInit` | `SCP-IDENT-1001` | The production DHT client could not be built |
| `MissingPassphrase` (dev pair) | `SCP-VALID-7004` | A dev-pair start that persists a node identity received no passphrase, or an empty one |
| `Platform` (dev pair) | `SCP-CTX-2053` | A dev-pair start received a `PlatformError`, such as from a key custody file it could not open |
| `DevStartUnavailable` | `SCP-TRANS-5055` | A dev-pair constructor (`node_start_in_memory` or `node_start_local`) was called on a bridge built without that bridge's own `testing` feature. Such a build starts no node and creates nothing under `data_dir`. The PyO3, napi-rs and UniFFI bridges map this variant through `server_error_code` and `server_error_class` to the transport class, so each SDK raises its typed transport error with the code preserved: `TransportError` in Python and TypeScript, `ScpError.Transport` in Swift, and `ScpException.Transport` in Kotlin |
| `SupervisorWiring` | `SCP-TRANS-5056` | The node started, but the bridge could not bind the `SCP` instance's `Supervisor` to it, for one of four causes: another running node of the instance holds the binding (`NodeAlreadyBound`); the connection to the node's relay failed (`RelayConnect`); no `Supervisor` was attached after the bridge's attach step (`SupervisorUnavailable`); or the instance's transport manager could not be installed, because the instance is suspended or its transport lock is poisoned (`TransportInstall`). The bridge has shut the node down and removed it from the instance's node registry before it returns this error (`construction.md` §"Node start — `NodeStartConfig`") |
| None: the ADR-048 handle check, before any `ServerError` | `SCP-PERM-3030` | Operator identity minted by another `SCP` instance. Every bridge returns this code (ADR-048), at the handle check that runs before node start lowers the identity |

`SCP-IDENT-1063` is the next free number in the `SCP-IDENT-1000` to `SCP-IDENT-1099` bridge sub-block. The `SCP-IDENT-1100` to `SCP-IDENT-1199` sub-block stays with the key-event-log identity model of `03-identity.md` §3.10.10. `SCP-STORAGE-8007` to `SCP-STORAGE-8009` sit between the selection layer's `8004` to `8006` and the browser participant's `8010` to `8013`. `SCP-TRANS-5055` follows the node codes `SCP-TRANS-5050` to `SCP-TRANS-5054`. `SCP-TRANS-5056` follows `SCP-TRANS-5055`, and `server_error_class` maps `SupervisorWiring` to the transport class, with the other relay failures. `DevStartUnavailable` replaces `AutoGenerateUnavailable`. `SCP-TRANS-5053`, the former UniFFI node-storage code, is retired, and a node storage failure now returns `SCP-STORAGE-8009`.

### Custody request

`03-identity.md` §3.2.2 defines the custody request vocabulary: the two values, `encrypted_file` and `os_keystore`, that a caller passes to create an identity on the PyO3, napi-rs and UniFFI bridges. Each SDK's custody type carries those two members and no other, and an identity handle's custody accessor returns the value the identity was created with.

**`encrypted_file` inputs.** The key file is `$HOME/.scp/keys.bin`, and the passphrase is the value of the environment variable `SCP_KEY_PASSPHRASE`. Every bridge resolves both through `scp_ffi_common::custody_file`, which reads the environment and touches no file, so the bridges read one path and return one code for each bad input. Every bridge returns these codes:

| Condition | Code |
|---|---|
| `$HOME` is unset, empty, or a relative path | `SCP-VALID-7001` |
| `SCP_KEY_PASSPHRASE` is unset, empty, or not valid UTF-8 | `SCP-VALID-7001` |
| The bridge cannot create `$HOME/.scp`, or `FileKeyCustody` rejects the key file for a wrong passphrase, a version the build rejects, a failed integrity check or an I/O error | `SCP-IDENT-1008` |

**Requests outside the vocabulary.** Every bridge checks `testing_seed` before it reads the request value, and returns these codes, which §3.2.2 states:

| Request | Code |
|---|---|
| A `testing_seed` with any value other than `in_memory` | `SCP-VALID-7009` |
| `os_keystore` with no `KeyCustodyProvider` | `SCP-IDENT-1003` |
| A `KeyCustodyProvider` with any value other than `os_keystore` | `SCP-IDENT-1005` |
| `in_memory` on a bridge built without the `testing` feature | `SCP-IDENT-1008` |
| Any other string, including `platform`, `software`, `file` and `callback` | `SCP-VALID-7005` |

## Stub and Placeholder Policy

Code that does not fully implement its documented contract (acceptance criterion, ADR spec, or trait method) is a **stub**. Stubs are tolerated during phased implementation but must be traceable to the planning system.

### Requirements

1. **Every stub must reference a PRD story ID** in its doc comment or inline comment. The story must have acceptance criteria that, when met, will remove the stub. Example: `// Stub — see SCP-217 for storage wiring`.
2. **No silent stubs.** A function that returns a placeholder value (e.g., hardcoded default, empty result, reconstructed-from-args) without documenting the gap is a bug, not a stub.
3. **Stories marked "done" must have zero stubs** against their acceptance criteria. If a criterion is unmet, the story status must be `in-progress` or `pending` (the spellings `.docs/standards/prd.md` §Required Fields defines) with a `blockedBy` reference.

### Enforcement

| Language | Mechanism |
|----------|-----------|
| Rust | `clippy::todo = "deny"`, `clippy::unimplemented = "deny"` (compile-time). Inline `// Stub —` comments reference story IDs (review-time). |
| Kotlin | detekt `ForbiddenComment` rule with `TODO`, `FIXME`, `HACK` values (CI). |
| Python | ruff `FIX` rules (`FIX001` through `FIX004`) for `TODO`, `FIXME`, `HACK`, `XXX` (CI). |
| Swift | SwiftLint `todo` rule (CI). |
| TypeScript | None. `bindings/typescript/biome.json` configures no rule on `TODO`, `FIXME`, or `HACK` comments, and the SDK does not use ESLint, so a TypeScript stub is caught at review time only. |

All languages: PR review must verify that any function described as a stub in code comments has a corresponding PRD story with `status != "done"`.

### No dev/test-only stand-in may mask a missing production implementation

A stub is honest about its gap on its own path. It is a **separate, forbidden failure** for a stub — or any production code path — to reach for a **dev/test-only construct** to *appear* functional in production. Prohibited on every shipped path:

- A **security nullifier** — in-memory/plaintext key custody, an always-succeeds attestation or certificate verifier, a non-resolving or in-memory identity resolver, an in-memory pre-rotation recovery custody — used because the real backend isn't built yet.
- A **`#[cfg(test)]`- or `testing`-feature-gated type**, an in-memory/no-op adapter, or a `*::testing::*` construct constructed on a production create/run path.
- A **placeholder value** — hardcoded default, empty result, `None`/`null`/`""`, or a value reconstructed from arguments — standing in for data that a real implementation would produce.

**The rule:** if the real implementation is not ready, the capability **fails closed** — return a typed error, or produce the honest protocol-supported absent state (e.g., an identity created with *no* recovery commitment rather than one backed by an in-memory nullifier). It does **not** silently fall back to the dev stand-in. A dev stand-in that ships in production emits a *false guarantee* — callers believe a security property holds when it does not — which is strictly worse than the capability being honestly absent, because absence is detectable and a nullifier lies.

**Deferral boundary:** deferring the *real backend* to a tracked workstream (issue/RFC) is legitimate. Shipping a dev stand-in *for it* in the interim is not. The two are independent: sever the nullifier now (make it test-harness-only, fail closed in prod); build the real backend on its own schedule.

**Mechanical enforcement:** the shipped-feature-graph prove-absence gate (per ADR-062 / spec §17.17) asserts `resolved-feature-set(artifact) ⊆ an allowlist of durability-only + real-backend features` and admits **zero nullifier features — no exceptions**. There is no "documented," "tracked," or "legible" allowlisted nullifier edge; a tracked deferral of the real backend does not earn one. Durability-only in-memory arms (state-loss only, no nullified security property) remain legitimate *explicitly-selected* runtime options and are the only in-memory constructs the allowlist admits. ADR-062 §Decision 0 and spec §17.17 hold the durability-only-vs-nullifier classification and the list of durability-only adapters.

## Async Patterns

All SCP SDK operations involving I/O (network, storage, crypto operations) are async. Each language uses its native async mechanism.

| Language | Async mechanism | Runtime | Sync wrapper pattern |
|----------|-----------------|---------|----------------------|
| Rust | `async fn` → `Future` | tokio | `tokio::runtime::Runtime::block_on()` |
| Python | `async def` → coroutine | asyncio | Background thread via `run_coroutine_threadsafe()` (see `python.md`) |
| TypeScript | `async function` → `Promise` | Event loop (browser/Bun/Node) | N/A (always async) |
| Swift | `async` → structured concurrency | Swift concurrency | `Task { await ... }.value` (rare) |
| Kotlin | `suspend fun` → coroutine | kotlinx.coroutines | `runBlocking { }` |
| Go | Synchronous with channels | goroutines | N/A (synchronous API, channels for streaming) |
| C# | `async Task<T>` | .NET task scheduler | `.GetAwaiter().GetResult()` (rare) |
| Java | `CompletableFuture<T>` | ForkJoinPool / virtual threads | `.get()` / `.join()` |

### Streaming return types

`Context.receive()` (and equivalents) returns a language-appropriate async stream. See `.docs/scaffold/shared.md` §Streaming Types for the full mapping. Summary:

| Language | `receive()` return type |
|----------|------------------------|
| Rust | `Pin<Box<dyn Stream<Item = Message> + Send>>` |
| Python | `AsyncIterator[Message]` |
| TypeScript | `AsyncIterable<Message>` |
| Swift | `AsyncSequence` |
| Kotlin | `Flow<Message>` |
| Go | `<-chan Message` |
| C# | `IAsyncEnumerable<Message>` |
| Java | `Flow.Publisher<Message>` (Reactive Streams) |

## Resource Lifecycle

SCP objects hold crypto state (MLS groups, key material, WebSocket connections) that must be properly released. Each language uses its idiomatic resource management pattern.

| Language | Pattern | Applied to |
|----------|---------|------------|
| Rust | `Drop` trait | `ContextHandle`, `Identity`, `TransportManager` |
| Python | `async with` (context manager) | `Context`, `Identity`, transport connections |
| TypeScript | `using` / `Symbol.dispose` (Explicit Resource Management) | `Context`, `Identity` |
| Swift | `deinit` + explicit `close()` | `Context`, `Identity` |
| Kotlin | one `suspend` teardown function, and no `Closeable` — see below | `SCP`, `Relay`, `Node`, `ScpHotStreams` (`scp-kt-android`) |
| Go | `defer ctx.Close()` / `io.Closer` | `Context`, `Identity` |
| C# | `await using` / `IAsyncDisposable` | `Context`, `Identity` |
| Java | `try-with-resources` / `AutoCloseable` | `Context`, `Identity` |

### Kotlin: why no `Closeable`

`AutoCloseable.close()` is synchronous, and `use { }` treats its return as the end of the teardown, so a `close()` whose teardown suspends on an injected dispatcher can keep that promise only by blocking its calling thread. That fails in two ways: a caller injecting a `StandardTestDispatcher` parks the one thread that advances that dispatcher's scheduler, so the teardown never runs and `close()` never returns, which this repository observed as a hang in `ScpViewModel.onCleared()`'s tests; and an Android caller blocks a main thread, which risks an ANR. A bounded wait still blocks, so it trades a deadlock for an ANR rather than removing a blocking wait.

`SCP`, `Relay`, `Node`, and `ScpHotStreams` (`scp-kt-android`) therefore each expose their teardown as one `suspend` function — `SCP.shutdown(bridge, timeout)`, `Relay.shutdown()`, `Node.shutdown()`, `ScpHotStreams.close()` — implement no `AutoCloseable`, and a caller invokes the teardown from a coroutine. The classes UniFFI generates, such as `Scp`, keep the synchronous `close()` UniFFI gives them. `SCP.shutdown` reaches the Rust engine through the UniFFI-generated `Scp` object. No production class implements the `ServerBindings` interface that `Relay` and `Node` call (`.docs/standards/sdk-capability-matrix.json` marks every Server operation `"kotlin": false`) or the `EventContextBindings` interface that `ScpHotStreams` releases through, so today those three teardowns reach only a test source set's stub; they suspend so that a production implementation inherits a suspending teardown. ADR-028 in `.docs/adrs/phase-6.md` carries this amendment; `.docs/lessons/kotlin/oncleared-must-not-block-its-caller.md` records the observed deadlock and the ANR risk. Every other language in the table above keeps its idiomatic pattern, because none of them must satisfy a synchronous, `Unit`-returning interface method over a suspending call.

Each of the three `shutdown` functions sets its shutdown flag inside its bridge call, once its teardown call returns, so a teardown call that throws leaves the object reading as live, while a cancellation the bridge raises after a finished teardown still finds the flag set. One exception applies: the UniFFI-generated `Scp.shutdown` raises `SCP-STORAGE-8005` only after the teardown ran, so `SCP.shutdown` sets its flag before it rethrows that error. A caller that tears down from a `finally` block runs the call as `withContext(NonCancellable) { scp.shutdown(bridge) }`: `finally` usually runs because its coroutine was cancelled, and in a cancelled coroutine the bridge's `withContext(ioDispatcher)` throws `CancellationException` before the FFI call starts, so a bare `scp.shutdown(bridge)` there tears nothing down.

### Lifecycle invariant

When a resource goes out of scope or is disposed:
1. Leave any active contexts (sends `MemberLeft` event)
2. Destroy local key material (sender keys, MLS state)
3. Close transport connections
4. Flush pending events to the event log

Destruction of key material is immediate and irreversible. This is by design — SCP's security model depends on timely key destruction.

### Cleanup error handling

If any cleanup step fails (e.g., network unreachable when leaving a context), the resource MUST still complete local cleanup (key destruction, handle release). Errors during cleanup are logged but never propagated as exceptions — callers must not be penalized for disposing resources. The invariant: after dispose returns, all local state is released regardless of remote operation outcomes.

## Concurrency Model

All public handle types (`Identity`, `ContextHandle`/`Context`, `TransportManager`) are safe to share across threads and tasks. Individual operations are serialized internally — concurrent sends on the same context are safe and deliver in call order.

| Language | Guarantee | Mechanism |
|----------|-----------|-----------|
| Rust | `Send + Sync` | Interior `Arc<Mutex<_>>` or `Arc<RwLock<_>>` on mutable state |
| Python | Safe across `asyncio` tasks on the same event loop | GIL + interior locking in Rust core via PyO3 |
| TypeScript | Single-threaded event loop; safe across concurrent promises | N/A (no true concurrency) |
| Swift | `Sendable` | Actor isolation or `@unchecked Sendable` with interior locking |
| Kotlin | Safe across coroutines | Interior `Mutex` in Rust core via UniFFI |
| Go | Safe for concurrent use from multiple goroutines | Interior locking in Rust core via cgo |
| C# | Thread-safe | Interior locking in Rust core via P/Invoke |
| Java | Thread-safe | Interior locking in Rust core via JNA |

**Invariant:** No SDK user should ever need an external lock to use SCP types safely. If a data race is possible without user-side synchronization, the SDK has a bug.

### Signing operations take the `Identity` handle

An SDK operation that signs as a participant takes that participant's `Identity` handle, in every SDK: the challenger of `trustCreateChallenge` and `trustGradeResponse`, and the subject of `trustRespondToChallenge`. A DID string names a party the call does not sign as, such as a challenge's subject at creation. Every SDK in this table has an `Identity` handle, so no language forces a string in its place, and an SDK that takes a DID string for a signer diverges from this rule.

## Context Creation

Context creation has two paths: template-based (primary) and explicit params (advanced). Both produce identical `ContextHandle` objects. See spec §5.12 for protocol-level template definitions.

Construction follows the unified config-object pattern (`.docs/standards/construction.md`, ADR-052): all five SDKs — Rust included — pass a single `ContextConfig` whose `creation: ContextCreation` field makes the template-vs-explicit choice a required enum (`Template { template, peer }` | `Explicit { ceiling, roles, governance, memory_scope }`). The previous Rust fluent `create_context().template().build()` builder is replaced so that every language uses the same options-object shape.

### Template-based creation (primary path)

All SDKs expose template-based context creation as the default. The template handles parameter selection; the caller provides only what varies (peer, TTL, tools for templates that allow them).

> **Bilateral `peer` and the invitation step.** Supplying `peer` names the counterparty to invite. The invitation/Welcome-delivery that actually adds the peer is delivered by a higher SDK layer; the core creation entry builds only the creator's local context. Until invitation delivery is wired, a `peer`-bearing config is **rejected loud** at the core entry (a typed `BilateralPeerNotSupported` error) rather than silently accepted-and-ignored — a supplied field is never dropped. The example below shows the target invitation surface; create with `peer` omitted to obtain the creator-local context today.

```
// Rust
let ctx = sdk.create_context(ContextConfig {
    ttl: Some(Duration::from_secs(300)),
    ..ContextConfig::defaults(ContextCreation::Template {
        template: Template::BilateralEphemeral,
        peer: Some(bob_identifier.clone()),
    })
}).await?;

// Python
ctx = await sdk.create_context(
    template="bilateral-ephemeral",
    peer=bob_identifier,
    ttl=timedelta(minutes=5),
)

// TypeScript
const ctx = await sdk.createContext({
    template: "bilateral-ephemeral",
    peer: bobIdentifier,
    ttl: { minutes: 5 },
});

// Swift
let ctx = try await sdk.createContext(
    template: .bilateralEphemeral,
    peer: bobIdentifier,
    ttl: .minutes(5)
)
```

### Explicit params (advanced path)

For contexts that don't fit a well-known template. The caller specifies all parameters. No template ID is attached to the context metadata.

```
// Rust
let ctx = sdk.create_context(ContextConfig {
    ttl: Some(Duration::from_secs(3600)),
    tools: vec![recipe_search, nutrition_lookup],
    ..ContextConfig::defaults(ContextCreation::Explicit {
        ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite, Capability::OutletQueryAll, Capability::OutletCallAll],
        roles: vec![admin_role, member_role, observer_role],
        governance: Governance::SingleAdmin,
        memory_scope: MemoryScope::Summary,
    })
}).await?;
```

### Bilateral shorthand

For bilateral templates (`bilateral-ephemeral`, `bilateral-persistent`, `coordination`), the SDK accepts a peer identifier and handles the invitation internally:

1. Creates the context (MLS group, sender key, event log)
2. Bundles context metadata + MLS Welcome message into a single transport delivery
3. Sends to the peer
4. Returns the `ContextHandle` immediately (context is `Active` from the creator's perspective)

The peer receives everything needed to evaluate and join in one message. If the peer has an auto-accept policy that matches, the join is automatic. If not, the peer's agent is prompted.

### Auto-accept policies

SDKs implement local auto-accept policy evaluation for incoming context invitations. Policies are configured per-identity and stored locally (never transmitted).

```
// Rust
sdk.set_auto_accept_policy(AutoAcceptPolicy {
    template: Template::BilateralEphemeral,
    from: TrustRequirement::KnownDid(vec![alice_did]), // explicit allowlist — the only trigger
    max_ttl: Some(Duration::from_secs(600)), // ≤10 minutes
    rate_limit: Some(Rate::per_hour(5)),     // Max 5 auto-accepts/hour
});

// Python
sdk.set_auto_accept_policy(
    template="bilateral-ephemeral",
    trust=TrustRequirement.known_did([alice_did]),  # explicit allowlist — the only trigger
    max_ttl=timedelta(minutes=10),
    rate_limit=Rate.per_hour(5),
)
```

**No default:** absent an explicit, human-configured policy, every invitation prompts the agent/human (default-deny). `known_did` is the only auto-accept trigger; co-membership and discoverability are not trust signals.

**Hard constraint (all SDKs, non-overridable):** Auto-accept policies NEVER apply to contexts whose ceiling includes any outlet-related capability (`OutletQueryAll`, `OutletQuery(_)`, `OutletCallAll`, `OutletCall(_)`, `OutletRegister`). Outlet-bearing contexts always require explicit confirmation. This is enforced in the SDK and cannot be disabled by configuration.

### Auto-accept persistence

Auto-accept policies are persisted via the SDK's `Storage` trait (same backend as protocol state). Key convention: `policy/{identity_did}/auto_accept`. Policies are device-local — cross-device sync is not supported (each device configures independently). Policies are never transmitted over the network. On SDK initialization, policies are loaded from storage and applied to the invitation evaluation pipeline.

### Invitation evaluation

When the SDK receives a context invitation, it evaluates in this order:

1. **Template check.** If the invitation includes a template ID, validate that the context params match the template exactly. Reject if params don't match (prevents template spoofing — claiming `bilateral-ephemeral` but including tool capabilities).
2. **Auto-accept check.** If a matching policy exists, evaluate trust requirement, TTL cap, and rate limit. If all pass, join automatically.
3. **Agent prompt.** If no auto-accept policy matches, surface the invitation to the agent/human for decision. The invitation includes full context metadata (§5.7) plus the template ID if present.

### Standing contexts (contact graph)

Standing bilateral contexts serve as the real-time communication primitive (spec §5.12.4). The SDK manages them as persistent infrastructure — the agent's contact list.

```
// Rust — get or create a standing context with a peer
let channel = sdk.standing_context(&bob_identifier).await?;
// Returns existing bilateral-persistent context if one exists,
// creates one if not. Idempotent.

// NOTE: this caller is the INITIATOR, so this send succeeds. It is the
// *peer's* send that fails-closed: a side that obtained its replica via
// Welcome-join (the common non-initiating peer, or a collision-losing
// did_hi) cannot send until the Phase-2E spawn-from-Welcome entrypoint
// lands (spec §5.15.8). The initiator side here is unaffected.
channel.send("Are you available for the 3pm sync?").await?;

// Python
channel = await sdk.standing_context(bob_identifier)
# initiator-side send (succeeds); the *peer's* Welcome-joined send
# fails-closed until Phase-2E (spec §5.15.8)
await channel.send("Are you available for the 3pm sync?")

// Swift
let channel = try await sdk.standingContext(with: bobIdentifier)
// initiator-side send (succeeds); the *peer's* Welcome-joined send
// fails-closed until Phase-2E (spec §5.15.8)
try await channel.send("Are you available for the 3pm sync?")

// TypeScript — NOTE: the return shape MUST NOT add a `created: bool` /
// `peer_joined` discriminant; it is identical to every other binding.
const channel = await sdk.standingContext(bobIdentifier);
// initiator-side send (succeeds); the *peer's* Welcome-joined send
// fails-closed until Phase-2E (spec §5.15.8)
await channel.send("Are you available for the 3pm sync?");

// Kotlin
val channel = sdk.standingContext(bobIdentifier)
// initiator-side send (succeeds); the *peer's* Welcome-joined send
// fails-closed until Phase-2E (spec §5.15.8)
channel.send("Are you available for the 3pm sync?")
```

**Semantics of `standing_context`** (see spec §5.15.8 for the normative contract):

1. Check local state for an existing `bilateral-persistent` context with this peer identifier.
2. If found and `Active`, return it. Zero network cost — instant.
3. If not found, create one (`bilateral-persistent` template), dispatch the Welcome, return the handle. First message queues until the peer joins.
4. If a prior handle was reaped or never joined, it is transparently **auto-revived** under the deterministic `derived_context_id` (spec §5.15.8, ADR-049 §10) — *not* a fresh create. A dangling/reaped handle never surfaces an error.

**`Ok` does not mean "peer joined."** A successful `standing_context` return means the **initiator's replica is created and the Welcome dispatched** — it does *not* block on the peer joining and does *not* confirm a bidirectional channel. An offline, slow, blocking, or consent-declining peer **all yield the identical `Ok`** (no synchronous join confirmation; the peer's join is observed only out-of-band). This uniformity is intentional: it is what forecloses a synchronous block/pair-existence oracle.

**Welcome-joiner caveat (decrypt-but-not-send until Phase 2E).** A caller whose replica was obtained via **Welcome-join** — the common non-initiating peer, and a collision-losing `did_hi` — can join and **decrypt** but **cannot send** in the standing context until the Phase-2E spawn-from-Welcome entrypoint lands (ADR-049 §Follow-ups #1, spec §5.15.8). Do **not** assume `standing_context(peer)` immediately yields a send-capable channel on the joiner side; the initiator side is unaffected.

**No create-vs-found discriminant (MUST).** FFI/SDK bindings **MUST NOT** enrich the `standing_context` return with a create-vs-found or `peer_joined` discriminant (e.g. a `created: bool`) — such a field re-opens the existence oracle the uniform `Ok` forecloses. The return shape MUST be identical across all bindings (every SDK language).

**Startup reconnection.** On SDK initialization, reconnect transport for all standing contexts. This is background work — the SDK reconnects to relays for all active persistent contexts and begins receiving queued messages. Standing contexts are available immediately after `sdk.init()` returns.

### Child context proposals

A parent proposes a child (spec 05 §5.13.3) only through two calls each bridge exports, `governance_propose_child` and `governance_co_propose_child`. The generic `governance_propose` refuses a top-level `CreateChildContext` with `SCP-CTX-2040`, in the one `scp-ffi-common` function every bridge's generic export calls, so each SDK has one way to propose a child.

- **Propose a child:** `governance_propose_child` takes the bridge's child-proposal record, with the fields `params` (the bridge's create `ContextParams`), `creator`, `operator_threshold`, `operators` (each `{operator, role}`), `leaf_operator` and `parents` (context identifiers), in its language's casing. Each bridge lowers `params` with the function that lowers its root-creation params (UniFFI `bridge_params_to_core`, PyO3 `PyContextParams::from_py_dict`, napi the create-params JSON parse), and hands the resulting core `ContextParams` to one `scp-ffi-common` function that builds the child proposal. A field a bridge's create params gain therefore reaches a child with no SDK edit, and no SDK translates create params by hand. `creator`, each `operator` and `leaf_operator` are identifiers in their 56-byte text form (`03-identity.md` §3.1). `operator_threshold` is 1 to the number of operators, the operators number 1 to 8, and `leaf_operator` is one of them (§5.12.3). No record field carries a `context_metadata_key`: the core draws the key, as §5.13.3 step 1 has the initiator do. Operators arrive in any order; the core sorts them by identifier bytes, each with its role, and refuses a repeated identifier. Each parent takes the one configuration §5.12.3.5 admits at creation.
- **Co-propose a child:** `governance_co_propose_child` takes `child_params` as lowercase hexadecimal, the bytes another parent's proposer handed this one (§5.13.3 step 1).

The create-params parse a child's `params` passes through treats a member as absent only when it is missing or `null`. A present member of the wrong type, a fraction, a negative or out-of-range number, a `minProtocolVersion` that is not two integers, or a choice string the parse does not name is refused with `SCP-VALID-7000` naming the member; no unknown string maps to a default.

Each SDK returns `child_params` as one value type, `ChildParams`, in all four SDKs. Its serialized form is the lowercase hexadecimal of the `child_params` bytes, and that form is what one parent's proposer sends another's inside an MLS-encrypted context both are members of (§5.13.3 step 1). `ChildParams` has exactly one public constructor and one accessor for that form, named in each language's casing: `fromHex` and `toHex` in TypeScript, `from_hex` and `to_hex` in Python, `fromHex` and `toHex` in Kotlin (a companion function and a method), and `init(fromHex:)` and `toHex()` in Swift. A propose-child response produces a `ChildParams`, and so does the constructor from the hexadecimal another parent's proposer sent; the co-propose call takes only a `ChildParams`. The constructor refuses text that is not lowercase hexadecimal of a whole number of bytes with `SCP-CTX-2040`, the code the bridge's co-propose gives that text, and leaves every other refusal to the bridge, which gives bytes §5.9.1 check 3 refuses `SCP-CTX-2048`. Every printed, logged and JSON form of a `ChildParams`, and of a response that holds one, is redacted; only the accessor returns the bytes. A `match_hash` is not a `ChildParams`, so passing one to the co-propose call does not type-check.

Each child call's response adds `child_params` and `match_hash` to the propose response, each the lowercase hexadecimal of its bytes; for every other action neither member is present. `child_params` holds the child's `context_metadata_key`, so an SDK documents that the field holds a key, and a caller passes it only as §5.13.3 step 1 states. No `Debug` output, log line or error text prints the key or the `child_params` bytes. A malformed input is refused with `SCP-CTX-2040`, `child_params` that §5.9.1 check 3 refuses with `SCP-CTX-2048`, and `params` that creation refuses with the code creation gives that refusal; PyO3 raises `ValidationError` for each.

### A node list in the create params

The create params of every SDK carry one optional member that holds the genesis `ContextParams` member `node_list` (`05-contexts.md` §5.12.3.5): `node_list` in Python, `nodeList` in TypeScript, Swift and Kotlin. Its value is absent, `null` (`None`, `nil`), or a `ContextNodeList` of two lists of node URL strings, `entries` and `bootstrap`, in every SDK. The name `ContextNodeList` is the same in all four SDKs and collides with no platform type (`org.w3c.dom.NodeList`, the DOM's `NodeList`). A create that omits it founds a context whose member is `null`. A create that supplies it founds a context whose genesis member, governance-state field and `params_hash` hold the list as written. The SDK and the bridge never sort, deduplicate or rewrite a URL; the list the caller supplies is the list `NodeList::new` checks and `c` commits.

`entries` and `bootstrap` have one type, so a positional call could swap them. Every SDK binds them by name only: a Python keyword-only dataclass, a TypeScript object type, a Swift initializer whose labels are required, and a Kotlin class whose first parameter is a `vararg` of a type no caller can construct, after which Kotlin binds every argument by name. Python also takes the dict of exactly `entries` and `bootstrap`. UniFFI carries no two-list record: its `ContextParams` member is `node_list_json` (`nodeListJson`), the JSON text of `null` or of that object, as `consequence_rules_json` carries its rules, and the Swift and Kotlin SDKs encode their `ContextNodeList` into it. The Kotlin encoding writes every surrogate code unit as a `\uXXXX` escape, so a lone surrogate reaches the bridge as an escape it refuses rather than as a replacement character; a Swift `String` holds no lone surrogate.

Each bridge lowers the member into `CommonContextParams` and `build_context_params` checks it with `NodeList::new` before any other parameter, so a list that breaks a rule of `09-security-model.md` §9.6.3 "The record" is refused before the create derives a key or writes state. The refusal carries the rule's code, the same on every bridge, one per `NodeListRuleError` variant:

| Rule of §9.6.3 | Code |
|----------------|------|
| `entries` holds 3 to 16 URLs, `bootstrap` 1 to 15 | `SCP-VALID-7160` |
| A URL is at most 128 bytes long | `SCP-VALID-7161` |
| A URL is a node URL: scheme `ws` or `wss`, a path that ends in `/scp/v1`, and for `ws` a host that is an address literal | `SCP-VALID-7162` |
| A URL is in its canonical form (§9.18.2) | `SCP-VALID-7163` |
| An entry's host is not a local address literal | `SCP-VALID-7164` |
| A bootstrap URL's host is a public address literal, not a host name | `SCP-VALID-7165` |
| A bootstrap URL's host is not a local address literal | `SCP-VALID-7166` |
| No URL repeats within a list | `SCP-VALID-7167` |
| Each list is in strictly ascending byte order | `SCP-VALID-7168` |
| No two URLs of one list name one node: equal port, equal path and one host | `SCP-VALID-7169` |

A member that is not `null` and not an object of exactly `entries` and `bootstrap`, each a list of strings, is refused with `SCP-VALID-7000` naming the member: a Python tuple or `bytes` entry, a string holding a lone surrogate, and `node_list_json` text that is not JSON among them. Every template fixes the member to `null` (§5.12.1), so `build_context_params` refuses a list in a create that names a `template_id` with `SCP-VALID-7000` naming `node_list`, before any state is registered. Only the PyO3 create takes `template_id`; the napi create params refuse a `templateId` member as an unknown member with `SCP-VALID-7000`, and the UniFFI `ContextParams` has no template member. The founder of a node-list context calls `context_create` (`contextCreate`) with explicit params and no template. Each SDK's `ContextNodeList` doc comment and README state these rules with their codes and show a list that passes them, and a test runs that README example.

The read `context_node_list` (`contextNodeList`) returns, for a context this instance serves, the genesis member decoded from the context's `c`, the governance-state `node_list` in force, and `params_hash`, SHA-256(`c`), as lowercase hexadecimal, as a `ContextNodeLists` in every SDK. Python and TypeScript take the `Context`; Swift takes the `Context` or its `ContextHandle`; Kotlin, whose SDK has no context object, takes the `ContextHandle`. The UniFFI export returns the JSON text of the object of `genesis`, `in_force` and `params_hash`, which the Swift and Kotlin SDKs decode, and text they cannot decode is `SCP-VALID-7000`. A context the instance does not serve is refused with the code its bridge gives `ContextError::ContextNotRegistered`. The browser client founds no context (ADR-057, as ADR-071 amends it: a running context needs `scp-runtime`, which the wasm fence keeps out of the browser), so its `createContext` takes no `ContextParams` and no node list.

## OpenSSL in Prebuilt Client Artifacts

SQLCipher encrypts each SDK's local storage, and it takes its cipher from OpenSSL or, on an Apple target, from CommonCrypto. Every prebuilt client artifact obeys one rule:

| Artifact | Non-Apple targets | Apple targets |
|----------|-------------------|---------------|
| Python wheel (`scp-ffi`, PyO3) | embeds an OpenSSL compiled from source | CommonCrypto |
| npm addon (`scp-ffi-napi`) | embeds an OpenSSL compiled from source | CommonCrypto |
| Android AAR's `.so` files (`scp-ffi-uniffi`) | embeds an OpenSSL compiled from source | — |
| XCFramework (`scp-ffi-uniffi`) | — | CommonCrypto |
| C ABI shared library (`scp-ffi-uniffi`) | embeds an OpenSSL compiled from source | CommonCrypto |

An OpenSSL compiled from source comes from each bridge crate's `vendored-openssl` feature, which every build of a client artifact for a non-Apple target selects. Requirements:

- A client artifact loads no `libcrypto` or `libssl`, and leaves no OpenSSL symbol for a loading program or loader to supply. An artifact installs on a machine whose OpenSSL its build never saw: Windows and Android ship none, and a Linux distribution ships whichever major version it chose. An artifact bound to its build host's `libcrypto` fails to load on such a machine, or binds its storage encryption to a library its build never tested.
- A client artifact exports no OpenSSL symbol. A program that loads it beside its own OpenSSL then binds each of its own calls to its own copy, and each of an artifact's calls to an artifact's copy.
- A prebuilt client artifact is a shared library or a package of shared libraries. A static archive leaves its OpenSSL symbols global, where they collide with a linking program's own OpenSSL, so no static archive ships for a non-Apple target.
- No other configuration this repository ships compiles OpenSSL from source. A server binary such as `scp-node` or `scp-relay` links its host's OpenSSL, because it runs on a machine its operator installs and patches.

Cost: an OpenSSL security fix reaches an SDK user only through an SDK release, not through an operating-system update. `.github/workflows/build-matrix.yml` checks each client artifact's dependency list and symbol tables before it uploads it.

## CI Matrix

SDK CI follows the same three-tier structure as the Rust core. See `specs/16-test-infrastructure.md` §16.15 for the full tier definitions. Each language-specific standards file inherits these tiers and may add language-specific jobs.

### Tier 1 — PR Checks

Every push to a PR branch. Target: at most 2 minutes 30 seconds. Must pass before review.

| Check | All SDKs |
|-------|----------|
| Lint | Language-specific linter (see per-language standards) |
| Format | Language-specific formatter (see per-language standards) |
| Type check | Static type analysis where available |
| Unit tests | Language test framework |
| Security scan | Dependency audit and vulnerability scanning (cargo-deny, pip-audit, npm audit, etc.) |
| Build | Release build for all target platforms |
| Docs | Documentation generation (verify no broken links) |

### Tier 2 — Merge Gate

Merge queue entry. Target: < 10 minutes. Required to merge.

| Check | All SDKs |
|-------|----------|
| All Tier 1 checks | (same as above) |
| Conformance tests | Cross-language JSON fixtures (wrapping key lifecycle, reorder buffer, error hierarchy, etc.) |
| Binding integration tests | End-to-end through FFI bridge: identity creation → context join → message roundtrip |

Conformance tests exercise cross-language fixtures that validate protocol behavior across SDK boundaries. They are more thorough than unit tests and require the Rust core to be built, so they run at the merge gate rather than on every push.

### Tier 3 — Nightly / Pre-Release

Scheduled (nightly) or manual trigger. Uncapped duration. Failures create issues but do not block merges.

| Check | All SDKs |
|-------|----------|
| All Tier 2 checks | (same as above) |
| Extended conformance | Full fixture suite with edge cases and adversarial inputs |
| Multi-platform matrix | All target platforms × all supported language versions |

No SDK release without 100% conformance pass (see `.docs/scaffold/shared.md`).

## Conformance Test Descriptions

The CI matrix above references cross-language JSON fixtures. See `.docs/scaffold/shared.md` for the full conformance test category table and fixture format. The subsections below describe specific test suites that require detailed behavioral verification beyond what the category table captures.

### Wrapping key lifecycle tests

Wrapping keys enable offline sender key distribution. Each member maintains a stable HPKE keypair per context, published as a LeafNode extension, used by other members to encrypt sender key material for offline recipients.

| Test ID | Verifies |
|---------|----------|
| `sender-keys-wrapping-stable-001` | Each member maintains a stable wrapping keypair per context, published as the `scp_wrapping_key` LeafNode extension |
| `sender-keys-wrapping-no-epoch-rotate-002` | Wrapping key does NOT rotate on MLS epoch advances — only on explicit identity key rotation |
| `sender-keys-wrapping-hpke-distribute-003` | Sender key distributions are HPKE-encrypted to each recipient's wrapping key |
| `sender-keys-wrapping-offline-unwrap-004` | Offline or late-joining members can unwrap sender key distributions using their wrapping key after reconnecting |

### Reorder buffer tests

The reorder buffer ensures reliable delivery without rejecting out-of-order messages. All authenticated messages are accepted; the buffer reorders before surfacing to the application, with bounded resource usage and gap alerting.

| Test ID | Verifies |
|---------|----------|
| `messaging-reorder-accept-all-001` | All authenticated messages are accepted regardless of sequence order |
| `messaging-reorder-before-delivery-002` | Reorder-before-delivery semantics: messages are held and reordered before surfacing to the application |
| `messaging-reorder-gap-timeout-003` | 30-second gap timeout with suppression alert — missing messages are marked as gaps and buffered messages are delivered |
| `messaging-reorder-buffer-bound-004` | 100-message buffer bound — when exceeded, buffer flushes in order with gap markers for missing sequence numbers |
| `messaging-reorder-gap-alert-005` | Gap detection triggers an alert to the application, not message rejection |

### Receive stream buffer tests

The receive stream buffers events for the application layer. When the consumer falls behind, the buffer drops the oldest events and emits a warning rather than blocking the transport layer.

| Test ID | Verifies |
|---------|----------|
| `receive-buffer-capacity-001` | Receive stream buffers up to 1,000 events (default) before dropping |
| `receive-buffer-overflow-drop-002` | When buffer is full, oldest unconsumed event is dropped (not newest) |
| `receive-buffer-overflow-warning-003` | `BufferOverflow` warning event is emitted when events are dropped, including dropped count |
| `receive-buffer-configurable-004` | Buffer size is configurable within bounds (min 100, max 10,000) |

## FFI Async Bridging Risks

Cross-language async bridging introduces subtle failure modes. All SDK binding implementations must account for these risks.

### 1. Tokio runtime must never block on Python GIL acquisition

PyO3 bridge functions use `py.allow_threads(|| rt.block_on(...))` which releases the GIL before entering the tokio runtime. If a tokio task attempts to acquire the Python GIL (e.g., via `Python::with_gil()`) while another thread holds the GIL and is blocked waiting for a tokio future, deadlock occurs. **Rule:** Rust-side tokio tasks must never call into Python synchronously. `Python::with_gil()` is only safe from non-async contexts where no GIL contention exists.

### 2. UniFFI callbacks execute on Rust threads

UniFFI-generated callback interfaces invoke the foreign callback on whatever Rust thread is running. Swift and Kotlin code must not assume callbacks arrive on the main thread or any specific dispatcher. **Rule:** UniFFI callbacks that touch UI or main-thread-only APIs must dispatch to the appropriate context (Swift: `MainActor.run {}`, Kotlin: `Dispatchers.Main`).

### 3. cbindgen runtime initialization is not reentrant

The shared tokio `Runtime` created at FFI initialization (`scp_init()`) must be called exactly once. A second call from Go/C#/Java will panic or return an error. **Rule:** Guard initialization with a `Once` / `OnceCell`. Document in all cbindgen-based SDK READMEs that `init()` is not reentrant.

### 4. Shutdown ordering: the runtime is never dropped

Each bridge keeps its tokio `Runtime` in a `static`, and Rust never drops a `static`, so no bridge drops its runtime at exit and no language object can call into a dropped runtime. The runtime's tasks keep running while the host exits, and no hook waits for them. **Rule:** an SDK flushes an instance's contexts and closes its store only through `shutdown(timeout)`, and its `shutdown` documentation states what exiting without it does on each platform the SDK runs on: on Linux, Android and Apple, exit waits up to 10 seconds for a store operation in progress, the transaction in progress is lost, and a connection lock still held at that bound ends the process with status 70; on Windows the fence registers no exit handler, so nothing refuses, waits or interrupts at exit (§17.6, Limits). No bridge registers an exit hook for SQLCipher or for its runtime, because the instance's `ConnectionFence` fences its connections at process exit (ADR-048, SCP as a first-class multi-instance SDK object, §5 amendment 2026-12-19; ADR-013, ADR-021 and ADR-022, each amended 2026-12-19; §17.6 of the persistence and storage spec, Connections at Process Exit).

### 5. An async NAPI export owns what its future reads

napi-rs compiles `#[napi] async fn` into a future that reads the receiver and every class argument through a pointer whose lifetime the macro widens to `'static`. Bun and Node free each wrapped object when their environment tears down at process exit, whether or not a call still uses it, so that future reads freed memory (ADR-048, SCP as a first-class multi-instance SDK object, §5 amendment 2026-12-19). **Rule:** a NAPI export that returns a promise is a synchronous `#[napi]` function that clones the receiver and every class argument on the JS thread and returns `env.spawn_future(async move { .. })`. The `'static` bound on `spawn_future` rejects a future that borrows either. A class whose `Drop` has an effect, such as cancelling a subscription or stopping a node, keeps its state behind an `Arc` and runs that `Drop` on the shared state, so dropping a clone changes nothing. `crates/scp-ffi/napi/build.rs` fails the build on `#[napi]` over an `async fn`. UniFFI lifts `self` and every object argument into an owned `Arc` before it builds the future, and a PyO3 `async fn` method holds a strong reference (`Py<T>`) to its object for the coroutine's life, so neither bridge can read a freed object this way.
