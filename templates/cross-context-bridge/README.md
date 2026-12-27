# Cross-Context Tool Bridge

A Rust template for a cross-context tool interface (`06-services-and-ai.md` §6.2) on production components. Context B provides a translator outlet, Context A calls it, and the call runs as the cross-context outlet invocation saga, which both contexts take part in.

## What it does today

The bridge operator is the one member of both contexts, so the bridge first obtains the operator's identity through `create_operator_identity`. No build can create an identity today: creation needs a pre-rotation custody on a substrate that satisfies `09-security-model.md` §9.7.4.1 item 3a, and none ships. `create_operator_identity` is therefore a stub that fails closed with `IdentityError::NoIndependentSubstrate`, code `SCP-IDENT-1100` (`03-identity.md` §3.10.10); story SCP-311 ships the custody it waits on. The binary opens its storage, prints the error and exits 1 before any protocol step runs:

```text
error: SCP-IDENT-1100: no substrate satisfies the independent-residence requirement for next-set keys (security model 9.7.4.1 item 3a), so identity creation fails closed
```

`tests/no_identity.rs` checks that exit. `run_bridge` takes the operator identity as a parameter and runs the steps below on a `Supervisor` over production providers. A test in `src/main.rs` runs it as an operator that a test-only pre-rotation custody creates, against a relay started in the test process.

1. **Create the contexts.** `Supervisor::create_context` creates Context A, the caller, and Context B, the provider, each encrypted, governed by a single admin, hosted on `SCP_BRIDGE_TRANSPORT_URL`, and routed by the operator's pseudonym for it. Context A's ceiling holds `governance:propose`, `outlet:interface`, `outlet:call:*`, `messages:read` and `messages:write`; Context B's holds `governance:propose` and `outlet:register`.
2. **Register the outlet.** A `RegisterOutlet` governance action registers `outlet-translator` in Context B. The registration names the operator's DID, the current time as `registered_at`, and SHA-256 of `src/translator.rs`, the executor's source, as `implementation_hash` (`05-contexts.md` §5.4 lets the operator choose the artifact the hash covers).
3. **Establish the interface.** An `EstablishOutletInterface` governance action in Context A records the interface from A to B for `outlet-translator`, approved by both sides (§6.2.0.1). The operator is the single admin of both contexts, so it approves for both.
4. **Invoke the outlet.** `Supervisor::start_cross_context_outlet_invocation_saga` runs the call from Context A at chain depth 0. Context B runs `translator::translate` at its Commit step, checks the output against the outlet's output schema, and signs a receipt. The bridge prints the saga's identifier, the receipt's length and the output.
5. **Exceed the chain depth.** A second call asserts chain depth 8. Context B adds one hop and refuses a depth above the default maximum of 8 with `SCP-SAGA-13020` (§6.2.4).
6. **Tear down.** On every exit after the `Supervisor` exists, the bridge flushes every context snapshot, drains the `Supervisor` (ADR-049 Decision 16), and closes its `mls/` store in the drain's after-drain step.

Each governance action runs under the single-admin model, so it executes when proposed; the bridge stops with an error when one does not execute.

Step 2 waits on one story, and `translator_registration` carries a `// Stub — see SCP-342` marker. An outlet enters a registry only once a member verifies the operator's signature over the `SCP-OUTLET-REGISTRATION-V3:` preimage on the registration body sent beside its Commit (`05-contexts.md` §5.4 "Registration and its policy", §5.4.1), and no code builds that Commit yet. Until story SCP-342 does, the runtime refuses the `RegisterOutlet` action with `ContextError::OutletRegistrationUnavailable` (`SCP-OUTLET-6036`) and changes no state, so the bridge stops at step 2 with that error, runs step 6, and never reaches steps 3 to 5. The test in `src/main.rs` checks that stop.

## Configuration

| Variable | Meaning |
|---|---|
| `SCP_BRIDGE_STORAGE_PATH` | Storage directory, default `scp-bridge-data`. It holds `.key`, `custody/` and `mls/`, the layout `scp-node` uses (`17-persistence-and-storage.md` §17.3). |
| `SCP_STORAGE_KEY` | The SQLCipher key as 64 hex characters. When unset, the bridge reads `.key` from the storage directory, or creates it. |
| `SCP_BRIDGE_TRANSPORT_URL` | The `wss://` URL of the server that hosts both contexts, or `ws://` to a loopback host. Read only once an identity exists. |

## Running

Clone the SCP repository; this template uses path dependencies. It commits no `Cargo.lock`, so copy the repository's lockfile in first; the build then uses the dependency versions the workspace pins, as CI does. A copy outside the repository resolves its own dependency versions.

```sh
cp ../../Cargo.lock .
cargo run
cargo test
```

The tests resolve the operator's DID document from the bridge's DID cache, where the test puts it, so they need no network.

## Customizing

### Change the tool

Replace the `OutletRegistration` in `translator_registration` with your own outlet schema, and `src/translator.rs` with your implementation. The schema must have at least two distinct fields in input or output (schema specificity floor, §9.2.1); `RegisterOutlet` refuses a registration below it.

### Limit the interface

`OutletInterface` carries `rate_limit`, `inbound_rate_limit`, `per_caller_rate_limit`, `outbound_policy` and `inbound_policy`. The bridge sets each to `None`; set them in step 3 to restrict who calls the outlet and how often (§6.2.0).

### Chain depth

Set `ContextParams.max_chain_depth` on Context B to change the depth it accepts. The default is 8 (ADR-043).
