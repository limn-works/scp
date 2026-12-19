# Cross-Context Tool Bridge

A Rust template demonstrating cross-context tool interfaces (spec section 6.2). Two isolated SCP contexts exchange structured data through a governed bridge: Context A exposes a tool, Context B consumes it, and every interaction is mediated by both contexts' governance, rate-limited, and recorded in both event logs.

## What it does today

The bridge operator is a participant in both contexts, so the bridge first obtains the operator's identity through `create_operator_identity`. No build can create an identity today: creation needs a pre-rotation custody on a substrate that satisfies `09-security-model.md` §9.7.4.1 item 3a, and none ships. `create_operator_identity` is therefore a stub that fails closed with `IdentityError::NoIndependentSubstrate`, code `SCP-IDENT-1100` (`03-identity.md` §3.10.10); story SCP-311 ships the custody it waits on. The binary prints the error and exits 1 before any protocol step runs:

```text
error: SCP-IDENT-1100: no substrate satisfies the independent-residence requirement for next-set keys (security model 9.7.4.1 item 3a), so identity creation fails closed
```

`tests/no_identity.rs` checks that exit. `run_bridge` holds the steps below and takes the operator identity as a parameter; its unit test runs them as an identity built in the test.

Below the identity step, the operator DID comes from the identity, `registered_at` is the current time, and `implementation_hash` is SHA-256 of `src/translator.rs`, the executor's source (`05-contexts.md` §5.4 lets the operator choose the artifact the hash covers). Two things still wait on story SCP-342, which registers an outlet at every member by Commit, and each carries a `// Stub — see SCP-342` marker:

1. **The registration signature.** Each `OutletRegistration` carries `signature: Vec::new()`. The operator signs under `SCP-OUTLET-REGISTRATION-V3:` (`05-contexts.md` §5.4.1) when the registration is sent beside its Commit.
2. **Hand-built contexts.** The template builds its `ContextHandle` and `ContextRoleState` values itself and calls `register_outlet`, `expose_outlet`, `create_interface_offer`, `accept_outlet_interface` and `invoke_cross_context` directly. A production bridge creates its contexts with `Supervisor::create_context`, and the interface and the call then run as governance actions and `Supervisor::start_cross_context_outlet_invocation_saga` on an outlet every member holds, which needs the SCP-342 registration first.

## How cross-context communication works

SCP contexts are fully isolated by default. Agents in Context A cannot read, write, or interact with Context B. The protocol provides two mechanisms for crossing boundaries:

1. **Cross-context tool interfaces** (this template) -- asymmetric, request/response. One context queries another's tool. Both contexts govern every call.
2. **Multi-parent child contexts** -- symmetric, full context. A shared space governed by multiple parent contexts.

Tool interfaces are the right choice for service-style interactions: translation, lookup, computation, or any structured API call across context boundaries.

## How the bridge operates

The bridge follows the bidirectional consent protocol (section 6.2.0.1):

1. **Register an outlet** in Context A using `register_outlet`. The outlet has a declared JSON schema for input and output.
2. **Expose the outlet** from Context A to Context B using `expose_outlet`. This creates an `OutletInterface` with an `OutboundPolicy` (who can call, rate limits, payload size limits). The source side is now approved.
3. **Create an `InterfaceOffer`** via `create_interface_offer`. This captures the full tool schema and has a 7-day expiry. In production, a shared member carries the offer to Context B.
4. **Accept the interface** in Context B using `accept_outlet_interface`. This sets the `InboundPolicy` (allowed source roles, response size limits, spending UCAN requirements). Both sides are now approved.
5. **Invoke across contexts** using `invoke_cross_context`. The bridge enforces:
   - Chain depth limit (default 8, context-configurable per ADR-043) to prevent amplification
   - Bidirectional approval check
   - Per-interface rate limit (default 60 calls/min)
   - Per-caller rate limit (default 10 calls/min)
   - Outbound policy: allowed callers list, payload size limit
   - Source context governance: invoker must hold `OutletCallAll` or `OutletCall(outlet_id)` capability
   - Target context governance: outlet must exist in target registry
   - Inbound policy: response size limit
6. **Event logging** -- both contexts receive a `CrossContextOutletEvent` with a shared `request_id`, providing full provenance of every cross-context call.

The bridge can be torn down unilaterally by either context using `revoke_outlet_interface`.

## Running

Clone the SCP repository; this template uses path dependencies. It commits no `Cargo.lock`, so copy the repository's lockfile in first; the build then uses the dependency versions the workspace pins, as CI does. A copy outside the repository resolves its own dependency versions.

```sh
cp ../../Cargo.lock .
cargo run
cargo test
```

## Customizing

### Change the tool

Replace the `OutletRegistration` in `translator_registration` with your own outlet schema and `src/translator.rs` with your implementation. The schema must have at least two distinct fields in input or output (schema specificity floor, section 9.2.1).

### Restrict callers

Set `OutboundPolicy.allowed_callers` to a list of DIDs that may invoke the interface. When empty, any member with the `OutletInterface` capability can call.

### Adjust rate limits

Both `OutboundPolicy.max_calls_per_minute` and `InboundPolicy.max_calls_per_minute` are enforced. The effective rate is `min(outbound, inbound)`. Per-caller limits default to 10 calls/min.

### Chain depth

Set `ContextParams.max_chain_depth` on the source context to control how many hops a cross-context call can traverse. There is no protocol hard maximum; the default is 8 (ADR-043).

### Stateful sessions

For multi-turn workflows (negotiation, coordination), use `create_session` and `invoke_session` from `scp_core::context::outlets::session` to maintain state across sequential invocations within the governed tool call framework.
