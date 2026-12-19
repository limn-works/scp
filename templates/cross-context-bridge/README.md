# Cross-Context Tool Bridge

A Rust template demonstrating cross-context tool interfaces (spec section 6.2). Two isolated SCP contexts exchange structured data through a governed bridge: Context A exposes a tool, Context B consumes it, and every interaction is mediated by both contexts' governance, rate-limited, and recorded in both event logs.

## Known gaps

The template demonstrates the protocol's checks and does not run the way a production bridge runs. Three gaps remain, and each waits on identity creation reaching production. No build can create an identity today: creation fails closed with `SCP-IDENT-1100` (`03-identity.md` §3.10.10), so the template cannot hold the operator identity a production bridge needs.

1. **Invented operator identifier.** The operator is the string `did:dht:z6MkBridgeOperator`. No key derives it, and no DID document exists for it.
2. **Unsigned outlet registrations.** Each `OutletRegistration` carries `signature: Vec::new()`, `registered_at: 0` and a constant `implementation_hash`. A production registration carries the operator's signature under the `SCP-OUTLET-REGISTRATION-V3:` domain (`05-contexts.md` §5.4.1, `09-security-model.md` §9.7.1).
3. **Direct protocol calls.** The template calls the protocol functions `register_outlet`, `expose_outlet`, `create_interface_offer`, `accept_outlet_interface` and `invoke_cross_context` itself, on hand-built `ContextHandle` and `ContextState` values. A production bridge runs each step through a `Supervisor`; a cross-context call goes through `Supervisor::start_cross_context_outlet_invocation_saga`, which needs a loaded identity.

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

```sh
cargo run
```

## Customizing

### Change the tool

Replace the `OutletRegistration` in step 3 with your own outlet schema and the executor closure in step 8 with your implementation. The schema must have at least two distinct fields in input or output (schema specificity floor, section 9.2.1).

### Restrict callers

Set `OutboundPolicy.allowed_callers` to a list of DIDs that may invoke the interface. When empty, any member with the `OutletInterface` capability can call.

### Adjust rate limits

Both `OutboundPolicy.max_calls_per_minute` and `InboundPolicy.max_calls_per_minute` are enforced. The effective rate is `min(outbound, inbound)`. Per-caller limits default to 10 calls/min.

### Chain depth

Set `ContextParams.max_chain_depth` on the source context to control how many hops a cross-context call can traverse. There is no protocol hard maximum; the default is 8 (ADR-043).

### Stateful sessions

For multi-turn workflows (negotiation, coordination), use `create_session` and `invoke_session` from `scp_core::context::outlets::session` to maintain state across sequential invocations within the governed tool call framework.
