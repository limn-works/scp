# SCP TypeScript SDK

> `@limn-works/scp-ts` -- Shared Context Protocol for TypeScript

Cryptographic identity, encrypted contexts, capability-based auth, and outlet invocation for AI agents. Runs on Bun/Node via a native addon. In the browser, the full protocol runs in-tab via the sibling wasm tier [`@limn-works/scp-ts-wasm`](../typescript-wasm), keys on-device (ADR-057); a remote custodial thin client is now only an optional mode, not the definitive browser story.

## Install

```bash
npm install @limn-works/scp-ts
# or
bun add @limn-works/scp-ts
```

## Quick Start

The identity below asks for `"encrypted_file"` custody (spec `03-identity.md` §3.2.2): its keys live in the encrypted key file `$HOME/.scp/keys.bin`, sealed under the passphrase in the `SCP_KEY_PASSPHRASE` environment variable, so set that variable before you run it. The quick start runs only with a native addon built with the `testing` feature (`cargo build -p scp-ffi-napi --features testing`), because a published addon has no independent next-set substrate and answers `"encrypted_file"`, and a `KeyCustodyProvider`, with `SCP-IDENT-1100`. For a key store you own, pass a `KeyCustodyProvider` to `identityCreateWithCustody`, which creates an `"os_keystore"` identity.

```typescript
import { SCP } from "@limn-works/scp-ts";

// Every call goes through an SCP instance, which takes a required storage backend.
const scp = new SCP({ storage: { type: "in_memory" } });

// Create a cryptographic identity (DID) whose keys live in the encrypted key file.
const identity = await scp.identityCreate("encrypted_file");
console.log(`DID: ${identity.did}`);

// Create an encrypted context that this identity administers.
const ctx = await scp.contextCreate(
  identity,
  {
    ceiling: ["messages:read", "messages:write", "context:close"],
    memoryScope: "ephemeral",
    governance: { model: "single_admin" },
    epochRetention: 8,
    outletRegistrationPolicy: { rules: [] },
  },
);
console.log(`Context: ${ctx.contextId}`);

await scp.shutdown(5);
```

`tests/readme-quickstart.test.ts` reads the block above from this file and runs it.

## Founding a Context with a Node List

A context founded with the create params member `nodeList` publishes a node list (spec 09 §9.6.3). `ContextNodeList` names its two lists, `entries` and `bootstrap`, so they cannot change places. The bridge checks the list before any key is generated and refuses a list that breaks a rule with a `ValidationError` carrying the rule's code:

| Rule | Code |
|------|------|
| `entries` holds 3 to 16 URLs, `bootstrap` 1 to 15 | `SCP-VALID-7160` |
| A URL is at most 128 bytes long | `SCP-VALID-7161` |
| A URL is a node URL: scheme `ws` or `wss`, a path that ends in `/scp/v1`, and for `ws` a host that is an address literal | `SCP-VALID-7162` |
| A URL is in its canonical form (spec 09 §9.18.2): lowercase host, no default port | `SCP-VALID-7163` |
| An entry's host is no local address literal, such as `127.0.0.1` | `SCP-VALID-7164` |
| A bootstrap URL's host is a public address literal, not a host name | `SCP-VALID-7165` |
| A bootstrap URL's host is not a local address literal | `SCP-VALID-7166` |
| No URL repeats within a list | `SCP-VALID-7167` |
| Each list is in strictly ascending byte order | `SCP-VALID-7168` |
| No two URLs of one list name one node (equal port, path and host) | `SCP-VALID-7169` |

A value of another shape, a URL holding a lone surrogate among them, is refused with `SCP-VALID-7000`, and so is a create params object that names a `templateId`, since every template fixes `node_list` to `null`. `scp.contextNodeList(context)` reads the genesis list, the list in force and `paramsHash`. The block runs under the quick start's conditions.

```typescript
import { SCP, ValidationError, type ContextNodeList, type ContextParams } from "@limn-works/scp-ts";

const scp = new SCP({ storage: { type: "in_memory" } });
const founder = await scp.identityCreate("encrypted_file");

const params = (nodeList: ContextNodeList): ContextParams => ({
  ceiling: ["messages:read", "messages:write"],
  memoryScope: "ephemeral",
  governance: { model: "single_admin" },
  epochRetention: 8,
  outletRegistrationPolicy: { rules: [] },
  nodeList,
});

const nodeList: ContextNodeList = {
  entries: [
    "wss://node00.example.com/scp/v1",
    "wss://node01.example.com/scp/v1",
    "wss://node02.example.com/scp/v1",
  ],
  bootstrap: ["ws://8.8.8.1/scp/v1"],
};
const ctx = await scp.contextCreate(founder, params(nodeList));
const read = await scp.contextNodeList(ctx);
console.log(`Genesis entries: ${read.genesis?.entries.length}`);

try {
  await scp.contextCreate(founder, params({ ...nodeList, entries: nodeList.entries.slice(0, 2) }));
} catch (err) {
  if (!(err instanceof ValidationError)) throw err;
  console.log(`Refused: ${err.code}`);
}

await scp.shutdown(5);
```

`tests/readme-quickstart.test.ts` runs the block above.

## Outlets

`ctx.outlets` holds every outlet verb of a context, with the sub-namespaces `ctx.outlets.sessions` and `ctx.outlets.offers`. `ctx.outlets.invoke(...)` opens a stream outside any session and returns an `InvocationHandle`, which is awaitable, for the aggregate, and async-iterable, for each chunk. `ctx.outlets.sessions.invoke(...)` calls the outlet through a session that `ctx.outlets.sessions.open(...)` opened (spec 06 §6.2.1) and returns the output JSON. `ContextId`, `OutletId` and `SessionId` are three distinct branded types, built with `contextId()`, `outletId()` and `sessionId()`, so the compiler rejects a context id passed where an outlet id belongs, an outlet id passed where a session id belongs, and a plain string passed for any of them. An outlet input is a JSON text, named `inputJson`, and every JSON result is returned as text.

The two §6.2.4 sagas are the calls into another context's outlet. `invokeCrossContextSaga` runs the request-response saga and resolves to a `SagaResult` once it commits; `invokeCrossContextStreamingSaga` returns a `StreamingSagaHandle`, which opens the saga on its first `await` or iteration. Each takes one options object whose `target` is a `ContextId` and whose `outletId` is an `OutletId`. The source is the context `ctx.outlets` belongs to and the caller is the identity it is bound to, so neither is an option. `ctx.id` is a context's own id as a `ContextId`.

The SDK prints no token in any error, result, namespace or handle it returns, but an options object is the caller's own plain object and holds its `ucanToken` and `proofTokens` in clear.

```typescript
import {
  type Context,
  type ContextId,
  contextId,
  type OutletId,
} from "@limn-works/scp-ts";

/** A fresh 16-byte §6.2.4 envelope nonce as 32 lowercase hex characters. */
function nonceHex(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function callWeather(
  ctx: Context,
  caller: Context,
  target: ContextId,
  targetOutlet: OutletId,
  ucanToken: string,
): Promise<void> {
  // list and get read the context's registered outlets.
  const weather = (await ctx.outlets.list()).find((outlet) => outlet.name === "weather");
  if (weather === undefined) return;
  console.log("Registered at:", (await ctx.outlets.get(weather.outletId)).registeredAt);

  // invoke: one stream, drained to its End aggregate.
  const handle = ctx.outlets.invoke(weather.outletId, '{"city": "Berlin"}', { ucanToken });
  const aggregate = await handle;
  console.log("Aggregate:", aggregate.value);

  // sessions.open, sessions.invoke, sessions.close: calls through an open session
  // that the context `caller` holds.
  const sessionId = await ctx.outlets.sessions.open(weather.outletId, caller.id);
  const output = await ctx.outlets.sessions.invoke(sessionId, '{"city": "Paris"}', { ucanToken });
  console.log("Session output:", output);
  await ctx.outlets.sessions.close(sessionId);

  // invokeCrossContextSaga: the request-response saga into an outlet of `target`.
  const saga = await ctx.outlets.invokeCrossContextSaga({
    target,
    outletId: targetOutlet,
    inputJson: '{"city": "Rome"}',
    assertedNonceHex: nonceHex(),
    timestampMs: BigInt(Date.now()),
    chainDepth: 0,
  });
  console.log("Saga committed:", saga.sagaId);

  // invokeCrossContextStreamingSaga: the streaming saga, one chunk at a time.
  const stream = ctx.outlets.invokeCrossContextStreamingSaga({
    target,
    outletId: targetOutlet,
    inputJson: '{"city": "Oslo"}',
    assertedNonceHex: nonceHex(),
    timestampMs: BigInt(Date.now()),
    chainDepth: 0,
    ucanToken,
    estimatedChunkCount: 16,
  });
  for await (const chunk of stream) {
    console.log("Chunk:", chunk.kind);
  }
}

// A context id another party gave you, as a ContextId.
console.log(contextId("ctx-from-elsewhere"));
```

Omit `ttlSeconds` and the session persists for the lifetime of the context; set it, as a `bigint` or a safe-integer `number` in `0..2^64-1`, and the outlet's context garbage-collects the session once it expires (spec 06 §6.2.1).

`register(definition)` takes an `OutletDefinition` whose `kind` (`"Query"` or `"Action"`) has no default; the bridge validates the definition and then refuses with `SCP-OUTLET-6036`, because no code builds the outlet Commit until SCP-342. `update(definition)` and `deregister(outletId)` refuse with `SCP-OUTLET-6036` for the same reason, after the bridge validates their argument and before any lookup. `verify(outletId)` refuses an outlet the context does not hold with `SCP-OUTLET-6002` and a registered one with `SCP-OUTLET-6037`, because no executor runs test vectors until SCP-026. `offers` proposes, accepts, revokes and lists outlet interfaces with other contexts. Every verb rejects with the typed SDK error (`OutletError`, `ContextError`, `ValidationError`, ...) carrying the code the bridge or the SDK check raised; `chainDepth` outside `0..255`, `timeoutMs` or `estimatedChunkCount` outside `0..2^32-1`, `ttlSeconds` or `timestampMs` outside `0..2^64-1`, and any of them not an integer, refuse with `ValidationError` `SCP-VALID-7002` before any bridge call. A `RegisteredOutlet` carries `registeredAt` as a `bigint`, and its `terms.registered_at` is that same `bigint`.

## Runtime Support

| Target | FFI Bridge | Runtime |
|--------|-----------|---------|
| Server | napi-rs (native addon) | Bun >= 1.0, Node >= 22 |

In the browser, the full SCP/MLS protocol runs **in-tab** with keys on-device via the sibling wasm tier [`@limn-works/scp-ts-wasm`](../typescript-wasm) (ADR-057, which amends ADR-055's earlier remote-thin-client model) — a capability subset of this package's surface. Running the protocol engine server-side and driving it from the browser as a remote custodial thin client remains available as an optional mode, but is no longer the only browser story. Browser developers should install `@limn-works/scp-ts-wasm`; install exactly one tier per environment.

## API Reference

Generated from source via `typedoc`. Build locally:

```bash
npx typedoc src/index.ts
```

Published API docs are generated on every release by CI.

## Type Declarations

Ships `.d.ts` type declarations for full IDE autocompletion and static analysis. Types are bundled in the `dist/` directory and referenced via `package.json` `"types"` field.

## Examples

See [`examples/`](./examples/) for runnable scripts:

| File | Description |
|------|-------------|
| `basic-messaging.ts` | Create identity, context, send/receive messages |
| `outlet-invocation.ts` | Register and invoke a outlet with test vectors |
| `mcp-integration.ts` | Expose SCP outlets via MCP JSON-RPC server |
| `multi-agent.ts` | Coordinate multiple agents in a shared context |
| `node-demo.ts` | End-to-end NAPI demo: identity, context, messaging, membership |

### Running the examples

Each example creates `"encrypted_file"` identities, so it needs `SCP_KEY_PASSPHRASE` set and writes their keys to `$HOME/.scp/keys.bin`. The commands below point `HOME` at a scratch directory so the run leaves no key file in your home directory.

```bash
# Build the native addon
cargo build -p scp-ffi-napi --release --features testing

# Wire into node_modules (macOS arm64 — adjust for your platform)
PKG_DIR="node_modules/@limn-works/scp-ts-napi-darwin-arm64"
mkdir -p "$PKG_DIR"
cp ../../target/release/libscp_ffi_napi.dylib "$PKG_DIR/index.node"
echo '{"name":"@limn-works/scp-ts-napi-darwin-arm64","version":"0.1.0","main":"index.node"}' > "$PKG_DIR/package.json"

# Run an example (replace node-demo.ts with any file in examples/)
HOME=$(mktemp -d) SCP_KEY_PASSPHRASE=example-passphrase bun run examples/node-demo.ts
```

## Error Handling

`SCP` methods throw subclasses of `ScpError`, each with a machine-readable `code`. Here `contextCreate` rejects an unknown governance model with `ValidationError` code `SCP-VALID-7000`. Like the quick start, this example needs `SCP_KEY_PASSPHRASE` set and a native addon built with the `testing` feature.

```typescript
import { SCP, ValidationError } from "@limn-works/scp-ts";

const scp = new SCP({ storage: { type: "in_memory" } });
const identity = await scp.identityCreate("encrypted_file");
try {
  await scp.contextCreate(
    identity,
    {
      ceiling: ["messages:read"],
      memoryScope: "ephemeral",
      governance: { model: "dictator" },
      epochRetention: 8,
      outletRegistrationPolicy: { rules: [] },
    },
  );
} catch (e) {
  if (!(e instanceof ValidationError)) throw e;
  console.error(`contextCreate rejected the params: ${e.code}`);
} finally {
  await scp.shutdown(5);
}
```

`tests/readme-quickstart.test.ts` runs this block too.

## Source

- Scaffold: `.docs/scaffold/typescript.md`
- Standards: `.docs/standards/typescript.md`
- API sketch: `.docs/sketch.md`
