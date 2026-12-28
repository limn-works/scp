#!/usr/bin/env bun
/**
 * Long-lived Bun JSON-RPC server for cross-bridge parity testing.
 *
 * Reads length-prefixed JSON requests on stdin, dispatches to the NAPI
 * bridge based on the `bridge_mode` field, and writes length-prefixed
 * JSON responses on stdout.
 *
 * Wire format (HTTP-style):
 *
 *     Content-Length: N\r\n
 *     \r\n
 *     <N bytes of JSON>
 *
 * Request: `{id, op, args, bridge_mode}` where bridge_mode is "napi".
 * Response: either `{id, ok: true, result: {...}}` on success
 *           or `{id, ok: false, error: {type, code, message}}` on bridge error.
 *
 * Bridge selection is explicit — NO auto-fallback. If a non-NAPI bridge
 * mode is requested, the response is an error. The harness surfaces this
 * as a test failure, not a skip. (The WASM bridge was removed per ADR-055, so
 * this NAPI harness is server-only; the browser runs the full protocol in-tab
 * over `scp-client-wasm` per ADR-057, not through this bridge.)
 *
 * ADR-048 / #1549 Phase 4 PR 4: NAPI ops construct a fresh `addon.SCP()`
 * per call and invoke per-instance methods on the resulting handle. The
 * pre-PR 4 free-function façade and the process-wide default instance
 * it routed to were both deleted.
 *
 * Note: the field is named `bridge_mode` rather than `mode` to avoid a
 * name collision with the DOM `RequestMode` type (DOM types are pulled
 * in by the TypeScript default `lib`). TypeScript merges same-named
 * properties across declarations, and `Request` / `mode` are DOM globals.
 *
 * See ADR-046 and `../runner_client.py`.
 */

// ---------------------------------------------------------------------------
// Frame I/O
// ---------------------------------------------------------------------------

const decoder = new TextDecoder();
const encoder = new TextEncoder();

// Persistent reader and buffer. `Bun.stdin.stream()` must be called once
// for the lifetime of the process — calling it repeatedly loses bytes
// because each call returns a fresh ReadableStream that does not share
// position state with prior readers.
const stdinReader = Bun.stdin.stream().getReader();
let inputBuffer = new Uint8Array(0);

function appendToBuffer(chunk: Uint8Array): void {
  const out = new Uint8Array(inputBuffer.length + chunk.length);
  out.set(inputBuffer, 0);
  out.set(chunk, inputBuffer.length);
  inputBuffer = out;
}

function findSubsequence(haystack: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

const HEADER_TERMINATOR = new Uint8Array([13, 10, 13, 10]);

// Frame-size caps. Matches `runner_client.py`'s MAX_HEADER_BYTES /
// MAX_FRAME_BYTES, and the Kotlin + Swift runners' equivalent limits —
// a misbehaving harness cannot OOM this process by sending a
// pathologically large `Content-Length` or a runaway header with no
// terminator.
const MAX_HEADER_BYTES = 4 * 1024;
const MAX_FRAME_BYTES = 16 * 1024 * 1024;

/** Reads one length-prefixed frame from stdin. Returns null on EOF. */
async function readFrame(): Promise<unknown | null> {
  // Wait for header terminator, bounded by MAX_HEADER_BYTES so a peer
  // that never sends \r\n\r\n can't grow `inputBuffer` unboundedly.
  while (findSubsequence(inputBuffer, HEADER_TERMINATOR) < 0) {
    if (inputBuffer.length > MAX_HEADER_BYTES) {
      throw new Error(
        `header exceeded ${MAX_HEADER_BYTES} bytes without terminator`,
      );
    }
    const { done, value } = await stdinReader.read();
    if (done) {
      if (inputBuffer.length === 0) return null;
      throw new Error(
        `EOF while reading header (buffer size=${inputBuffer.length})`,
      );
    }
    if (value) appendToBuffer(value);
  }

  const headerEnd = findSubsequence(inputBuffer, HEADER_TERMINATOR);
  const headerText = decoder.decode(inputBuffer.subarray(0, headerEnd));
  const match = headerText.match(/Content-Length:\s*(\d+)/i);
  if (!match) {
    throw new Error(`missing Content-Length header, got: ${headerText}`);
  }
  const lengthStr = match[1] ?? "";
  const contentLength = Number.parseInt(lengthStr, 10);
  if (
    !Number.isFinite(contentLength) ||
    contentLength < 0 ||
    contentLength > MAX_FRAME_BYTES
  ) {
    throw new Error(
      `Content-Length out of range: ${lengthStr} (max ${MAX_FRAME_BYTES})`,
    );
  }

  const bodyStart = headerEnd + HEADER_TERMINATOR.length;

  // Wait until the body is fully in the buffer.
  while (inputBuffer.length - bodyStart < contentLength) {
    const { done, value } = await stdinReader.read();
    if (done) {
      throw new Error(
        `EOF while reading body (got ${inputBuffer.length - bodyStart}/${contentLength} bytes)`,
      );
    }
    if (value) appendToBuffer(value);
  }

  const body = inputBuffer.subarray(bodyStart, bodyStart + contentLength);
  const text = decoder.decode(body);

  // Advance the buffer past the consumed frame.
  inputBuffer = inputBuffer.slice(bodyStart + contentLength);

  return JSON.parse(text);
}

async function writeFrame(payload: unknown): Promise<void> {
  const body = JSON.stringify(payload);
  const bodyBytes = encoder.encode(body);
  const header = `Content-Length: ${bodyBytes.length}\r\n\r\n`;
  const headerBytes = encoder.encode(header);
  const out = new Uint8Array(headerBytes.length + bodyBytes.length);
  out.set(headerBytes, 0);
  out.set(bodyBytes, headerBytes.length);
  // Await the write so each frame is fully flushed before the next.
  await Bun.write(Bun.stdout, out);
}

// ---------------------------------------------------------------------------
// Bridge loading — explicit, no auto-fallback
// ---------------------------------------------------------------------------

// biome-ignore lint/suspicious/noExplicitAny: bridge interfaces are complex
type AnyBridge = any;

// Lazy handle to the raw napi-rs native addon. The SDK `createNativeBridge`
// requires a caller-supplied `SCP` (ADR-048 per-instance routing); the
// parity runner talks directly to the raw addon so each op can construct
// a fresh `addon.SCP()` and exercise the class methods under test.
// biome-ignore lint/suspicious/noExplicitAny: raw addon has no TS typings
let napiAddon: any = null;

async function loadNapiAddon(): Promise<typeof napiAddon> {
  if (napiAddon !== null) return napiAddon;
  const platformMap: Record<string, string> = {
    "linux-x64": "@limn-works/scp-ts-napi-linux-x64-gnu",
    "linux-arm64": "@limn-works/scp-ts-napi-linux-arm64-gnu",
    "darwin-x64": "@limn-works/scp-ts-napi-darwin-x64",
    "darwin-arm64": "@limn-works/scp-ts-napi-darwin-arm64",
    "win32-x64": "@limn-works/scp-ts-napi-win32-x64-msvc",
  };
  const key = `${process.platform}-${process.arch}`;
  const packageName = platformMap[key];
  if (packageName === undefined) {
    throw new Error(`parity runner: no NAPI addon for platform ${key}`);
  }
  const { createRequire } = await import("node:module");
  const { fileURLToPath } = await import("node:url");
  // Resolve via a file inside bindings/typescript so Node's module
  // resolution walks the TS workspace's node_modules tree (where CI
  // wires `@limn-works/scp-ts-napi-linux-x64-gnu`). This file sits in
  // bindings/python/tests/bridge_parity/helpers/, a different subtree
  // that cannot see the NAPI addon package.
  const typescriptAnchor = fileURLToPath(new URL("../../../../../bindings/typescript/package.json", import.meta.url));
  const req = createRequire(typescriptAnchor);
  napiAddon = req(packageName);
  if (typeof napiAddon.SCP !== "function") {
    throw new Error(
      "parity runner: NAPI addon does not expose the SCP class — " +
        "this addon was built before Phase 4 PR 1. Rebuild " +
        "`cargo build -p scp-ffi-napi` against the current tree.",
    );
  }
  return napiAddon;
}

/**
 * Constructs a fresh raw-NAPI `SCP` instance.
 *
 * Every NAPI op in this runner calls this to get a per-call bridge
 * instance. We intentionally do NOT cache: parity ops must be
 * independent, and ADR-048 places registry state on the instance.
 */
async function newNapiScp(): Promise<AnyBridge> {
  const addon = await loadNapiAddon();
  // Storage selection is required (spec §17.6): the raw NAPI constructor
  // takes a JSON storage-config string. Parity ops use explicit in-memory.
  // biome-ignore lint/suspicious/noExplicitAny: raw constructor is untyped
  return new (addon.SCP as new (configJson: string) => any)('{"type":"in_memory"}');
}

/** Rejects any bridge mode other than NAPI. The parity matrix only routes
 * `napi` to this runner (the WASM bridge was removed per ADR-055); a
 * non-NAPI mode reaching here is a harness wiring bug, surfaced loudly. */
function requireNapi(mode: BridgeMode): void {
  if (mode !== "napi") {
    throw new Error(
      `bun runner only serves the NAPI bridge; got bridge_mode '${mode}'`,
    );
  }
}

function resetBridgeCaches(): void {
  // Drop references so the next loader call re-imports. Bun's module
  // cache still holds the underlying ESM, so we are only clearing
  // runner-local closures. Per-op SCP instances are constructed fresh
  // regardless, so the "reset" semantics from the Python harness mean
  // "don't reuse cached bridge imports" — which this accomplishes.
  napiAddon = null;
}

/**
 * Emit a one-shot startup diagnostic so operators can see that the runner
 * came up. The bun runner serves only the NAPI bridge; the addon is loaded
 * lazily on first op, so there is no eager module path to report here.
 */
function emitStartupDiagnostic(): void {
  process.stderr.write(
    `${JSON.stringify({
      event: "bridge_parity_runner_loaded",
      runner: "bun",
      bridge: "napi",
    })}\n`,
  );
}

// ---------------------------------------------------------------------------
// Op dispatch
// ---------------------------------------------------------------------------

type BridgeMode = "napi";

// Named `BridgeRequest` (not `Request`) and the field `bridgeMode` (not
// `mode`) to avoid collisions with the DOM `Request` / `RequestMode`
// globals that Bun's type package pulls in transitively.
interface BridgeRequest {
  id: number;
  op: string;
  args: Record<string, unknown>;
  bridgeMode: BridgeMode;
}

interface OkResponse {
  id: number;
  ok: true;
  result: Record<string, unknown>;
}

interface ErrResponse {
  id: number;
  ok: false;
  error: { type: string; code: string; message: string };
}

function toErr(id: number, err: unknown): ErrResponse {
  if (err instanceof Error) {
    const codeMatch = err.message.match(/SCP-[A-Z]+-\d+/);
    return {
      id,
      ok: false,
      error: {
        type: err.constructor.name,
        code: codeMatch ? codeMatch[0] : "UNKNOWN",
        message: err.message,
      },
    };
  }
  return {
    id,
    ok: false,
    error: { type: "unknown", code: "UNKNOWN", message: String(err) },
  };
}

async function dispatch(req: BridgeRequest): Promise<OkResponse | ErrResponse> {
  try {
    switch (req.op) {
      case "identity_create":
        return { id: req.id, ok: true, result: await opIdentityCreate(req) };
      case "context_create":
        return { id: req.id, ok: true, result: await opContextCreate(req) };
      case "invalid_capability_rejected":
        return {
          id: req.id,
          ok: true,
          result: await opInvalidCapability(req),
        };
      case "event_log_append":
        return { id: req.id, ok: true, result: await opEventLogAppend(req) };
      case "context_create_with_node_list":
        return {
          id: req.id,
          ok: true,
          result: await opContextCreateWithNodeList(req),
        };
      case "context_create_node_list_refused":
        return {
          id: req.id,
          ok: true,
          result: await opContextCreateNodeListRefused(req),
        };
      case "sign_message":
        return { id: req.id, ok: true, result: await opSignMessage(req) };
      case "outlet_register":
        return { id: req.id, ok: true, result: await opOutletRegister(req) };
      case "ucan_mint":
        return { id: req.id, ok: true, result: await opUcanMint(req) };
      case "ucan_validate_malformed":
        return {
          id: req.id,
          ok: true,
          result: await opUcanValidateMalformed(req),
        };
      case "ucan_evaluate_malformed":
        return {
          id: req.id,
          ok: true,
          result: await opUcanEvaluateMalformed(req),
        };
      case "ucan_evaluate_structured":
        return {
          id: req.id,
          ok: true,
          result: await opUcanEvaluateStructured(req),
        };
      case "transport_status":
        return {
          id: req.id,
          ok: true,
          result: await opTransportStatus(req),
        };
      case "event_log_query_filtered":
        return {
          id: req.id,
          ok: true,
          result: await opEventLogQueryFiltered(req),
        };
      case "event_log_verify":
        return {
          id: req.id,
          ok: true,
          result: await opEventLogVerify(req),
        };
      case "outlet_registry_read":
        return {
          id: req.id,
          ok: true,
          result: await opOutletRegistryRead(req),
        };
      case "unregistered_did_rejected":
        return {
          id: req.id,
          ok: true,
          result: await opUnregisteredDidRejected(req),
        };
      case "outlet_capability_parse":
        return {
          id: req.id,
          ok: true,
          result: await opOutletCapabilityParse(req),
        };
      default:
        return {
          id: req.id,
          ok: false,
          error: {
            type: "UnknownOp",
            code: "TEST-PARITY-1001",
            message: `unknown op: ${req.op}`,
          },
        };
    }
  } catch (err: unknown) {
    return toErr(req.id, err);
  }
}

// ---------------------------------------------------------------------------
// Op implementations
// ---------------------------------------------------------------------------

// Converts a hex string (expected 64 chars = 32 bytes) to the native seed
// representation NAPI accepts (a Node `Buffer`). Surfaces in Rust as 32 bytes.
function seedFromHex(hex: string | undefined): unknown {
  if (hex === undefined) return undefined;
  if (hex.length !== 64) {
    throw new Error(
      `seed_hex must be 64 chars (32 bytes), got ${hex.length}`,
    );
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return Buffer.from(bytes);
}

async function opIdentityCreate(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const custody = String(req.args.custody ?? "in_memory");
  const seedHex =
    typeof req.args.seed_hex === "string" ? req.args.seed_hex : undefined;
  // ADR-048: every NAPI bridge operation routes through a per-instance
  // `SCP.identityCreate(custody, testingSeed?: Buffer)`. The raw addon
  // exposes `SCP` as a constructor; we instantiate it fresh per op so
  // parity cases are independent.
  const scp = await newNapiScp();
  const testingSeed = seedFromHex(seedHex);
  const handle = await scp.identityCreate(custody, testingSeed);
  return {
    did: handle.did,
    custody,
    verifying_key: handle.verifyingKey ?? handle.verifying_key ?? null,
  };
}

// Every create declares a non-empty ceiling: the NAPI bridge rejects an
// absent or null one with SCP-VALID-7004 and an empty one with SCP-VALID-7005
// (construction.md M2).
const PARITY_CEILING = ["messages:read", "messages:write"];

async function opContextCreate(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const params = (req.args.params as Record<string, unknown>) ?? {
    governance: { model: "single_admin" },
    epochRetention: 8,
    outletRegistrationPolicy: { rules: [] },
    mode: "encrypted",
    ceiling: PARITY_CEILING,
  };
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(identity, JSON.stringify(params));
  return {
    context_id: handle.contextId,
    creator_did: identity.did,
    mode: String(params.mode),
  };
}

// The params of the node-list ops: `opContextCreate`'s, plus the
// `nodeList` the request carries (spec 05 §5.12.3.5).
function nodeListParams(req: BridgeRequest): Record<string, unknown> {
  return {
    governance: { model: "single_admin" },
    epochRetention: 8,
    outletRegistrationPolicy: { rules: [] },
    mode: "encrypted",
    ceiling: PARITY_CEILING,
    nodeList: req.args.nodeList,
  };
}

type NapiNodeList = { entries: string[]; bootstrap: string[] };

function listForm(raw: NapiNodeList | null | undefined): NapiNodeList | null {
  if (raw === null || raw === undefined) return null;
  return { entries: [...raw.entries], bootstrap: [...raw.bootstrap] };
}

async function opContextCreateWithNodeList(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(
    identity,
    JSON.stringify(nodeListParams(req)),
  );
  const read = await scp.contextNodeList(handle);
  return {
    genesis: listForm(read.genesis),
    in_force: listForm(read.inForce),
    params_hash: read.paramsHash,
  };
}

async function opContextCreateNodeListRefused(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  try {
    await scp.contextCreate(identity, JSON.stringify(nodeListParams(req)));
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    const codeMatch = message.match(/SCP-[A-Z]+-\d+/);
    return {
      error: {
        type: err instanceof Error ? err.constructor.name : "unknown",
        code: codeMatch ? codeMatch[0] : "UNKNOWN",
        message,
      },
    };
  }
  return {
    error: { type: "none", code: "NONE", message: "no error raised" },
  };
}

async function opInvalidCapability(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const fakeDid =
    "did:dht:znevercreatednevercreatednevercreatednevercreated";
  const badChallenge =
    '{"protocol":"scpid/1","nonce":"00","audience":"x","issued_at":0,"expires_at":0}';
  try {
    const scp = await newNapiScp();
    scp.scpidSign(fakeDid, "#active", badChallenge, null);
  } catch (err: unknown) {
    if (err instanceof Error) {
      const codeMatch = err.message.match(/SCP-[A-Z]+-\d+/);
      return {
        error: {
          type: err.constructor.name,
          code: codeMatch ? codeMatch[0] : "UNKNOWN",
          message: err.message,
        },
      };
    }
    return {
      error: { type: "unknown", code: "UNKNOWN", message: String(err) },
    };
  }
  return {
    error: { type: "none", code: "NONE", message: "no error raised" },
  };
}

// Shape-valid `did:dht:z…` DID guaranteed NOT to be in any bridge's
// identity registry. Mirrors
// `seed_operations.py::FAKE_UNREGISTERED_DID` — MUST match byte-for-byte
// so the parity harness lines every bridge up against the same input.
const FAKE_UNREGISTERED_DID =
  "did:dht:znever1never1never1never1never1never1never1never1never1never1neva";

async function opUnregisteredDidRejected(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  // Valid SCPID challenge (passes shape validation). Paired with a DID
  // that is NOT in this instance's identity registry, `scpidSign` must
  // reach the registry-lookup step and reject with SCP-IDENT-1001.
  // Matches `seed_operations.py::_py_unregistered_did_rejected`.
  //
  // Per-instance registries (ADR-048): every NAPI `SCP` starts with an
  // empty identity registry. A hard-coded FAKE_UNREGISTERED_DID is
  // therefore guaranteed to miss the lookup whether we create other
  // identities on this instance or not. We do not populate the registry
  // here — a fresh `SCP` is all the setup the op needs.
  const nowMs = Date.now();
  const challenge = JSON.stringify({
    protocol: "scpid/1.0",
    nonce: "aa".repeat(32),
    audience: "https://parity-test.example.com",
    issued_at: nowMs,
    expires_at: nowMs + 60_000,
  });
  try {
    const scp = await newNapiScp();
    scp.scpidSign(FAKE_UNREGISTERED_DID, "#active", challenge, null);
  } catch (err: unknown) {
    if (err instanceof Error) {
      const codeMatch = err.message.match(/SCP-[A-Z]+-\d+/);
      return {
        error: {
          type: err.constructor.name,
          code: codeMatch ? codeMatch[0] : "UNKNOWN",
        },
      };
    }
    return { error: { type: "unknown", code: "UNKNOWN" } };
  }
  return { error: { type: "none", code: "NONE" } };
}

async function opEventLogAppend(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(
    identity,
    JSON.stringify({ governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling: PARITY_CEILING }),
  );
  const events = await scp.eventLogQuery(handle, undefined);
  const first = events[0];
  if (!first) return { event_count: 0, first_event_type: "", first_sequence: 0 };
  return {
    event_count: events.length,
    first_event_type: String(first.eventType),
    first_sequence: Number(first.sequence ?? 0),
  };
}

// -- ops 6-10 -------------------------------------------------------------

// Shared outlet registration body — pinned across bridges in
// `seed_operations.py::OP_OUTLET_REGISTER`.
const PARITY_OUTLET_NAME = "parity_probe";
const PARITY_OUTLET_SCHEMA = {
  input: {
    type: "object",
    properties: {
      x: { type: "integer" },
      label: { type: "string" },
    },
  },
  output: {
    type: "object",
    properties: {
      y: { type: "integer" },
      status: { type: "string" },
    },
  },
};
const PARITY_OUTLET_CEILING = [
  "messages:read",
  "messages:write",
  "outlet:register",
  "outlet_call:*",
];

async function opOutletRegister(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const ceiling = (req.args.ceiling as string[]) ?? PARITY_OUTLET_CEILING;
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling };
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(identity, JSON.stringify(params));
  // NapiOutletDefinition fields are camelCase on the JS side (napi-rs
  // renames `input_schema_json` → `inputSchemaJson`) and expect JSON
  // STRINGS, not nested objects. Matches
  // `crates/scp-ffi/napi/src/outlets.rs::NapiOutletDefinition`.
  // napi-rs `Option<T>` fields are serialized from JS `undefined`, not
  // `null` — passing `null` hits the non-null `FromNapiValue<String>`
  // path and errors with "Failed to convert JavaScript value `Null`".
  // Omit optional fields entirely; napi-rs reads them as `None`.
  // No bridge builds the outlet Commit yet (SCP-342), so a valid
  // registration refuses with SCP-OUTLET-6036; the op reports that error.
  try {
    await scp.outletRegister(handle, {
      name: PARITY_OUTLET_NAME,
      description: "parity harness probe outlet",
      // Action = the historical default; keeps the deterministic outlet_id and
      // UCAN-stem preimage identical to pre-`kind` parity fixtures. Override via
      // the op payload to exercise Query outlets.
      kind: (req.args.kind as "Query" | "Action") ?? "Action",
      readsContext: [],
      declaredCapabilities: [],
      messageCatalog: [],
      inputSchemaJson: JSON.stringify(PARITY_OUTLET_SCHEMA.input),
      outputSchemaJson: JSON.stringify(PARITY_OUTLET_SCHEMA.output),
      implementationHash: new Array<number>(32).fill(0xab),
      operatorDid: identity.did,
    });
  } catch (err) {
    if (err instanceof Error) {
      const codeMatch = err.message.match(/SCP-[A-Z]+-\d+/);
      return {
        error: {
          type: err.constructor.name,
          code: codeMatch ? codeMatch[0] : "UNKNOWN",
        },
      };
    }
    return { error: { type: "unknown", code: "UNKNOWN" } };
  }
  return { error: { type: "none", code: "NONE" } };
}

async function opUcanMint(req: BridgeRequest): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const memberDid = String(req.args.member_did);
  const capabilities = (req.args.capabilities as string[]) ?? ["messages:read"];
  const ceiling = (req.args.ceiling as string[]) ?? ["messages:read"];
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling };
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(identity, JSON.stringify(params));
  const token = await scp.ucanMint(handle, memberDid, capabilities);
  return {
    issuer: token.issuer,
    audience: token.audience,
    capability_count: token.capabilities.length,
  };
}

async function opUcanValidateMalformed(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const ceiling = (req.args.ceiling as string[]) ?? ["messages:read"];
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling };
  const badToken = "not.a.jwt";
  const capability = "scp:ctx:any/messages:read";
  try {
    const scp = await newNapiScp();
    const identity = await scp.identityCreate("in_memory");
    const handle = await scp.contextCreate(
      identity,
      JSON.stringify(params),
    );
    // Fail-closed presenting-agent gate: supply one so the malformed JWT is
    // rejected at PARSE (the behavior under test), not short-circuited.
    await scp.ucanValidate(handle, badToken, capability, identity.did);
  } catch (err: unknown) {
    if (err instanceof Error) {
      const codeMatch = err.message.match(/SCP-[A-Z]+-\d+/);
      return {
        error: {
          type: err.constructor.name,
          code: codeMatch ? codeMatch[0] : "UNKNOWN",
        },
      };
    }
    return { error: { type: "unknown", code: "UNKNOWN" } };
  }
  return { error: { type: "none", code: "NONE" } };
}

async function opUcanEvaluateMalformed(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const ceiling = (req.args.ceiling as string[]) ?? ["messages:read"];
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling };
  const badToken = "not.a.jwt";
  const capability = "scp:ctx:any/messages:read";
  try {
    const scp = await newNapiScp();
    const identity = await scp.identityCreate("in_memory");
    const handle = await scp.contextCreate(
      identity,
      JSON.stringify(params),
    );
    // Fail-closed presenting-agent gate: supply one so the malformed JWT is
    // rejected at PARSE (the behavior under test), not short-circuited.
    await scp.ucanEvaluate(handle, badToken, capability, identity.did);
  } catch (err: unknown) {
    if (err instanceof Error) {
      const codeMatch = err.message.match(/SCP-[A-Z]+-\d+/);
      return {
        error: {
          type: err.constructor.name,
          code: codeMatch ? codeMatch[0] : "UNKNOWN",
        },
      };
    }
    return { error: { type: "unknown", code: "UNKNOWN" } };
  }
  return { error: { type: "none", code: "NONE" } };
}

async function opUcanEvaluateStructured(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  // Mint a VALID root token granting `messages:read`, then evaluate it
  // requiring `messages:write` (a capability the token does NOT grant). Core
  // `evaluate_ucan` short-circuits at grant-match, returning the partial-false
  // struct {tokensValid:true, signaturesValid:false, ...rest false} WITHOUT
  // throwing. This is the no-throw counterpart to opUcanEvaluateMalformed.
  const memberDid = String(req.args.member_did);
  const capabilities = (req.args.capabilities as string[]) ?? ["messages:read"];
  const requiredCap = String(req.args.required_capability ?? "messages:write");
  const ceiling = (req.args.ceiling as string[]) ?? ["messages:read"];
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling };
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(identity, JSON.stringify(params));
  const token = await scp.ucanMint(handle, memberDid, capabilities);
  const required = `scp:ctx:${handle.contextId}/${requiredCap}`;
  // Presenting agent is REQUIRED (fail-closed): pass the token's audience (the
  // minted member DID) so the step-5 audience check passes and the failing
  // stage is purely the grant-match, identical across bridges.
  const result = await scp.ucanEvaluate(handle, token.encoded, required, memberDid);
  return {
    tokens_valid: result.tokensValid,
    signatures_valid: result.signaturesValid,
    within_ceiling: result.withinCeiling,
    nonce_valid: result.nonceValid,
    not_revoked: result.notRevoked,
    time_bounds_valid: result.timeBoundsValid,
  };
}

// Answers the §5.4.2.1 parse-fixture probes through the NAPI scoped-capability
// check (`checkScopedCapability`, a free function on the addon): each probe is
// a granted list and a required string, and the answer is "grant" or "deny".
// Mirrors `seed_operations.py::_py_outlet_capability_parse`, which builds the
// probes and the verdicts they must yield.
async function opOutletCapabilityParse(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const probes = req.args.probes;
  if (!Array.isArray(probes)) {
    throw new Error("outlet_capability_parse: args.probes must be an array");
  }
  const addon = await loadNapiAddon();
  const check = addon.checkScopedCapability as (granted: string[], required: string) => boolean;
  const verdicts = probes.map((probe: unknown) => {
    const { granted, required } = (probe ?? {}) as { granted?: unknown; required?: unknown };
    if (
      !Array.isArray(granted) ||
      !granted.every((value) => typeof value === "string") ||
      typeof required !== "string"
    ) {
      throw new Error(
        "outlet_capability_parse: every probe needs a string array `granted` and a string `required`",
      );
    }
    return check(granted as string[], required) ? "grant" : "deny";
  });
  return { verdicts };
}

async function opTransportStatus(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  // NAPI exposes a handleless transport probe via
  // `SCP.transportStatus(null)` — the `null` opts into the
  // BridgeInstance-level stateless snapshot.
  const scp = await newNapiScp();
  const status = await scp.transportStatus(null);
  return {
    connected: status.connected ?? false,
    relay_url: status.relayUrl ?? status.relay_url ?? null,
    latency_ms: status.latencyMs ?? status.latency_ms ?? null,
  };
}

async function opEventLogQueryFiltered(
  req: BridgeRequest,
): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const filter = (req.args.filter as Record<string, unknown>) ?? {
    event_type: "ContextCreated",
  };
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling: PARITY_CEILING };
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(identity, JSON.stringify(params));
  // Raw NAPI `eventLogQuery` takes `filter_json: Option<String>`, not
  // an Object. Pass a JSON-encoded filter.
  const events = await scp.eventLogQuery(handle, JSON.stringify(filter));
  const first = events[0];
  return {
    event_count: events.length,
    first_event_type: first ? String(first.eventType) : "",
  };
}

// The most compact MessagePack encoding of a non-negative integer.
function mpUint(value: number): Uint8Array {
  if (value < 0x80) return Uint8Array.of(value);
  if (value < 0x100) return Uint8Array.of(0xcc, value);
  if (value < 0x10000) return Uint8Array.of(0xcd, value >> 8, value & 0xff);
  if (value < 0x100000000) {
    return Uint8Array.of(0xce, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
  }
  const out = new Uint8Array(9);
  out[0] = 0xcf;
  new DataView(out.buffer).setBigUint64(1, BigInt(value));
  return out;
}

function mpStr(text: string): Uint8Array {
  const raw = encoder.encode(text);
  if (raw.length < 32) return concatBytes([Uint8Array.of(0xa0 | raw.length), raw]);
  if (raw.length < 0x100) return concatBytes([Uint8Array.of(0xd9, raw.length), raw]);
  return concatBytes([Uint8Array.of(0xda, raw.length >> 8, raw.length & 0xff), raw]);
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(new Bun.CryptoHasher("sha256").update(bytes).digest());
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// `rmp_serde(Event)` of a `ContextCreated` event at `sequence` 0: an empty
// payload, a zero `prev_hash`, an empty signature. Mirrors
// `seed_operations.py::_context_created_bytes`.
function contextCreatedBytes(actorDid: string, timestamp: number, sequence = Uint8Array.of(0x00)): Uint8Array {
  return concatBytes([
    Uint8Array.of(0x97),
    mpStr("ContextCreated"),
    mpStr(actorDid),
    mpUint(timestamp),
    sequence,
    Uint8Array.of(0x91, 0xc4, 0x00, 0xdc, 0x00, 0x20),
    new Uint8Array(32),
    Uint8Array.of(0xc4, 0x00),
  ]);
}

// The RFC 6962 Merkle tree hash of `leaves` (leaf hashes).
function rfc6962Root(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0] as Uint8Array;
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return sha256(
    concatBytes([Uint8Array.of(0x01), rfc6962Root(leaves.slice(0, split)), rfc6962Root(leaves.slice(split))]),
  );
}

async function verifyError(
  scp: AnyBridge,
  handle: unknown,
  claim: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  try {
    await scp.eventLogVerify(handle, JSON.stringify(claim));
    return { error: { type: "none", code: "NONE" } };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    const codeMatch = message.match(/SCP-[A-Z]+-\d+/);
    return {
      error: {
        type: err instanceof Error ? err.constructor.name : "unknown",
        code: codeMatch ? codeMatch[0] : "UNKNOWN",
      },
    };
  }
}

// Lists the outlets and outlet interfaces of a new context and reads an
// outlet it does not hold, through the NAPI `outletList`,
// `outletInterfaceList` and `outletGet` exports; then closes the context
// through `contextClose` and makes the three reads again, each of which must
// refuse. Mirrors `seed_operations.py::_py_outlet_registry_read`.
async function opOutletRegistryRead(req: BridgeRequest): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const outletId = String(req.args.outlet_id);
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling: [...PARITY_CEILING, "context:close"] };
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(identity, JSON.stringify(params));
  const outlets = await scp.outletList(handle);
  const interfaces = await scp.outletInterfaceList(handle);
  const absent = await registryReadError(() => scp.outletGet(handle, outletId));
  await scp.contextClose(handle, identity.did);
  const closedList = await registryReadError(() => scp.outletList(handle));
  const closedGet = await registryReadError(() => scp.outletGet(handle, outletId));
  const closedInterfaces = await registryReadError(() => scp.outletInterfaceList(handle));
  return {
    outlet_count: outlets.length,
    interface_count: interfaces.length,
    absent_get: absent,
    closed_list: closedList,
    closed_get: closedGet,
    closed_interfaces: closedInterfaces,
  };
}

// Runs one registry read and reports its refusal as `{ error: { type, code } }`,
// or `{ error: { type: "none", code: "NONE" } }` when the read succeeds.
async function registryReadError(read: () => Promise<unknown>): Promise<Record<string, unknown>> {
  try {
    await read();
    return { error: { type: "none", code: "NONE" } };
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    const codeMatch = message.match(/SCP-[A-Z]+-\d+/);
    return {
      error: {
        type: err instanceof Error ? err.constructor.name : "unknown",
        code: codeMatch ? codeMatch[0] : "UNKNOWN",
      },
    };
  }
}

// Answers the seven claims of `seed_operations.py::_py_event_log_verify`
// through the NAPI `eventLogVerify` export, at a head this runner computes
// from the bridge's own event-log query.
async function opEventLogVerify(req: BridgeRequest): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const params = { governance: { model: "single_admin" }, epochRetention: 8, outletRegistrationPolicy: { rules: [] }, mode: "encrypted", ceiling: PARITY_CEILING };
  const scp = await newNapiScp();
  const identity = await scp.identityCreate("in_memory");
  const handle = await scp.contextCreate(identity, JSON.stringify(params));
  const events = [...(await scp.eventLogQuery(handle, null))].sort(
    (a, b) => Number(a.sequence) - Number(b.sequence),
  );
  const created = events.filter((e) => String(e.eventType) === "ContextCreated");
  const first = created[0];
  if (created.length !== 1 || !first) {
    throw new Error(`expected one ContextCreated event, got ${created.length}`);
  }
  const leafHashOf = (e: { payloadJson: string }): string =>
    String((JSON.parse(e.payloadJson) as Record<string, unknown>).hash);
  const treeSize = events.length;
  const root = toHex(rfc6962Root(events.map((e) => fromHex(leafHashOf(e)))));
  const leafIndex = Number(first.sequence);
  const actorDid = String(first.actorDid);
  const timestamp = Number(first.timestamp);
  const present = contextCreatedBytes(actorDid, timestamp);
  const inclusionClaim = (size: number, claimRoot: string) => ({
    type: "inclusion",
    leaf_index: leafIndex,
    tree_size: size,
    root: claimRoot,
  });
  const absenceClaim = (event: Uint8Array, claimRoot: string) => ({
    type: "absence",
    event: toHex(event),
    tree_size: treeSize,
    root: claimRoot,
  });
  const verify = async (claim: Record<string, unknown>) => {
    const proof = await scp.eventLogVerify(handle, JSON.stringify(claim));
    return { proof, details: JSON.parse(proof.detailsJson) as Record<string, unknown> };
  };

  const { proof, details } = await verify(inclusionClaim(treeSize, root));
  const inclusion = {
    proof_type: String(proof.proofType),
    verified: Boolean(proof.verified),
    leaf_index: Number(details.leaf_index),
    tree_size: Number(details.tree_size),
    path_length: (details.path as unknown[]).length,
    leaf_hash_hex_length: String(details.leaf_hash).length,
    detail_keys: Object.keys(details).sort(),
  };
  const foreign = await verify(inclusionClaim(treeSize, FOREIGN_ROOT));
  const absent = contextCreatedBytes(actorDid, timestamp + 1);
  const honest = await verify(absenceClaim(absent, root));
  const occupant = honest.details.occupant as Record<string, unknown>;
  const absenceForeign = await verify(absenceClaim(absent, FOREIGN_ROOT));
  return {
    leaf_index_claimed: leafIndex,
    tree_size: treeSize,
    event_bytes_match_leaf: toHex(sha256(concatBytes([Uint8Array.of(0x00), present]))) === leafHashOf(first),
    inclusion,
    inclusion_foreign_root_verified: Boolean(foreign.proof.verified),
    inclusion_beyond_log: await verifyError(scp, handle, inclusionClaim(treeSize + 1, root)),
    absence_present: await verifyError(scp, handle, absenceClaim(present, root)),
    absence_honest: {
      proof_type: String(honest.proof.proofType),
      verified: Boolean(honest.proof.verified),
      sequence: Number(honest.details.sequence),
      tree_size: Number(honest.details.tree_size),
      occupant_leaf_index: Number(occupant.leaf_index),
      detail_keys: Object.keys(honest.details).sort(),
    },
    absence_foreign_root_verified: Boolean(absenceForeign.proof.verified),
    absence_non_canonical: await verifyError(
      scp,
      handle,
      absenceClaim(contextCreatedBytes(actorDid, timestamp, Uint8Array.of(0xcc, 0x00)), root),
    ),
  };
}

const FOREIGN_ROOT = "ab".repeat(32);

async function opSignMessage(req: BridgeRequest): Promise<Record<string, unknown>> {
  requireNapi(req.bridgeMode);
  const audience = String(
    req.args.audience ?? "https://parity-test.example.com",
  );
  const ttl = Number(req.args.ttl_seconds ?? 60);
  const seedHex =
    typeof req.args.seed_hex === "string" ? req.args.seed_hex : undefined;
  // Optional `signed_at_override` (ms since epoch). When present, the
  // bridge pins `signed_at` to that value so Ed25519 signatures are
  // byte-exact across PyO3/NAPI/UniFFI under the shared seed.
  const signedAtOverride =
    typeof req.args.signed_at_override === "number"
      ? Number(req.args.signed_at_override)
      : undefined;
  const scp = await newNapiScp();
  const testingSeed = seedFromHex(seedHex);
  const identity = await scp.identityCreate("in_memory", testingSeed);
  // `scpidChallenge` on the NAPI bridge is an `Scp` method after
  // ADR-048 Phase D — every entry point routes through the instance
  // for handle affinity. It is stateless (no registry lookup), but
  // still hangs off `scp` so the API surface is uniform.
  const challenge = scp.scpidChallenge(audience, ttl);
  const patched = patchChallengeForOverride(challenge, signedAtOverride);
  const overrideArg =
    signedAtOverride === undefined ? null : BigInt(signedAtOverride);
  const responseJson = scp.scpidSign(
    identity.did,
    "#active",
    patched,
    overrideArg,
  );
  const response = JSON.parse(responseJson);
  return {
    protocol: response.protocol,
    did: response.did,
    signing_key_id: response.signing_key_id,
    signature: response.signature,
  };
}

/// When a `signed_at_override` is supplied, the challenge must match
/// the pinned fixture used by the Python harness AND the scp-runtime
/// golden-value test. We REPLACE the bridge-issued challenge with the
/// pinned one so every bridge feeds `scpid_sign` the same canonical
/// hash inputs. `expires_at` is set far in the future (year 2286) so
/// wall-clock expiry can't trip the bridge-side expiry check.
function patchChallengeForOverride(
  _challengeJson: string,
  override: number | undefined,
): string {
  if (override === undefined) {
    return _challengeJson;
  }
  return JSON.stringify({
    protocol: "scpid/1.0",
    nonce: PARITY_NONCE_HEX,
    audience: "https://parity-test.example.com",
    issued_at: override,
    expires_at: PARITY_CHALLENGE_EXPIRES_AT_MS,
  });
}

/// Fixed 32-byte nonce used when `signed_at_override` pins the SCPID
/// response. Must match `bindings/python/tests/bridge_parity/seed_operations.py`
/// (PARITY_NONCE_HEX).
const PARITY_NONCE_HEX = "aa".repeat(32);
/// Year-2286 timestamp — far enough in the future that wall-clock
/// expiry cannot trip the SCPID expiry check. Must match the
/// Python harness's PARITY_CHALLENGE_EXPIRES_AT_MS.
const PARITY_CHALLENGE_EXPIRES_AT_MS = 9_999_999_999_000;

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

// Best-effort id extraction from a partially-parsed request.
function extractRequestId(value: unknown): number {
  if (
    value !== null &&
    typeof value === "object" &&
    "id" in value &&
    typeof (value as { id: unknown }).id === "number"
  ) {
    return (value as { id: number }).id;
  }
  return -1;
}

async function main(): Promise<void> {
  emitStartupDiagnostic();
  while (true) {
    let req: unknown;
    try {
      req = await readFrame();
    } catch (err) {
      await writeFrame({
        id: -1,
        ok: false,
        error: {
          type: "FrameError",
          code: "TEST-PARITY-1000",
          message: String(err),
        },
      });
      continue;
    }

    if (req === null) break; // EOF

    if (
      typeof req !== "object" ||
      req === null ||
      !("op" in req) ||
      !("bridgeMode" in req)
    ) {
      await writeFrame({
        id: extractRequestId(req),
        ok: false,
        error: {
          type: "ProtocolError",
          code: "TEST-PARITY-1002",
          message: "malformed request",
        },
      });
      continue;
    }

    const typed = req as BridgeRequest;

    if (typed.op === "shutdown") {
      await writeFrame({ id: typed.id ?? 0, ok: true, result: {} });
      break;
    }

    if (typed.op === "reset") {
      resetBridgeCaches();
      await writeFrame({ id: typed.id ?? 0, ok: true, result: {} });
      continue;
    }

    const response = await dispatch(typed);
    await writeFrame(response);
  }
}

main().catch((err) => {
  console.error("node_bridge_runner fatal:", err);
  process.exit(1);
});
