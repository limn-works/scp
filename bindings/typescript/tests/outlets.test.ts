/**
 * Tests for the outlets module.
 *
 * Covers outlet definition construction, the §6.2.4 cross-context saga, and
 * stateful outlet sessions through `ctx.outlets`.
 *
 * Tests drive the SDK through the Proxy-backed mock native handle
 * (`mountMockScp` / `createMockNativeScp`) configuring stubs that emulate the
 * NAPI surface.
 *
 * See ADR-010 (Outlet Registry), spec sections 6.2 / 6.2.1, and ADR-048.
 */

import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import type { Context } from "../src/context";
import {
  OutletError,
  SagaAbortedError,
  SagaBusyError,
  SagaNeedsRepairError,
  ValidationError,
} from "../src/errors";
import {
  type ContextId,
  contextId,
  defineOutletDefinition,
  type OutletId,
  outletId,
  sessionId,
} from "../src/outlets";
import type { SCP } from "../src/scp";
import type { ContextParams, SagaResult } from "../src/types";
import { createInMemoryIdentity } from "./harness-custody";
import { type MockNativeScp, mockContext, mountMockScp } from "./mock-bridge";

/** Create params for a mocked bridge, which reads none of them. */
const MOCK_PARAMS: ContextParams = {
  governance: { model: "single_admin" },
  epochRetention: 8,
  outletRegistrationPolicy: { rules: [] },
  ceiling: ["messages:read"],
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/** Returns the value `promise` rejects with; fails when it resolves. */
async function rejectionOf(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("expected a rejection");
}

const IDENTITY_DID = "did:dht:z6MkTestIdentity";

/** Installs a baseline stub set that mirrors the NAPI outlet surface. */
function installOutletStubs(native: MockNativeScp): void {
  native.__stub("identityCreate", async () => ({
    did: IDENTITY_DID,
    custodyType: "in_memory",
  }));

  let ctxCounter = 0;
  const createdContexts = new Set<string>();
  native.__stub("contextCreate", async () => {
    ctxCounter += 1;
    createdContexts.add(`ctx-${ctxCounter}`);
    return {
      contextId: `ctx-${ctxCounter}`,
      state: "active",
      creatorDid: IDENTITY_DID,
    };
  });

  const closedContexts = new Set<string>();
  native.__stub("contextClose", async (handleArg) => {
    const h = handleArg as { contextId: string };
    closedContexts.add(h.contextId);
  });

  let outletCounter = 0;
  native.__stub("outletRegister", async () => {
    outletCounter += 1;
    return `outlet-${outletCounter}`;
  });

  // The §6.2.4 saga refuses a source or target no active actor serves, as each
  // bridge's lifecycle gate does: SCP-OUTLET-6010 for the source, 6011 for the
  // target (a target id the instance does not hold included).
  native.__stub("outletInvokeCrossContextSaga", async (sourceArg, targetIdArg) => {
    const source = sourceArg as { contextId: string };
    const targetId = targetIdArg as string;
    if (closedContexts.has(source.contextId)) {
      throw new Error("[SCP-OUTLET-6010] cannot start cross-context saga: source is not active");
    }
    if (closedContexts.has(targetId) || !createdContexts.has(targetId)) {
      throw new Error("[SCP-OUTLET-6011] cannot start cross-context saga: target is not active");
    }
    return { sagaId: `saga-${source.contextId}-${targetId}` };
  });

  const sessions = new Map<string, { closed: boolean; callCount: number; outletId: string }>();
  let sessionCounter = 0;

  native.__stub("outletSessionCreate", async (_handle, outletIdArg) => {
    const outletId = outletIdArg as string;
    sessionCounter += 1;
    const sessionId = `session-${sessionCounter}`;
    sessions.set(sessionId, { closed: false, callCount: 0, outletId });
    return sessionId;
  });

  native.__stub("outletSessionInvoke", async (_handle, sessionIdArg) => {
    const sessionId = sessionIdArg as string;
    const state = sessions.get(sessionId);
    if (state === undefined) {
      throw new Error("[SCP-OUTLET-6020] session does not exist");
    }
    if (state.closed) {
      throw new Error("[SCP-OUTLET-6018] session is closed");
    }
    state.callCount += 1;
    return JSON.stringify({
      outlet: state.outletId,
      session_id: sessionId,
      call_count: state.callCount,
      status: "validated",
    });
  });

  native.__stub("outletSessionClose", async (_handle, sessionIdArg) => {
    const sessionId = sessionIdArg as string;
    const state = sessions.get(sessionId);
    if (state === undefined) {
      throw new Error("[SCP-OUTLET-6021] session does not exist");
    }
    state.closed = true;
  });
}

// ---------------------------------------------------------------------------
// defineOutletDefinition
// ---------------------------------------------------------------------------

describe("defineOutletDefinition", () => {
  it("creates a valid outlet definition", () => {
    const def = defineOutletDefinition({
      name: "test-outlet",
      description: "A test outlet",
      kind: "Action",
      readsContext: new Set(),
      declaredCapabilities: [],
      messageCatalog: [],
      implementationHash: new Uint8Array(32).fill(0xab),
      inputSchema: { type: "object" },
      outputSchema: { type: "object" },
      operator: "did:dht:z6MkTest",
    });

    expect(def.name).toBe("test-outlet");
    expect(def.description).toBe("A test outlet");
    expect(def.kind).toBe("Action");
    expect(def.operator).toBe("did:dht:z6MkTest");
  });

  it("threads kind: 'Query' onto the built definition", () => {
    const def = defineOutletDefinition({
      name: "lookup-outlet",
      description: "A read-only query outlet",
      kind: "Query",
      readsContext: new Set(),
      declaredCapabilities: [],
      messageCatalog: [],
      implementationHash: new Uint8Array(32).fill(0xab),
      inputSchema: { type: "object" },
      outputSchema: { type: "object" },
      operator: "did:dht:z6MkTest",
    });

    expect(def.kind).toBe("Query");
  });

  it("includes optional fields when provided", () => {
    const testVectors = [{ input: { x: 1 }, expectedOutput: { y: 2 }, description: "maps x to y" }];
    const hash = new Uint8Array(32);

    const def = defineOutletDefinition({
      name: "test-outlet",
      description: "A test outlet",
      kind: "Action",
      readsContext: new Set(),
      declaredCapabilities: [],
      messageCatalog: [],
      inputSchema: { type: "object" },
      outputSchema: { type: "object" },
      operator: "did:dht:z6MkTest",
      testVectors,
      implementationHash: hash,
    });

    expect(def.testVectors).toEqual(testVectors);
    expect(def.implementationHash).toBe(hash);
  });

  it("rejects empty outlet name", () => {
    expect(() =>
      defineOutletDefinition({
        name: "",
        description: "A test outlet",
        kind: "Action",
        readsContext: new Set(),
        declaredCapabilities: [],
        messageCatalog: [],
        implementationHash: new Uint8Array(32).fill(0xab),
        inputSchema: { type: "object" },
        outputSchema: { type: "object" },
        operator: "did:dht:z6MkTest",
      }),
    ).toThrow(ValidationError);
  });

  it("rejects empty outlet description", () => {
    expect(() =>
      defineOutletDefinition({
        name: "test-outlet",
        description: "",
        kind: "Action",
        readsContext: new Set(),
        declaredCapabilities: [],
        messageCatalog: [],
        implementationHash: new Uint8Array(32).fill(0xab),
        inputSchema: { type: "object" },
        outputSchema: { type: "object" },
        operator: "did:dht:z6MkTest",
      }),
    ).toThrow(ValidationError);
  });

  it("rejects empty operator DID", () => {
    expect(() =>
      defineOutletDefinition({
        name: "test-outlet",
        description: "A test outlet",
        kind: "Action",
        readsContext: new Set(),
        declaredCapabilities: [],
        messageCatalog: [],
        implementationHash: new Uint8Array(32).fill(0xab),
        inputSchema: { type: "object" },
        outputSchema: { type: "object" },
        operator: "",
      }),
    ).toThrow(ValidationError);
  });
});

// ---------------------------------------------------------------------------
// §6.2.4 cross-context outlet-invocation saga via ctx.outlets.invokeCrossContextSaga
// ---------------------------------------------------------------------------

/** Registers a mock outlet named `name` in `ctx` and returns its id. */
async function registerOutlet(ctx: Context, name: string, operator: string): Promise<OutletId> {
  return await ctx.outlets.register({
    name,
    description: `${name} outlet`,
    kind: "Action",
    readsContext: new Set(),
    declaredCapabilities: [],
    messageCatalog: [],
    implementationHash: new Uint8Array(32).fill(0xab),
    inputSchema: { type: "object" },
    outputSchema: { type: "object" },
    operator,
  });
}

const NONCE_HEX = "00".repeat(16);
const TS_MS = 1_700_000_000_000n;

describe("ctx.outlets.invokeCrossContextSaga", () => {
  let scp: SCP;
  let native: MockNativeScp;

  beforeEach(() => {
    const mount = mountMockScp();
    scp = mount.scp;
    native = mount.native;
    installOutletStubs(native);
  });

  afterEach(async () => {
    await scp.shutdown(1);
  });

  /** Creates a source and a target context bound to one identity. */
  async function contexts(): Promise<{ did: string; source: Context; target: Context }> {
    const identity = await createInMemoryIdentity(scp);
    const source = await scp.contextCreate(identity, MOCK_PARAMS);
    const target = await scp.contextCreate(identity, MOCK_PARAMS);
    return { did: identity.did, source, target };
  }

  /** Runs the saga from `source` into `target` with all-valid options. */
  async function invoke(
    source: Context,
    target: ContextId,
    overrides: { timestampMs?: bigint; chainDepth?: number } = {},
  ): Promise<SagaResult> {
    return await source.outlets.invokeCrossContextSaga({
      target,
      outletId: outletId("outlet-reg-1"),
      inputJson: '{"a":1}',
      assertedNonceHex: NONCE_HEX,
      timestampMs: overrides.timestampMs ?? TS_MS,
      chainDepth: overrides.chainDepth ?? 0,
    });
  }

  it("runs the saga from a created context into another and returns its sagaId", async () => {
    const { did, source, target } = await contexts();
    const id = await registerOutlet(target, "calculator", did);

    const result = await source.outlets.invokeCrossContextSaga({
      target: target.id,
      outletId: id,
      inputJson: '{"a": 1}',
      assertedNonceHex: NONCE_HEX,
      timestampMs: TS_MS,
      chainDepth: 0,
    });

    expect(result.sagaId).toBe(`saga-${source.contextId}-${target.contextId}`);
    expect(native.__calls("outletInvokeCrossContextSaga")).toHaveLength(1);
    expect(native.__lastCall("outletInvokeCrossContextSaga")?.args.slice(0, 5)).toEqual([
      source._rawHandle,
      target.contextId,
      did,
      id,
      '{"a": 1}',
    ]);
  });

  it("refuses a target id the instance does not hold with OutletError SCP-OUTLET-6011", async () => {
    const { source } = await contexts();

    const err = await rejectionOf(invoke(source, contextId("ctx-not-on-this-instance")));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6011");
    expect(native.__lastCall("outletInvokeCrossContextSaga")?.args[1]).toBe(
      "ctx-not-on-this-instance",
    );
  });

  it("surfaces SCP-OUTLET-6010 when the source context is not active", async () => {
    const { did, source, target } = await contexts();
    await scp.contextClose(source, did);

    const err = await rejectionOf(invoke(source, target.id));
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6010");
  });

  it("surfaces SCP-OUTLET-6011 when the target context is not active", async () => {
    const { did, source, target } = await contexts();
    await scp.contextClose(target, did);

    const err = await rejectionOf(invoke(source, target.id));
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6011");
  });

  it("returns the receipt and output bytes when the saga commits", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({
      sagaId: "saga-abc",
      receipt: Buffer.from([1, 2, 3]),
      output: Buffer.from([4, 5, 6]),
    }));
    const { source, target } = await contexts();

    const result = await invoke(source, target.id);
    expect(result.sagaId).toBe("saga-abc");
    expect(Array.from(result.receipt as Uint8Array)).toEqual([1, 2, 3]);
    expect(Array.from(result.output as Uint8Array)).toEqual([4, 5, 6]);
  });

  it("surfaces an omitted receipt and an omitted output as null (never synthesized)", async () => {
    const { source, target } = await contexts();
    native.__stub("outletInvokeCrossContextSaga", async () => ({
      sagaId: "saga-noreceipt",
      output: Buffer.from([9]),
    }));
    const noReceipt = await invoke(source, target.id);
    expect(noReceipt.receipt).toBeNull();
    expect(noReceipt.output).not.toBeNull();

    native.__stub("outletInvokeCrossContextSaga", async () => ({
      sagaId: "saga-nooutput",
      receipt: Buffer.from([7]),
    }));
    const noOutput = await invoke(source, target.id);
    expect(noOutput.output).toBeNull();
    expect(noOutput.receipt).not.toBeNull();
  });

  it("forwards all nine arguments to the native saga op in order", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({ sagaId: "ok" }));

    // Distinct discriminating values for the same-typed string params, so a
    // positional swap (target, caller, outlet, input, nonce) is caught.
    const source = mockContext(scp, "SRC", "caller-DID-aaa");
    await source.outlets.invokeCrossContextSaga({
      target: contextId("TGT"),
      outletId: outletId("outlet-reg-bbb"),
      inputJson: '{"in":"ccc"}',
      assertedNonceHex: "dd".repeat(16),
      timestampMs: TS_MS,
      chainDepth: 7,
      ucanProofId: "ucan-proof-eee",
    });

    expect(native.__calls("outletInvokeCrossContextSaga")).toHaveLength(1);
    expect(native.__lastCall("outletInvokeCrossContextSaga")?.args).toEqual([
      source._rawHandle,
      "TGT",
      "caller-DID-aaa",
      "outlet-reg-bbb",
      '{"in":"ccc"}',
      "dd".repeat(16),
      TS_MS,
      7,
      "ucan-proof-eee",
    ]);
  });

  it("accepts chainDepth at the u8 bounds and timestampMs at 0 and 2^64 - 1", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({ sagaId: "ok" }));
    const { source, target } = await contexts();

    expect((await invoke(source, target.id, { chainDepth: 0 })).sagaId).toBe("ok");
    expect((await invoke(source, target.id, { chainDepth: 255 })).sagaId).toBe("ok");
    expect((await invoke(source, target.id, { timestampMs: 0n })).sagaId).toBe("ok");
    expect((await invoke(source, target.id, { timestampMs: 2n ** 64n - 1n })).sagaId).toBe("ok");
    expect(native.__lastCall("outletInvokeCrossContextSaga")?.args[6]).toBe(2n ** 64n - 1n);
  });

  it("refuses an out-of-range chainDepth or timestampMs before dispatching to native", async () => {
    const { source, target } = await contexts();
    const bad: { timestampMs?: bigint; chainDepth?: number }[] = [
      { chainDepth: 256 },
      { chainDepth: -1 },
      { chainDepth: 1.5 },
      { timestampMs: -1n },
      { timestampMs: 2n ** 64n },
      // The type demands a bigint; the run-time check still refuses a fraction.
      { timestampMs: 1.5 as unknown as bigint },
    ];
    for (const overrides of bad) {
      const err = await rejectionOf(invoke(source, target.id, overrides));
      expect(err).toBeInstanceOf(ValidationError);
      expect((err as ValidationError).code).toBe("SCP-VALID-7002");
    }
    expect(native.__calls("outletInvokeCrossContextSaga")).toHaveLength(0);
  });

  it("maps the aborted Display string to SagaAbortedError with retryAfterMs", async () => {
    const { source, target } = await contexts();
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13067] saga aborted: rate limited (retry_after_ms=2500)");
    });
    const err = await rejectionOf(invoke(source, target.id));
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect((err as SagaAbortedError).retryAfterMs).toBe(2500);

    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13067] saga aborted: hard limit (retry_after_ms=null)");
    });
    const hard = await rejectionOf(invoke(source, target.id));
    expect(hard).toBeInstanceOf(SagaAbortedError);
    expect((hard as SagaAbortedError).retryAfterMs).toBeNull();
  });

  it("maps the needs-repair Display string to SagaNeedsRepairError with sagaId", async () => {
    const { source, target } = await contexts();
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13065] saga needs repair: diverged (saga_id=repair-77)");
    });
    const err = await rejectionOf(invoke(source, target.id));
    expect(err).toBeInstanceOf(SagaNeedsRepairError);
    expect((err as SagaNeedsRepairError).sagaId).toBe("repair-77");
  });

  it("maps the busy Display string to SagaBusyError with contendedContext", async () => {
    const { source, target } = await contexts();
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13066] saga busy: overlap (contended_context=ctx-shared)");
    });
    const err = await rejectionOf(invoke(source, target.id));
    expect(err).toBeInstanceOf(SagaBusyError);
    expect((err as SagaBusyError).contendedContext).toBe("ctx-shared");
  });
});

// ---------------------------------------------------------------------------
// Stateful outlet sessions (spec section 6.2.1) via ctx.outlets.sessions
// ---------------------------------------------------------------------------

describe("ctx.outlets.sessions", () => {
  let scp: SCP;
  let native: MockNativeScp;

  beforeEach(() => {
    const mount = mountMockScp();
    scp = mount.scp;
    native = mount.native;
    installOutletStubs(native);
  });

  afterEach(async () => {
    await scp.shutdown(1);
  });

  /** Creates a context and registers one outlet named `name` in it. */
  async function withOutlet(name: string): Promise<{ ctx: Context; id: OutletId }> {
    const identity = await createInMemoryIdentity(scp);
    const ctx = await scp.contextCreate(identity, MOCK_PARAMS);
    return { ctx, id: await registerOutlet(ctx, name, identity.did) };
  }

  const SOURCE = contextId("source-ctx-1");

  it("open creates a session and returns a session ID", async () => {
    const { ctx, id } = await withOutlet("stateful-outlet");

    const session = await ctx.outlets.sessions.open(id, SOURCE);
    expect(session).toBe(sessionId("session-1"));
    expect(native.__lastCall("outletSessionCreate")?.args).toEqual([
      ctx._rawHandle,
      id,
      SOURCE,
      null,
    ]);
  });

  it("open passes ttlSeconds to the bridge as a bigint", async () => {
    const { ctx, id } = await withOutlet("ttl-outlet");

    await ctx.outlets.sessions.open(id, SOURCE, 300);
    expect(native.__lastCall("outletSessionCreate")?.args[3]).toBe(300n);
  });

  it("invoke returns the result with call-count provenance", async () => {
    const { ctx, id } = await withOutlet("session-outlet");
    const session = await ctx.outlets.sessions.open(id, SOURCE);

    const outputJson = await ctx.outlets.sessions.invoke(session, '{"x": 42}', {
      ucanToken: "mock-ucan-token",
    });
    const parsed = JSON.parse(outputJson) as {
      outlet: string;
      session_id: string;
      call_count: number;
      status: string;
    };
    expect(parsed.outlet).toBe(id);
    expect(parsed.session_id).toBe(session);
    expect(parsed.call_count).toBe(1);
    expect(parsed.status).toBe("validated");
  });

  it("invoke increments call count across invocations", async () => {
    const { ctx, id } = await withOutlet("counter-outlet");
    const session = await ctx.outlets.sessions.open(id, SOURCE);

    await ctx.outlets.sessions.invoke(session, "{}", { ucanToken: "token" });
    const outputJson = await ctx.outlets.sessions.invoke(session, "{}", { ucanToken: "token" });
    const parsed = JSON.parse(outputJson) as { call_count: number };
    expect(parsed.call_count).toBe(2);
  });

  it("close closes a session, and a later invoke refuses with SCP-OUTLET-6018", async () => {
    const { ctx, id } = await withOutlet("closable-outlet");
    const session = await ctx.outlets.sessions.open(id, SOURCE);
    await ctx.outlets.sessions.close(session);

    const err = await rejectionOf(
      ctx.outlets.sessions.invoke(session, "{}", { ucanToken: "token" }),
    );
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6018");
  });

  it("close refuses a non-existent session with SCP-OUTLET-6021", async () => {
    const identity = await createInMemoryIdentity(scp);
    const ctx = await scp.contextCreate(identity, MOCK_PARAMS);

    const err = await rejectionOf(ctx.outlets.sessions.close(sessionId("nonexistent-session")));
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6021");
  });
});
