/**
 * Tests for the outlets module.
 *
 * Covers outlet definition construction, cross-context invocation, and
 * stateful outlet sessions through `ctx.outlets`.
 *
 * Phase 4 PR 4 (#1549, ADR-048) deleted the free-function shims
 * (`outletInvokeCrossContext`, `outletSessionCreate`, etc.) and the stateful
 * mock bridge. Tests now drive the SDK through the Proxy-backed mock
 * native handle (`mountMockScp` / `createMockNativeScp`) configuring
 * stubs that emulate the NAPI surface.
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
  native.__stub("contextCreate", async () => {
    ctxCounter += 1;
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

  native.__stub(
    "outletInvokeCrossContext",
    async (sourceArg, targetIdArg, outletIdArg, _inputJson, invokerDidArg, _ucan, depthArg) => {
      const source = sourceArg as { contextId: string };
      const targetId = targetIdArg as string;
      const outletId = outletIdArg as string;
      const invokerDid = invokerDidArg as string;
      const chainDepth = depthArg as number;

      if (closedContexts.has(source.contextId)) {
        throw new Error("[SCP-OUTLET-6010] source context is not active");
      }
      if (closedContexts.has(targetId)) {
        throw new Error("[SCP-OUTLET-6011] target context is not active");
      }
      return JSON.stringify({
        outlet: outletId,
        status: "validated",
        invoker: invokerDid,
        chainDepth,
      });
    },
  );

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
// Cross-context outlet invocation (spec section 6.2) via ctx.outlets.invokeCrossContext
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

describe("ctx.outlets.invokeCrossContext", () => {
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

  it("invokes an outlet across contexts and returns result", async () => {
    const { did, source, target } = await contexts();
    const id = await registerOutlet(target, "calculator", did);

    const outputJson = await source.outlets.invokeCrossContext({
      target: contextId(target.contextId),
      outletId: id,
      inputJson: '{"a": 1}',
      ucanToken: "mock-ucan-token",
      chainDepth: 0,
    });
    const output = JSON.parse(outputJson) as { outlet: string; status: string; invoker: string };
    expect(output.outlet).toBe(id);
    expect(output.status).toBe("validated");
    expect(output.invoker).toBe(did);
    expect(native.__lastCall("outletInvokeCrossContext")?.args.slice(0, 4)).toEqual([
      source._rawHandle,
      target.contextId,
      id,
      '{"a": 1}',
    ]);
  });

  it("accepts chainDepth at u8 max (255)", async () => {
    const { did, source, target } = await contexts();
    const id = await registerOutlet(target, "deep-outlet", did);

    const outputJson = await source.outlets.invokeCrossContext({
      target: contextId(target.contextId),
      outletId: id,
      inputJson: "{}",
      ucanToken: "token",
      chainDepth: 255,
    });
    const output = JSON.parse(outputJson) as { chainDepth: number };
    expect(output.chainDepth).toBe(255);
  });

  it("surfaces SCP-OUTLET-6010 when source context is not active", async () => {
    const { did, source, target } = await contexts();
    await scp.contextClose(source, did);

    const err = await rejectionOf(
      source.outlets.invokeCrossContext({
        target: contextId(target.contextId),
        outletId: outletId("outlet-test"),
        inputJson: "{}",
        ucanToken: "token",
        chainDepth: 0,
      }),
    );
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6010");
  });

  it("surfaces SCP-OUTLET-6011 when target context is not active", async () => {
    const { did, source, target } = await contexts();
    await scp.contextClose(target, did);

    const err = await rejectionOf(
      source.outlets.invokeCrossContext({
        target: contextId(target.contextId),
        outletId: outletId("outlet-test"),
        inputJson: "{}",
        ucanToken: "token",
        chainDepth: 0,
      }),
    );
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6011");
  });
});

// ---------------------------------------------------------------------------
// §6.2.4 cross-context outlet-invocation saga via scp.outletInvokeCrossContextSaga
// ---------------------------------------------------------------------------

const NONCE_HEX = "00".repeat(16);
const TS_MS = 1_700_000_000_000n;

describe("scp.outletInvokeCrossContextSaga", () => {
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

  /** Creates source + target context handles and returns the dispatch args. */
  async function handles(): Promise<{ did: string; source: Context; target: Context }> {
    const identity = await createInMemoryIdentity(scp);
    const sourceHandle = await scp.contextCreate(identity, MOCK_PARAMS);
    const targetHandle = await scp.contextCreate(identity, MOCK_PARAMS);
    return { did: identity.did, source: sourceHandle, target: targetHandle };
  }

  /** Invokes the saga with all-valid args, overriding only what a test cares about. */
  async function invoke(overrides: {
    timestampMs?: bigint;
    chainDepth?: number;
  }): Promise<SagaResult> {
    const { did, source, target } = await handles();
    return await scp.outletInvokeCrossContextSaga(
      source,
      target,
      did,
      "outlet-reg-1",
      '{"a":1}',
      NONCE_HEX,
      overrides.timestampMs ?? TS_MS,
      overrides.chainDepth ?? 0,
    );
  }

  it("commits and returns sagaId plus receipt/output bytes", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({
      sagaId: "saga-abc",
      receipt: Buffer.from([1, 2, 3]),
      output: Buffer.from([4, 5, 6]),
    }));

    const result = await invoke({});
    expect(result.sagaId).toBe("saga-abc");
    expect(result.receipt).not.toBeNull();
    expect(result.output).not.toBeNull();
    expect(Array.from(result.receipt as Uint8Array)).toEqual([1, 2, 3]);
    expect(Array.from(result.output as Uint8Array)).toEqual([4, 5, 6]);
  });

  it("surfaces an omitted receipt as null (never synthesized)", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({
      sagaId: "saga-noreceipt",
      output: Buffer.from([9]),
    }));

    const result = await invoke({});
    expect(result.sagaId).toBe("saga-noreceipt");
    expect(result.receipt).toBeNull();
    expect(result.output).not.toBeNull();
  });

  it("surfaces an omitted output as null (never synthesized)", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({
      sagaId: "saga-nooutput",
      receipt: Buffer.from([7]),
    }));

    const result = await invoke({});
    expect(result.sagaId).toBe("saga-nooutput");
    expect(result.output).toBeNull();
    expect(result.receipt).not.toBeNull();
  });

  it("forwards all nine arguments to the native saga op in order", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({ sagaId: "ok" }));

    // Distinct contexts — the wrapper forwards their raw handles verbatim.
    const source = mockContext(scp, "SRC");
    const target = mockContext(scp, "TGT");
    // Distinct discriminating values for the four same-typed string params so a
    // positional swap (caller/outlet-reg/input/nonce) is caught, not masked by a
    // shared literal.
    const callerDid = "caller-DID-aaa";
    const outletRegistrationId = "outlet-reg-bbb";
    const inputJson = '{"in":"ccc"}';
    const assertedNonceHex = "dd".repeat(16);
    const chainDepth = 7;
    const ucanProofId = "ucan-proof-eee";

    await scp.outletInvokeCrossContextSaga(
      source,
      target,
      callerDid,
      outletRegistrationId,
      inputJson,
      assertedNonceHex,
      TS_MS,
      chainDepth,
      ucanProofId,
    );

    const call = native.__lastCall("outletInvokeCrossContextSaga");
    expect(call).toBeDefined();
    expect(call?.args).toEqual([
      source._rawHandle,
      target._rawHandle,
      callerDid,
      outletRegistrationId,
      inputJson,
      assertedNonceHex,
      TS_MS,
      chainDepth,
      ucanProofId,
    ]);
  });

  it("accepts chainDepth at the u8 bounds (0 and 255)", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({ sagaId: "ok" }));

    expect((await invoke({ chainDepth: 0 })).sagaId).toBe("ok");
    expect((await invoke({ chainDepth: 255 })).sagaId).toBe("ok");
  });

  it("rejects chainDepth above the u8 range (256)", async () => {
    const err = await invoke({ chainDepth: 256 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ValidationError);
    expect((err as ValidationError).code).toBe("SCP-VALID-7002");
  });

  it("rejects negative chainDepth", async () => {
    const err = await invoke({ chainDepth: -1 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ValidationError);
    expect((err as ValidationError).code).toBe("SCP-VALID-7002");
  });

  it("rejects a fractional chainDepth before dispatching to native (fail-fast)", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({ sagaId: "should-not-reach" }));

    const err = await invoke({ chainDepth: 1.5 }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ValidationError);
    expect((err as ValidationError).code).toBe("SCP-VALID-7002");
    // Fail-fast: the validation guard rejects before the native saga op runs.
    expect(native.__calls("outletInvokeCrossContextSaga")).toHaveLength(0);
  });

  it("rejects a negative bigint timestampMs", async () => {
    const err = await invoke({ timestampMs: -1n }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ValidationError);
    expect((err as ValidationError).code).toBe("SCP-VALID-7002");
  });

  it("rejects a non-bigint timestampMs", async () => {
    // The signature demands a bigint; a numeric caller is a type error the
    // runtime guard still rejects (parity with Python's lower-bound shape).
    const err = await invoke({ timestampMs: 123 as unknown as bigint }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ValidationError);
    expect((err as ValidationError).code).toBe("SCP-VALID-7002");
  });

  it("maps the aborted Display string to SagaAbortedError with retryAfterMs", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13067] saga aborted: rate limited (retry_after_ms=2500)");
    });

    const err = await invoke({}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect((err as SagaAbortedError).retryAfterMs).toBe(2500);
  });

  it("maps a null retry_after_ms suffix to retryAfterMs null (never 0)", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13067] saga aborted: hard limit (retry_after_ms=null)");
    });

    const err = await invoke({}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect((err as SagaAbortedError).retryAfterMs).toBeNull();
  });

  it("maps the needs-repair Display string to SagaNeedsRepairError with sagaId", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13065] saga needs repair: diverged (saga_id=repair-77)");
    });

    const err = await invoke({}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SagaNeedsRepairError);
    expect((err as SagaNeedsRepairError).sagaId).toBe("repair-77");
  });

  it("maps the busy Display string to SagaBusyError with contendedContext", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-SAGA-13066] saga busy: overlap (contended_context=ctx-shared)");
    });

    const err = await invoke({}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(SagaBusyError);
    expect((err as SagaBusyError).contendedContext).toBe("ctx-shared");
  });

  it("maps a non-saga bridge error to OutletError (not a saga subclass)", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => {
      throw new Error("[SCP-OUTLET-6011] outlet error: target context is not active");
    });

    const err = await invoke({}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OutletError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect(err).not.toBeInstanceOf(SagaNeedsRepairError);
    expect(err).not.toBeInstanceOf(SagaBusyError);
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
      undefined,
    ]);
  });

  it("open passes ttlSeconds to the bridge", async () => {
    const { ctx, id } = await withOutlet("ttl-outlet");

    await ctx.outlets.sessions.open(id, SOURCE, 300);
    expect(native.__lastCall("outletSessionCreate")?.args[3]).toBe(300);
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
