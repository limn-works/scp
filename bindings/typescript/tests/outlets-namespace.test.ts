/**
 * Tests for the `ctx.outlets` namespace (SCP-OUT-006, SCP-OUT-017).
 *
 * Every verb is driven through the real `ctx.outlets` getter over the
 * Proxy-backed mock native handle (`mountMockScp`), so each test reads the
 * exact arguments the namespace hands the native addon.
 *
 * The `@ts-expect-error` lines are negative type tests: `bun run check`
 * type-checks this file through `tsconfig.test.json`, and an unused directive
 * fails that check.
 */

import { afterEach, beforeEach, describe, expect, it, spyOn } from "bun:test";
import type { Context } from "../src/context";
import { ContextError, OutletError, ScpError, ValidationError } from "../src/errors";
import {
  _parseRegisteredOutlet,
  type ContextId,
  contextId,
  defineOutletDefinition,
  type InvokeCrossContextSagaOptions,
  type InvokeCrossContextStreamingSagaOptions,
  OffersNamespace,
  type OutletId,
  OutletNamespace,
  outletId,
  type SessionId,
  SessionsNamespace,
  sessionId,
  toNapiOutletDefinition,
} from "../src/outlets";
import type { SCP } from "../src/scp";
import type { OutletDefinition } from "../src/types";
import { type MockNativeScp, mockContext, mountMockScp } from "./mock-bridge";

const IDENTITY_DID = "did:dht:z6MkNamespaceOwner";

const DEFINITION: OutletDefinition = defineOutletDefinition({
  name: "weather",
  description: "Reports the weather",
  kind: "Query",
  readsContext: new Set(),
  declaredCapabilities: [],
  messageCatalog: [],
  implementationHash: new Uint8Array(32).fill(0xab),
  inputSchema: { type: "object" },
  outputSchema: { type: "object" },
  operator: IDENTITY_DID,
});

const WEATHER = outletId("weather");
const OTHER_CONTEXT = contextId("ctx-other");
const SESSION = sessionId("sched:abc123");

/** The serde form of an `OutletRegistrationTerms` the bridge returns. */
function termsJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    outlet_id: "weather",
    kind: "Query",
    reads_context: [],
    declared_capabilities: [],
    name: "weather",
    description: "Reports the weather",
    operator_did: IDENTITY_DID,
    schema: { input: { type: "object" }, output: { type: "object" } },
    implementation_hash: new Array(32).fill(0xab),
    test_vectors: [],
    cost: null,
    message_catalog: [],
    registered_at: "1700000000",
    ...overrides,
  });
}

function bridgeError(code: string, message: string): Error {
  return new Error(`[${code}] ${message}`);
}

async function rejection(promise: PromiseLike<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("expected a rejection");
}

function thrown(call: () => unknown): unknown {
  try {
    call();
  } catch (err) {
    return err;
  }
  throw new Error("expected a throw");
}

// ---------------------------------------------------------------------------
// Identifier types
// ---------------------------------------------------------------------------

describe("ContextId, OutletId and SessionId", () => {
  it("round-trip sched:abc123 through each constructor", () => {
    expect(contextId("sched:abc123")).toBe("sched:abc123" as ContextId);
    expect(outletId("sched:abc123")).toBe("sched:abc123" as OutletId);
    expect(sessionId("sched:abc123")).toBe("sched:abc123" as SessionId);
  });

  it("refuse an empty string and a non-string with SCP-VALID-7001", () => {
    for (const make of [contextId, outletId, sessionId]) {
      for (const raw of ["", 7 as unknown as string, undefined as unknown as string]) {
        const err = thrown(() => make(raw));
        expect(err).toBeInstanceOf(ValidationError);
        expect((err as ValidationError).code).toBe("SCP-VALID-7001");
      }
    }
  });

  it("cannot be assigned to each other or from a raw string at compile time", () => {
    // @ts-expect-error a ContextId is not an OutletId
    const a: OutletId = OTHER_CONTEXT;
    // @ts-expect-error an OutletId is not a ContextId
    const b: ContextId = WEATHER;
    // @ts-expect-error a SessionId is not an OutletId
    const c: OutletId = SESSION;
    // @ts-expect-error an OutletId is not a SessionId
    const d: SessionId = WEATHER;
    // @ts-expect-error a raw string is not a ContextId
    const e: ContextId = "ctx-other";
    expect([a, b, c, d, e]).toHaveLength(5);
  });
});

describe("ctx.outlets", () => {
  let scp: SCP;
  let native: MockNativeScp;
  let ctx: Context;

  beforeEach(() => {
    const mount = mountMockScp();
    scp = mount.scp;
    native = mount.native;
    ctx = mockContext(scp, "ctx-source", IDENTITY_DID);
  });

  afterEach(async () => {
    await scp.shutdown(1);
  });

  it("returns an OutletNamespace with sessions and offers sub-namespaces", () => {
    expect(ctx.outlets).toBeInstanceOf(OutletNamespace);
    expect(ctx.outlets.sessions).toBeInstanceOf(SessionsNamespace);
    expect(ctx.outlets.offers).toBeInstanceOf(OffersNamespace);
  });

  it("has no top-level Context cross-context outlet method", () => {
    expect("invokeOutletCrossContext" in ctx).toBe(false);
  });

  it("leaves no SCP-level forwarder for an operation the namespace covers", () => {
    const forwarders = [
      "outletRegister",
      "outletInvoke",
      "outletVerify",
      "outletGet",
      "outletList",
      "outletInvokeCrossContext",
      "outletInvokeCrossContextSaga",
      "outletInvokeCrossContextStreamingSaga",
      "outletSessionCreate",
      "outletSessionInvoke",
      "outletSessionClose",
      "outletInterfaceExpose",
      "outletInterfaceAccept",
      "outletInterfaceRevoke",
      "outletInterfaceList",
    ];
    expect(forwarders.filter((name) => name in scp)).toEqual([]);
  });

  it("refuses swapped identifier types at compile time", () => {
    const outlets = ctx.outlets;
    const misuses = [
      // @ts-expect-error sessions.open takes the OutletId first and the ContextId second
      () => outlets.sessions.open(OTHER_CONTEXT, WEATHER),
      // @ts-expect-error offers.propose takes the OutletId first and the ContextId second
      () => outlets.offers.propose(OTHER_CONTEXT, WEATHER),
      // @ts-expect-error a SessionId is not an OutletId
      () => outlets.invoke(SESSION, "{}", { ucanToken: "u" }),
      // @ts-expect-error an OutletId is not a SessionId
      () => outlets.sessions.invoke(WEATHER, "{}", { ucanToken: "u" }),
      // @ts-expect-error a raw string is not a SessionId
      () => outlets.sessions.invoke("sched:abc123", "{}", { ucanToken: "u" }),
      // @ts-expect-error an OutletId is not a SessionId
      () => outlets.sessions.close(WEATHER),
      // @ts-expect-error a raw string is not a SessionId
      () => outlets.sessions.close("sched:abc123"),
      // @ts-expect-error sessions.invoke takes its token in an options object
      () => outlets.sessions.invoke(SESSION, "{}", "ucan-abc"),
    ];
    expect(misuses).toHaveLength(8);
  });

  // -------------------------------------------------------------------------
  // register / update / deregister
  // -------------------------------------------------------------------------

  it("register passes the native addon the converted definition and surfaces SCP-OUTLET-6036", async () => {
    native.__stub("outletRegister", async () => {
      throw bridgeError("SCP-OUTLET-6036", "outlet registration is unavailable");
    });

    const err = await rejection(ctx.outlets.register(DEFINITION));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6036");
    expect(native.__lastCall("outletRegister")?.args).toEqual([
      ctx._rawHandle,
      toNapiOutletDefinition(DEFINITION),
    ]);
  });

  it("register carries the definition's kind and returns the bridge id as an OutletId", async () => {
    native.__stub("outletRegister", async () => "weather");

    const id: OutletId = await ctx.outlets.register(DEFINITION);

    expect(id).toBe(WEATHER);
    const napiDef = native.__lastCall("outletRegister")?.args[1] as { kind: string };
    expect(napiDef.kind).toBe("Query");
  });

  it("register refuses an empty bridge id with SCP-OUTLET-6100", async () => {
    native.__stub("outletRegister", async () => "");

    const err = await rejection(ctx.outlets.register(DEFINITION));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6100");
  });

  it("register refuses a definition without kind at compile time", () => {
    const { kind: _kind, ...withoutKind } = DEFINITION;
    const outlets = ctx.outlets;
    const misuse = () =>
      // @ts-expect-error kind is a required field of OutletDefinition
      outlets.register(withoutKind);
    expect(typeof misuse).toBe("function");
  });

  it("update makes exactly one bridge call, outletUpdate, and surfaces its SCP-OUTLET-6036", async () => {
    native.__stub("outletUpdate", async () => {
      throw bridgeError("SCP-OUTLET-6036", "outlet update is unavailable");
    });
    native.__resetCalls();

    const err = await rejection(ctx.outlets.update(DEFINITION));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6036");
    expect(native.__calls().map((c) => c.method)).toEqual(["outletUpdate"]);
    expect(native.__lastCall("outletUpdate")?.args).toEqual([
      ctx._rawHandle,
      toNapiOutletDefinition(DEFINITION),
    ]);
  });

  it("deregister makes exactly one bridge call, outletDeregister, and surfaces its SCP-OUTLET-6036", async () => {
    native.__stub("outletDeregister", async () => {
      throw bridgeError("SCP-OUTLET-6036", "outlet removal is unavailable");
    });
    native.__resetCalls();

    const err = await rejection(ctx.outlets.deregister(WEATHER));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6036");
    expect(native.__calls().map((c) => c.method)).toEqual(["outletDeregister"]);
    expect(native.__lastCall("outletDeregister")?.args).toEqual([ctx._rawHandle, "weather"]);
  });

  // -------------------------------------------------------------------------
  // get / list / verify
  // -------------------------------------------------------------------------

  it("get parses the terms JSON into a RegisteredOutlet", async () => {
    native.__stub("outletGet", async () => termsJson());

    const outlet = await ctx.outlets.get(WEATHER);

    expect(native.__lastCall("outletGet")?.args).toEqual([ctx._rawHandle, "weather"]);
    expect(outlet.outletId).toBe(WEATHER);
    expect(outlet.kind).toBe("Query");
    expect(outlet.name).toBe("weather");
    expect(outlet.description).toBe("Reports the weather");
    expect(outlet.operatorDid).toBe(IDENTITY_DID);
    expect(outlet.registeredAt).toBe(1_700_000_000n);
    expect(outlet.terms).toEqual({ ...JSON.parse(termsJson()), registered_at: 1_700_000_000n });
  });

  it("get carries registered_at above 2^53 and at 2^64 - 1 without loss", async () => {
    for (const [text, value] of [
      ["9007199254740993", 9_007_199_254_740_993n],
      ["18446744073709551615", 2n ** 64n - 1n],
      ["0", 0n],
    ] as const) {
      native.__stub("outletGet", async () => termsJson({ registered_at: text }));
      expect((await ctx.outlets.get(WEATHER)).registeredAt).toBe(value);
    }
  });

  it("get refuses malformed terms with OutletError SCP-OUTLET-6100", async () => {
    const malformed = [
      "not json",
      "[]",
      termsJson({ kind: undefined }),
      termsJson({ kind: "Mutation" }),
      termsJson({ outlet_id: 7 }),
      termsJson({ outlet_id: "" }),
      termsJson({ operator_did: undefined }),
      termsJson({ registered_at: 1_700_000_000 }),
      termsJson({ registered_at: "-1" }),
      termsJson({ registered_at: "+1" }),
      termsJson({ registered_at: "01" }),
      termsJson({ registered_at: "1.5" }),
      termsJson({ registered_at: "" }),
      termsJson({ registered_at: "18446744073709551616" }),
    ];
    for (const text of malformed) {
      native.__stub("outletGet", async () => text);
      const err = await rejection(ctx.outlets.get(WEATHER));
      expect(err).toBeInstanceOf(OutletError);
      expect((err as OutletError).code).toBe("SCP-OUTLET-6100");
    }
  });

  it("list parses every terms object and refuses a malformed one", async () => {
    native.__stub("outletList", async () => [
      termsJson(),
      termsJson({ outlet_id: "news", kind: "Action", name: "news" }),
    ]);

    const outlets = await ctx.outlets.list();

    expect(native.__lastCall("outletList")?.args).toEqual([ctx._rawHandle]);
    expect(outlets.map((o): [string, string] => [o.outletId, o.kind])).toEqual([
      ["weather", "Query"],
      ["news", "Action"],
    ]);

    native.__stub("outletList", async () => [termsJson(), termsJson({ name: null })]);
    const err = await rejection(ctx.outlets.list());
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6100");
  });

  it("verify reaches the native addon with the outlet id and surfaces SCP-OUTLET-6037", async () => {
    native.__stub("outletVerify", async () => {
      throw bridgeError("SCP-OUTLET-6037", "no executor runs test vectors");
    });

    const err = await rejection(ctx.outlets.verify(WEATHER));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6037");
    expect(native.__lastCall("outletVerify")?.args).toEqual([ctx._rawHandle, "weather"]);
  });

  // -------------------------------------------------------------------------
  // invokeCrossContextSaga / invokeCrossContextStreamingSaga
  // -------------------------------------------------------------------------

  const NONCE_HEX = "ab".repeat(16);
  const TS_MS = 1_700_000_000_000n;

  /** Valid saga options with the target `OTHER_CONTEXT` and the outlet `WEATHER`. */
  function sagaOptions(): InvokeCrossContextSagaOptions {
    return {
      target: OTHER_CONTEXT,
      outletId: WEATHER,
      inputJson: '{"city":"Oslo"}',
      assertedNonceHex: NONCE_HEX,
      timestampMs: TS_MS,
      chainDepth: 3,
      ucanProofId: "proof-id-1",
    };
  }

  /** Valid streaming saga options: {@link sagaOptions} plus the stream's token and limits. */
  function streamingOptions(): InvokeCrossContextStreamingSagaOptions {
    return {
      ...sagaOptions(),
      ucanToken: "ucan-xyz",
      proofTokens: ["proof-1"],
      timeoutMs: 1000,
      estimatedChunkCount: 4,
    };
  }

  it("has no non-saga cross-context method", () => {
    expect("invokeCrossContext" in ctx.outlets).toBe(false);
  });

  it("invokeCrossContextSaga makes one bridge call with the source handle, target id and bound DID", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({ sagaId: "saga-1" }));

    const result = await ctx.outlets.invokeCrossContextSaga(sagaOptions());

    expect(result).toEqual({ sagaId: "saga-1", receipt: null, output: null });
    expect(native.__calls()).toHaveLength(1);
    expect(native.__lastCall("outletInvokeCrossContextSaga")?.args).toEqual([
      ctx._rawHandle,
      "ctx-other",
      IDENTITY_DID,
      "weather",
      '{"city":"Oslo"}',
      NONCE_HEX,
      TS_MS,
      3,
      "proof-id-1",
    ]);
  });

  it("a saga refusal whose bridge text holds a DID and an email reaches the caller with neither anywhere on the error", async () => {
    const did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const email = "alice@example.com";
    const texts = [
      `[SCP-SAGA-13013] saga aborted: caller_did '${did}' by ${email} (retry_after_ms=null)`,
      `[SCP-OUTLET-6110] outlet error: refused ${did} owned by ${email}`,
    ];
    for (const text of texts) {
      native.__stub("outletInvokeCrossContextSaga", async () => {
        throw new Error(text);
      });
      let refused: unknown;
      try {
        await ctx.outlets.invokeCrossContextSaga(sagaOptions());
      } catch (e) {
        refused = e;
      }
      expect(refused).toBeInstanceOf(OutletError);
      const err = refused as Error;
      // The bridge error, which holds the unredacted text, is not the cause.
      expect([text, err.cause]).toEqual([text, undefined]);
      const printed = [
        err.message,
        String(err),
        err.stack ?? "",
        Bun.inspect(err),
        JSON.stringify(err),
        ...Object.getOwnPropertyNames(err).map((key) =>
          String((err as unknown as Record<string, unknown>)[key]),
        ),
      ];
      for (const surface of printed) {
        expect([text, surface.includes("did:key:"), surface.includes(email)]).toEqual([
          text,
          false,
          false,
        ]);
      }
    }
  });

  it("invokeCrossContextStreamingSaga opens with one bridge call on first drain, with the source handle, target id and bound DID", async () => {
    native.__stub("outletStreamingSagaOpen", async () => "saga-2");
    native.__stub("outletStreamingSagaPollNext", async () => null);

    const handle = ctx.outlets.invokeCrossContextStreamingSaga(streamingOptions());
    expect(native.__calls()).toHaveLength(0);
    const first = await handle.next();

    expect(first.done).toBe(true);
    expect(handle.sagaId).toBe("saga-2");
    expect(native.__calls("outletStreamingSagaOpen")).toHaveLength(1);
    expect(native.__lastCall("outletStreamingSagaOpen")?.args).toEqual([
      ctx._rawHandle,
      "ctx-other",
      IDENTITY_DID,
      "weather",
      '{"city":"Oslo"}',
      NONCE_HEX,
      TS_MS,
      3,
      "ucan-xyz",
      ["proof-1"],
      "proof-id-1",
      1000,
      4,
    ]);
  });

  it("the saga options have no source or caller member and refuse swapped ids at compile time", () => {
    const outlets = ctx.outlets;
    const misuses = [
      () =>
        outlets.invokeCrossContextSaga({
          ...sagaOptions(),
          // @ts-expect-error a ContextId is not an OutletId
          outletId: OTHER_CONTEXT,
        }),
      () =>
        outlets.invokeCrossContextSaga({
          ...sagaOptions(),
          // @ts-expect-error an OutletId is not a ContextId
          target: WEATHER,
        }),
      () =>
        outlets.invokeCrossContextSaga({
          ...sagaOptions(),
          // @ts-expect-error a Context is not a ContextId
          target: ctx,
        }),
      () =>
        outlets.invokeCrossContextSaga({
          ...sagaOptions(),
          // @ts-expect-error the source is the namespace's own context, not an option
          source: OTHER_CONTEXT,
        }),
      () =>
        outlets.invokeCrossContextSaga({
          ...sagaOptions(),
          // @ts-expect-error the caller is the namespace's bound identity, not an option
          callerDid: IDENTITY_DID,
        }),
      () =>
        outlets.invokeCrossContextStreamingSaga({
          ...streamingOptions(),
          // @ts-expect-error a ContextId is not an OutletId
          outletId: OTHER_CONTEXT,
        }),
      () =>
        outlets.invokeCrossContextStreamingSaga({
          ...streamingOptions(),
          // @ts-expect-error an OutletId is not a ContextId
          target: WEATHER,
        }),
      () =>
        outlets.invokeCrossContextStreamingSaga({
          ...streamingOptions(),
          // @ts-expect-error the source is the namespace's own context, not an option
          sourceHandle: ctx._rawHandle,
        }),
      // @ts-expect-error the streaming saga requires ucanToken
      () => outlets.invokeCrossContextStreamingSaga(sagaOptions()),
    ];
    expect(misuses).toHaveLength(9);
  });

  // -------------------------------------------------------------------------
  // sessions
  // -------------------------------------------------------------------------

  it("sessions.open returns the bridge's session id as a SessionId", async () => {
    native.__stub("outletSessionCreate", async () => "sched:abc123");

    const id: SessionId = await ctx.outlets.sessions.open(WEATHER, OTHER_CONTEXT, 300);

    expect(id).toBe(SESSION);
    expect(native.__lastCall("outletSessionCreate")?.args).toEqual([
      ctx._rawHandle,
      "weather",
      "ctx-other",
      300n,
    ]);
  });

  it("sessions.open passes an omitted ttlSeconds to the bridge as null", async () => {
    native.__stub("outletSessionCreate", async () => "sched:abc123");

    await ctx.outlets.sessions.open(WEATHER, OTHER_CONTEXT);

    expect(native.__lastCall("outletSessionCreate")?.args[3]).toBeNull();
  });

  it("sessions.open refuses an empty bridge session id with SCP-OUTLET-6100", async () => {
    native.__stub("outletSessionCreate", async () => "");

    const err = await rejection(ctx.outlets.sessions.open(WEATHER, OTHER_CONTEXT));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6100");
  });

  it("sessions.invoke passes the session, input, bound identity and options to the native addon", async () => {
    native.__stub("outletSessionInvoke", async () => '{"call_count":1}');

    const result = await ctx.outlets.sessions.invoke(SESSION, '{"q":"rain"}', {
      ucanToken: "ucan-abc",
      proofTokens: ["proof-2"],
    });

    expect(result).toBe('{"call_count":1}');
    expect(native.__lastCall("outletSessionInvoke")?.args).toEqual([
      ctx._rawHandle,
      "sched:abc123",
      '{"q":"rain"}',
      IDENTITY_DID,
      "ucan-abc",
      ["proof-2"],
    ]);
  });

  it("sessions.close passes the session id to the native addon", async () => {
    native.__stub("outletSessionClose", async () => undefined);

    await ctx.outlets.sessions.close(SESSION);

    expect(native.__lastCall("outletSessionClose")?.args).toEqual([ctx._rawHandle, "sched:abc123"]);
  });

  // -------------------------------------------------------------------------
  // offers
  // -------------------------------------------------------------------------

  it("offers.propose, accept and revoke reach their native calls", async () => {
    native.__stub("outletInterfaceExpose", async () => '{"offer":1}');
    native.__stub("outletInterfaceAccept", async () => '{"interface":1}');
    native.__stub("outletInterfaceRevoke", async () => '{"revoked":1}');

    expect(await ctx.outlets.offers.propose(WEATHER, OTHER_CONTEXT, '{"per_minute":5}')).toBe(
      '{"offer":1}',
    );
    expect(await ctx.outlets.offers.accept('{"offer":1}')).toBe('{"interface":1}');
    expect(await ctx.outlets.offers.revoke("ab".repeat(32))).toBe('{"revoked":1}');

    expect(native.__lastCall("outletInterfaceExpose")?.args).toEqual([
      ctx._rawHandle,
      "weather",
      "ctx-other",
      '{"per_minute":5}',
    ]);
    expect(native.__lastCall("outletInterfaceAccept")?.args).toEqual([
      ctx._rawHandle,
      '{"offer":1}',
    ]);
    expect(native.__lastCall("outletInterfaceRevoke")?.args).toEqual([
      ctx._rawHandle,
      "ab".repeat(32),
    ]);
  });

  it("offers.list returns the bridge's strings", async () => {
    const interfaces = ['{"interface_id":"aa"}', '{"interface_id":"bb"}'];
    native.__stub("outletInterfaceList", async () => interfaces);

    expect(await ctx.outlets.offers.list()).toEqual(interfaces);
    expect(native.__lastCall("outletInterfaceList")?.args).toEqual([ctx._rawHandle]);
  });

  // -------------------------------------------------------------------------
  // Typed rejection: every verb rejects with the typed error carrying the code
  // -------------------------------------------------------------------------

  const REJECTIONS: readonly {
    readonly verb: string;
    readonly method: string;
    readonly code: string;
    readonly type: typeof ScpError;
    readonly call: (c: Context) => PromiseLike<unknown>;
  }[] = [
    {
      verb: "register",
      method: "outletRegister",
      code: "SCP-OUTLET-6036",
      type: OutletError,
      call: (c) => c.outlets.register(DEFINITION),
    },
    {
      verb: "update",
      method: "outletUpdate",
      code: "SCP-OUTLET-6036",
      type: OutletError,
      call: (c) => c.outlets.update(DEFINITION),
    },
    {
      verb: "deregister",
      method: "outletDeregister",
      code: "SCP-OUTLET-6036",
      type: OutletError,
      call: (c) => c.outlets.deregister(WEATHER),
    },
    {
      verb: "get",
      method: "outletGet",
      code: "SCP-OUTLET-6002",
      type: OutletError,
      call: (c) => c.outlets.get(WEATHER),
    },
    {
      verb: "list",
      method: "outletList",
      code: "SCP-CTX-2001",
      type: ContextError,
      call: (c) => c.outlets.list(),
    },
    {
      verb: "verify",
      method: "outletVerify",
      code: "SCP-OUTLET-6037",
      type: OutletError,
      call: (c) => c.outlets.verify(WEATHER),
    },
    {
      verb: "invoke (at open)",
      method: "outletStreamOpen",
      code: "SCP-OUTLET-6002",
      type: OutletError,
      call: (c) => c.outlets.invoke(WEATHER, "{}", { ucanToken: "u" }).aggregate(),
    },
    {
      verb: "invokeCrossContextSaga",
      method: "outletInvokeCrossContextSaga",
      code: "SCP-OUTLET-6011",
      type: OutletError,
      call: (c) =>
        c.outlets.invokeCrossContextSaga({
          target: OTHER_CONTEXT,
          outletId: WEATHER,
          inputJson: "{}",
          assertedNonceHex: "00".repeat(16),
          timestampMs: 0n,
          chainDepth: 0,
        }),
    },
    {
      verb: "invokeCrossContextStreamingSaga (at open)",
      method: "outletStreamingSagaOpen",
      code: "SCP-OUTLET-6011",
      type: OutletError,
      call: (c) =>
        c.outlets
          .invokeCrossContextStreamingSaga({
            target: OTHER_CONTEXT,
            outletId: WEATHER,
            inputJson: "{}",
            assertedNonceHex: "00".repeat(16),
            timestampMs: 0n,
            chainDepth: 0,
            ucanToken: "u",
          })
          .aggregate(),
    },
    {
      verb: "sessions.open",
      method: "outletSessionCreate",
      code: "SCP-OUTLET-6002",
      type: OutletError,
      call: (c) => c.outlets.sessions.open(WEATHER, OTHER_CONTEXT),
    },
    {
      verb: "sessions.invoke",
      method: "outletSessionInvoke",
      code: "SCP-OUTLET-6020",
      type: OutletError,
      call: (c) => c.outlets.sessions.invoke(SESSION, "{}", { ucanToken: "u" }),
    },
    {
      verb: "sessions.close",
      method: "outletSessionClose",
      code: "SCP-OUTLET-6021",
      type: OutletError,
      call: (c) => c.outlets.sessions.close(SESSION),
    },
    {
      verb: "offers.propose",
      method: "outletInterfaceExpose",
      code: "SCP-OUTLET-6002",
      type: OutletError,
      call: (c) => c.outlets.offers.propose(WEATHER, OTHER_CONTEXT),
    },
    {
      verb: "offers.accept",
      method: "outletInterfaceAccept",
      code: "SCP-OUTLET-6025",
      type: OutletError,
      call: (c) => c.outlets.offers.accept("{}"),
    },
    {
      verb: "offers.revoke",
      method: "outletInterfaceRevoke",
      code: "SCP-OUTLET-6026",
      type: OutletError,
      call: (c) => c.outlets.offers.revoke("ab".repeat(32)),
    },
    {
      verb: "offers.list",
      method: "outletInterfaceList",
      code: "SCP-CTX-2001",
      type: ContextError,
      call: (c) => c.outlets.offers.list(),
    },
  ];

  for (const { verb, method, code, type, call } of REJECTIONS) {
    it(`${verb} rejects with ${type.name} carrying the bridge's ${code}`, async () => {
      native.__stub(method, async () => {
        throw bridgeError(code, `${method} refused`);
      });

      const err = await rejection(call(ctx));

      expect(err).toBeInstanceOf(type);
      expect((err as ScpError).code).toBe(code);
      expect(native.__calls(method)).toHaveLength(1);
    });
  }

  // -------------------------------------------------------------------------
  // Numeric options: refused before any bridge call
  // -------------------------------------------------------------------------

  function expectRefusedBeforeBridge(err: unknown): void {
    expect(err).toBeInstanceOf(ValidationError);
    expect((err as ValidationError).code).toBe("SCP-VALID-7002");
    expect(native.__calls()).toHaveLength(0);
  }

  const U32_OVER = 2 ** 32;
  const BAD_U32 = [1.5, -1, U32_OVER, Number.NaN, Number.POSITIVE_INFINITY];

  it("invokeCrossContextSaga refuses a bad chainDepth or timestampMs before any bridge call", async () => {
    const bad: Partial<InvokeCrossContextSagaOptions>[] = [
      ...[1.5, -1, 256, Number.NaN, Number.NEGATIVE_INFINITY].map((chainDepth) => ({ chainDepth })),
      { timestampMs: -1n },
      { timestampMs: 2n ** 64n },
    ];
    for (const overrides of bad) {
      native.__resetCalls();
      const err = await rejection(
        ctx.outlets.invokeCrossContextSaga({ ...sagaOptions(), ...overrides }),
      );
      expectRefusedBeforeBridge(err);
    }
  });

  it("invokeCrossContextStreamingSaga refuses a timeoutMs or estimatedChunkCount of 1.5 or -1 before any bridge call", () => {
    const bad: Partial<InvokeCrossContextStreamingSagaOptions>[] = [
      ...BAD_U32.map((timeoutMs) => ({ timeoutMs })),
      ...BAD_U32.map((estimatedChunkCount) => ({ estimatedChunkCount })),
      { chainDepth: 256 },
      { timestampMs: 2n ** 64n },
    ];
    for (const overrides of bad) {
      native.__resetCalls();
      const err = thrown(() =>
        ctx.outlets.invokeCrossContextStreamingSaga({ ...streamingOptions(), ...overrides }),
      );
      expectRefusedBeforeBridge(err);
    }
  });

  it("sessions.open refuses a fraction, a negative, an unsafe and an over-range ttlSeconds", async () => {
    const bad: (bigint | number)[] = [
      1.5,
      -1,
      -1n,
      2n ** 64n,
      2 ** 64,
      Number.MAX_SAFE_INTEGER + 1,
      Number.NaN,
      Number.POSITIVE_INFINITY,
    ];
    for (const ttlSeconds of bad) {
      native.__resetCalls();
      const err = await rejection(ctx.outlets.sessions.open(WEATHER, OTHER_CONTEXT, ttlSeconds));
      expectRefusedBeforeBridge(err);
    }
  });

  it("invoke refuses a fraction, a negative and an over-range timeoutMs", () => {
    for (const timeoutMs of BAD_U32) {
      native.__resetCalls();
      const err = thrown(() => ctx.outlets.invoke(WEATHER, "{}", { ucanToken: "u", timeoutMs }));
      expectRefusedBeforeBridge(err);
    }
  });

  it("invoke refuses a fraction, a negative and an over-range estimatedChunkCount", () => {
    for (const estimatedChunkCount of BAD_U32) {
      native.__resetCalls();
      const err = thrown(() =>
        ctx.outlets.invoke(WEATHER, "{}", { ucanToken: "u", estimatedChunkCount }),
      );
      expectRefusedBeforeBridge(err);
    }
  });

  it("passes the range bounds 255, 2^32 and 2^64 - 1 through to the bridge", async () => {
    native.__stub("outletInvokeCrossContextSaga", async () => ({ sagaId: "s" }));
    native.__stub("outletSessionCreate", async () => "s-1");
    await ctx.outlets.invokeCrossContextSaga({
      ...sagaOptions(),
      chainDepth: 255,
      timestampMs: 2n ** 64n - 1n,
    });
    expect(native.__lastCall("outletInvokeCrossContextSaga")?.args[6]).toBe(2n ** 64n - 1n);
    expect(native.__lastCall("outletInvokeCrossContextSaga")?.args[7]).toBe(255);

    await ctx.outlets.sessions.open(WEATHER, OTHER_CONTEXT, U32_OVER);
    expect(native.__lastCall("outletSessionCreate")?.args[3]).toBe(BigInt(U32_OVER));
    await ctx.outlets.sessions.open(WEATHER, OTHER_CONTEXT, 2n ** 64n - 1n);
    expect(native.__lastCall("outletSessionCreate")?.args[3]).toBe(2n ** 64n - 1n);
    await ctx.outlets.sessions.open(WEATHER, OTHER_CONTEXT, 0);
    expect(native.__lastCall("outletSessionCreate")?.args[3]).toBe(0n);
  });

  // -------------------------------------------------------------------------
  // Redaction: no value the SDK produces prints a token
  // -------------------------------------------------------------------------

  const UCAN_SECRET = "ucan-SECRET-7f3a";
  const PROOF_SECRET = "proof-SECRET-91c2";
  const SPEND_SECRET = "spend-SECRET-4b8e";

  /**
   * Drives every token-carrying verb with the secret tokens and returns what
   * the SDK produced: the errors of refused calls (validation and bridge
   * refusals), the results of accepted ones, and the namespace, session and
   * handle objects before and after their open.
   */
  async function producedValues(): Promise<{ errors: unknown[]; values: unknown[] }> {
    native.__stub("outletSessionInvoke", async () => {
      throw bridgeError("SCP-PERM-3001", "permission denied");
    });
    native.__stub("outletStreamingSagaOpen", async () => {
      throw bridgeError("SCP-PERM-3001", "permission denied");
    });
    native.__stub("outletStreamOpen", async () => {
      throw bridgeError("SCP-PERM-3001", "permission denied");
    });
    const tokens = { ucanToken: UCAN_SECRET, proofTokens: [PROOF_SECRET] };

    const sagaHandle = ctx.outlets.invokeCrossContextStreamingSaga({
      ...streamingOptions(),
      ...tokens,
    });
    const invocationHandle = ctx.outlets.invoke(WEATHER, "{}", {
      ...tokens,
      spendingUcan: SPEND_SECRET,
    });
    const handlesBeforeOpen = [Bun.inspect(sagaHandle), Bun.inspect(invocationHandle)];

    const errors = [
      await rejection(sagaHandle.aggregate()),
      await rejection(invocationHandle.aggregate()),
      await rejection(ctx.outlets.sessions.invoke(SESSION, "{}", tokens)),
      thrown(() =>
        ctx.outlets.invokeCrossContextStreamingSaga({
          ...streamingOptions(),
          ...tokens,
          timeoutMs: -1,
        }),
      ),
      thrown(() =>
        ctx.outlets.invoke(WEATHER, "{}", { ...tokens, spendingUcan: SPEND_SECRET, timeoutMs: -1 }),
      ),
    ];

    native.__stub("outletSessionInvoke", async () => '{"call_count":1}');
    const sessionResult = await ctx.outlets.sessions.invoke(SESSION, "{}", tokens);

    return {
      errors,
      values: [
        ...errors,
        sessionResult,
        ctx.outlets,
        ctx.outlets.sessions,
        ctx.outlets.offers,
        sagaHandle,
        invocationHandle,
        ...handlesBeforeOpen,
      ],
    };
  }

  function expectNoToken(text: string): void {
    expect(text).not.toContain(UCAN_SECRET);
    expect(text).not.toContain(PROOF_SECRET);
    expect(text).not.toContain(SPEND_SECRET);
  }

  it("every refused call rejects with a typed ScpError", async () => {
    const { errors } = await producedValues();
    expect(errors).toHaveLength(5);
    for (const err of errors) {
      expect(err).toBeInstanceOf(ScpError);
    }
  });

  it("no error message contains a token", async () => {
    const { errors } = await producedValues();
    for (const err of errors) {
      expectNoToken((err as Error).message);
    }
  });

  it("String() of no produced value contains a token", async () => {
    const { values } = await producedValues();
    for (const value of values) {
      expectNoToken(String(value));
    }
  });

  it("JSON.stringify of no produced value contains a token", async () => {
    const { values } = await producedValues();
    for (const value of values) {
      expectNoToken(JSON.stringify(value) ?? "");
    }
  });

  it("Bun.inspect of no produced value contains a token", async () => {
    const { values } = await producedValues();
    for (const value of values) {
      expectNoToken(Bun.inspect(value));
    }
  });

  it("the SDK writes no log line that contains a token", async () => {
    const methods = ["log", "info", "warn", "error", "debug", "trace"] as const;
    const spies = methods.map((method) => spyOn(console, method));
    try {
      await producedValues();
      for (const spy of spies) {
        for (const args of spy.mock.calls) {
          expectNoToken(args.map((arg: unknown) => Bun.inspect(arg)).join(" "));
        }
      }
    } finally {
      for (const spy of spies) {
        spy.mockRestore();
      }
    }
  });
});

describe("Context.id", () => {
  it("equals contextId(<the context's id string>)", async () => {
    const { scp } = mountMockScp();
    const ctx = mockContext(scp, "sched:ctx-42");
    const id: ContextId = ctx.id;
    expect(id).toBe(contextId("sched:ctx-42"));
    expect(id).toBe(contextId(ctx.contextId));
    await scp.shutdown(1);
  });
});

describe("_parseRegisteredOutlet", () => {
  it("keeps every term in terms", () => {
    const outlet = _parseRegisteredOutlet(termsJson({ cost: { amount: 5 } }));
    expect(outlet.terms.cost).toEqual({ amount: 5 });
    expect(outlet.terms.implementation_hash).toEqual(new Array(32).fill(0xab));
  });

  it("carries terms.registered_at as the same bigint as registeredAt", () => {
    for (const raw of ["0", "1700000000", "18446744073709551615"]) {
      const outlet = _parseRegisteredOutlet(termsJson({ registered_at: raw }));
      expect(outlet.registeredAt).toBe(BigInt(raw));
      expect(outlet.terms.registered_at).toBe(outlet.registeredAt);
      expect(typeof outlet.terms.registered_at).toBe("bigint");
    }
  });
});
