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

import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import type { Context } from "../src/context";
import { OutletError } from "../src/errors";
import { toNapiOutletDefinition } from "../src/internal/native";
import {
  _parseRegisteredOutlet,
  defineOutletDefinition,
  OffersNamespace,
  OutletNamespace,
  type SessionId,
  SessionsNamespace,
  sessionId,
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
    registered_at: 1_700_000_000,
    ...overrides,
  });
}

function bridgeError(code: string, message: string): Error {
  return new Error(`[${code}] ${message}`);
}

async function rejection(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (err) {
    return err;
  }
  throw new Error("expected a rejection");
}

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

  // -------------------------------------------------------------------------
  // register / update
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

  it("register carries the definition's kind to the native addon", async () => {
    native.__stub("outletRegister", async () => "weather");

    await ctx.outlets.register(DEFINITION);

    const napiDef = native.__lastCall("outletRegister")?.args[1] as { kind: string };
    expect(napiDef.kind).toBe("Query");
  });

  it("register refuses a definition without kind at compile time", () => {
    const { kind: _kind, ...withoutKind } = DEFINITION;
    const outlets = ctx.outlets;
    const misuse = () =>
      // @ts-expect-error kind is a required field of OutletDefinition
      outlets.register(withoutKind);
    expect(typeof misuse).toBe("function");
  });

  it("update refuses a name the context does not list with SCP-OUTLET-6002 and registers nothing", async () => {
    native.__stub("outletList", async () => [
      termsJson({ outlet_id: "outlet-news", name: "news" }),
    ]);

    const err = await rejection(ctx.outlets.update(DEFINITION));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6002");
    expect(native.__calls("outletList")).toHaveLength(1);
    expect(native.__lastCall("outletList")?.args).toEqual([ctx._rawHandle]);
    expect(native.__calls("outletRegister")).toHaveLength(0);
  });

  it("update makes the register call when the context lists an outlet of that name", async () => {
    native.__stub("outletList", async () => [
      termsJson({ outlet_id: "outlet-news", name: "news" }),
      termsJson({ outlet_id: "outlet-weather", name: DEFINITION.name }),
    ]);
    native.__stub("outletRegister", async () => "outlet-weather");

    expect(await ctx.outlets.update(DEFINITION)).toBe("outlet-weather");

    expect(native.__calls("outletGet")).toHaveLength(0);
    expect(native.__lastCall("outletRegister")?.args).toEqual([
      ctx._rawHandle,
      toNapiOutletDefinition(DEFINITION),
    ]);
  });

  // -------------------------------------------------------------------------
  // get / list / verify / deregister
  // -------------------------------------------------------------------------

  it("get parses the terms JSON into a RegisteredOutlet", async () => {
    native.__stub("outletGet", async () => termsJson());

    const outlet = await ctx.outlets.get("weather");

    expect(native.__lastCall("outletGet")?.args).toEqual([ctx._rawHandle, "weather"]);
    expect(outlet.outletId).toBe("weather");
    expect(outlet.kind).toBe("Query");
    expect(outlet.name).toBe("weather");
    expect(outlet.description).toBe("Reports the weather");
    expect(outlet.operatorDid).toBe(IDENTITY_DID);
    expect(outlet.registeredAt).toBe(1_700_000_000);
    expect(outlet.terms).toEqual(JSON.parse(termsJson()));
  });

  it("get refuses malformed terms with OutletError SCP-OUTLET-6100", async () => {
    const malformed = [
      "not json",
      "[]",
      termsJson({ kind: undefined }),
      termsJson({ kind: "Mutation" }),
      termsJson({ outlet_id: 7 }),
      termsJson({ operator_did: undefined }),
      termsJson({ registered_at: "1700000000" }),
      termsJson({ registered_at: -1 }),
    ];
    for (const text of malformed) {
      native.__stub("outletGet", async () => text);
      const err = await rejection(ctx.outlets.get("weather"));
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
    expect(outlets.map((o) => [o.outletId, o.kind])).toEqual([
      ["weather", "Query"],
      ["news", "Action"],
    ]);

    native.__stub("outletList", async () => [termsJson(), termsJson({ name: null })]);
    const err = await rejection(ctx.outlets.list());
    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6100");
  });

  it("verify reaches the native addon with the outlet id", async () => {
    native.__stub("outletVerify", async () => {
      throw bridgeError("SCP-OUTLET-6037", "no executor runs test vectors");
    });

    const err = await rejection(ctx.outlets.verify("weather"));

    expect((err as OutletError).code).toBe("SCP-OUTLET-6037");
    expect(native.__lastCall("outletVerify")?.args).toEqual([ctx._rawHandle, "weather"]);
  });

  it("deregister refuses an absent outlet with SCP-OUTLET-6002", async () => {
    native.__stub("outletGet", async () => {
      throw bridgeError("SCP-OUTLET-6002", "outlet not found");
    });

    const err = await rejection(ctx.outlets.deregister("weather"));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6002");
  });

  it("deregister refuses with SCP-OUTLET-6036 after get succeeds and makes no other bridge call", async () => {
    native.__stub("outletGet", async () => termsJson());
    native.__resetCalls();

    const err = await rejection(ctx.outlets.deregister("weather"));

    expect(err).toBeInstanceOf(OutletError);
    expect((err as OutletError).code).toBe("SCP-OUTLET-6036");
    expect(native.__calls().map((c) => c.method)).toEqual(["outletGet"]);
    expect(native.__lastCall("outletGet")?.args).toEqual([ctx._rawHandle, "weather"]);
  });

  // -------------------------------------------------------------------------
  // invokeCrossContext
  // -------------------------------------------------------------------------

  it("invokeCrossContext passes source, target and the bound identity to the native addon", async () => {
    native.__stub("outletInvokeCrossContext", async () => '{"ok":true}');
    const target = mockContext(scp, "ctx-target", "did:dht:z6MkOther");

    const result = await ctx.outlets.invokeCrossContext({
      target,
      outletId: "weather",
      input: { city: "Oslo" },
      ucanToken: "ucan-xyz",
      chainDepth: 3,
      proofTokens: ["proof-1"],
    });

    expect(result).toBe('{"ok":true}');
    expect(native.__lastCall("outletInvokeCrossContext")?.args).toEqual([
      ctx._rawHandle,
      target._rawHandle,
      "weather",
      '{"city":"Oslo"}',
      IDENTITY_DID,
      "ucan-xyz",
      3,
      ["proof-1"],
    ]);
  });

  it("invokeCrossContext takes only the options form", () => {
    const target = mockContext(scp, "ctx-target");
    const outlets = ctx.outlets;
    expect(outlets.invokeCrossContext.length).toBe(1);
    const misuse = () =>
      // @ts-expect-error positional arguments are not an InvokeCrossContextOptions
      outlets.invokeCrossContext(target, "weather", { city: "Oslo" }, "ucan-xyz", 0);
    expect(typeof misuse).toBe("function");
  });

  // -------------------------------------------------------------------------
  // sessions
  // -------------------------------------------------------------------------

  it("sessions.open returns the bridge's session id as a SessionId", async () => {
    native.__stub("outletSessionCreate", async () => "session-raw-1");

    const id: SessionId = await ctx.outlets.sessions.open("weather", "ctx-other", 300);

    expect(id).toBe(sessionId("session-raw-1"));
    expect(native.__lastCall("outletSessionCreate")?.args).toEqual([
      ctx._rawHandle,
      "weather",
      "ctx-other",
      300,
    ]);
  });

  it("sessions.invoke passes the session, input and bound identity to the native addon", async () => {
    native.__stub("outletSessionInvoke", async () => '{"call_count":1}');

    const result = await ctx.outlets.sessions.invoke(
      sessionId("session-raw-1"),
      { q: "rain" },
      "ucan-abc",
      ["proof-2"],
    );

    expect(result).toBe('{"call_count":1}');
    expect(native.__lastCall("outletSessionInvoke")?.args).toEqual([
      ctx._rawHandle,
      "session-raw-1",
      '{"q":"rain"}',
      IDENTITY_DID,
      "ucan-abc",
      ["proof-2"],
    ]);
  });

  it("sessions.close passes the session id to the native addon", async () => {
    native.__stub("outletSessionClose", async () => undefined);

    await ctx.outlets.sessions.close(sessionId("session-raw-1"));

    expect(native.__lastCall("outletSessionClose")?.args).toEqual([
      ctx._rawHandle,
      "session-raw-1",
    ]);
  });

  it("sessions.close and sessions.invoke refuse a raw string at compile time", () => {
    const sessions = ctx.outlets.sessions;
    const closeRaw = () =>
      // @ts-expect-error a raw string is not a SessionId
      sessions.close("session-raw-1");
    const invokeRaw = () =>
      // @ts-expect-error a raw string is not a SessionId
      sessions.invoke("session-raw-1", {}, "ucan-abc");
    expect([typeof closeRaw, typeof invokeRaw]).toEqual(["function", "function"]);
  });

  // -------------------------------------------------------------------------
  // offers
  // -------------------------------------------------------------------------

  it("offers.propose, accept and revoke reach their native calls", async () => {
    native.__stub("outletInterfaceExpose", async () => '{"offer":1}');
    native.__stub("outletInterfaceAccept", async () => '{"interface":1}');
    native.__stub("outletInterfaceRevoke", async () => '{"revoked":1}');

    expect(await ctx.outlets.offers.propose("weather", "ctx-other", '{"per_minute":5}')).toBe(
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
});

describe("_parseRegisteredOutlet", () => {
  it("keeps every term in terms", () => {
    const outlet = _parseRegisteredOutlet(termsJson({ cost: { amount: 5 } }));
    expect(outlet.terms.cost).toEqual({ amount: 5 });
    expect(outlet.terms.implementation_hash).toEqual(new Array(32).fill(0xab));
  });
});
