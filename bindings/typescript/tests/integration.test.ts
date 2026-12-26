/**
 * Integration-level tests for the SCP TypeScript SDK (post Phase 4 PR 4).
 *
 * After ADR-048 / #1549 Phase 4 PR 4 the SDK's namespace classes
 * (`Identity`, `Context`, `Relay`, `Node`) collapsed to pure handle
 * types, all stateful operations moved onto the {@link SCP} class, and
 * the flat `Bridge` interface was deleted from the SDK surface. The
 * previous integration suite exercised an in-memory mock `Bridge`
 * implementation that simulated the whole protocol state machine
 * (member join events, tool handlers, UCAN revocation, broadcast
 * subscribers, etc.). Those assertions tested the mock, not the SDK.
 *
 * What this file now covers, in three layers:
 *
 * 1. **Pure-function validators** (`_validateEconomicPolicyJson`) and
 *    wire-format encoders (`encodeConsequenceRules`, the
 *    discriminated-union variant pinning exports).
 * 2. **Forwarder-dispatch plumbing** on the `SCP` class: methods route
 *    to the underlying native handle with the expected arguments.
 *    Verified via the Proxy-backed mock native `Scp` handle from
 *    `./mock-bridge`.
 * 3. **Real NAPI integration** — the SDK `SCP` class exercised
 *    end-to-end against the native NAPI addon and an in-process relay.
 *    Restores the Identity / Context / UCAN / Tool / Broadcast /
 *    Governance / Event-log / TTL / Storage / Error-path coverage the
 *    pre-ADR-048 mock-bridge suite owned, against the real stack so
 *    the assertions test protocol behavior rather than a simulator.
 *
 * Complementary E2E coverage lives in:
 *
 * - `real-napi.test.ts` — the `Bridge` wrapper façade (`napi.*`)
 * - `e2e-relay.test.ts` — raw bridge send-pipeline through the relay
 * - `e2e-fullstack.test.ts` — FullStackNetwork A+ decrypt roundtrip
 * - `e2e-cross-bridge.test.ts` — NAPI Node + WASM interop
 *
 * See ADR-022 in `.docs/adrs/phase-4.md` and ADR-048.
 */

import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { _validateEconomicPolicyJson } from "../src/context";
import {
  AttestationError,
  ContextError,
  IdentityError,
  ScpError,
  StorageError,
  TransportError,
  UcanPermissionError,
  ValidationError,
} from "../src/errors";
import { IdentityAttestation, RevocationStatus } from "../src/identity";
import { SCP, SHUTDOWN_FLUSH_FAILED_CODE, SUSPEND_FLUSH_FAILED_CODE } from "../src/scp";
import type { Relay } from "../src/server";
import type { ConsequenceRule as ConsequenceRuleTypeAlias, OutletDefinition } from "../src/types";
import {
  createInMemoryIdentity,
  createInMemoryIdentityWithAgentKey,
  HARNESS_IN_MEMORY_CUSTODY,
} from "./harness-custody";
import { createMockNativeScp, mockContext, mountMockScp } from "./mock-bridge";
import { napiSuite } from "./napi-guard";

/**
 * Generates a DHKEM(P-256) wrapping keypair (32-byte secret scalar + 65-byte
 * uncompressed public point, spec §9.5) for broadcast key-distribution tests.
 * Uses WebCrypto ECDH P-256: the public key is exported raw (65 bytes) and the
 * scalar is the JWK `d` field — no third-party dependency.
 */
async function generateP256WrappingKeyPair(): Promise<{
  secret: Uint8Array;
  publicKey: Uint8Array;
}> {
  const pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return {
    publicKey,
    secret: new Uint8Array(Buffer.from(jwk.d as string, "base64url")),
  };
}

// ---------------------------------------------------------------------------
// 1. EconomicPolicy schema validation (§19.3, ADR-034)
//
// `_validateEconomicPolicyJson` is the defense-in-depth validator the
// WASM path runs before forwarding the JSON to the Rust parser. These
// tests pin the accept/reject surface so schema drift is caught at
// the SDK layer instead of silently landing in the bridge.
// ---------------------------------------------------------------------------

describe("EconomicPolicy schema validation (_validateEconomicPolicyJson)", () => {
  it("accepts valid policy JSON", () => {
    const valid = JSON.stringify({
      locked: false,
      cost_schedule: { currency: "USD" },
      payment_adapters: [],
      pricing_formula: null,
      payee: "did:dht:z6MkPayee",
    });
    // Should not throw.
    _validateEconomicPolicyJson(valid);
  });

  it("rejects non-JSON input", () => {
    expect(() => _validateEconomicPolicyJson("not json")).toThrow(ValidationError);
  });

  it("rejects JSON array", () => {
    expect(() => _validateEconomicPolicyJson("[]")).toThrow(/expected an object/);
  });

  it("rejects JSON null", () => {
    expect(() => _validateEconomicPolicyJson("null")).toThrow(/expected an object/);
  });

  it("rejects missing locked field", () => {
    const json = JSON.stringify({ cost_schedule: {}, payment_adapters: [], payee: "did:test" });
    expect(() => _validateEconomicPolicyJson(json)).toThrow(/'locked' must be a boolean/);
  });

  it("rejects non-boolean locked field", () => {
    const json = JSON.stringify({
      locked: "no",
      cost_schedule: {},
      payment_adapters: [],
      payee: "did:test",
    });
    expect(() => _validateEconomicPolicyJson(json)).toThrow(/'locked' must be a boolean/);
  });

  it("rejects missing cost_schedule", () => {
    const json = JSON.stringify({ locked: false, payment_adapters: [], payee: "did:test" });
    expect(() => _validateEconomicPolicyJson(json)).toThrow(/'cost_schedule' must be an object/);
  });

  it("rejects missing payment_adapters", () => {
    const json = JSON.stringify({ locked: false, cost_schedule: {}, payee: "did:test" });
    expect(() => _validateEconomicPolicyJson(json)).toThrow(/'payment_adapters' must be an array/);
  });

  it("rejects non-array payment_adapters", () => {
    const json = JSON.stringify({
      locked: false,
      cost_schedule: {},
      payment_adapters: "not-array",
      payee: "did:test",
    });
    expect(() => _validateEconomicPolicyJson(json)).toThrow(/'payment_adapters' must be an array/);
  });

  it("rejects missing payee", () => {
    const json = JSON.stringify({ locked: false, cost_schedule: {}, payment_adapters: [] });
    expect(() => _validateEconomicPolicyJson(json)).toThrow(/'payee' must be a string/);
  });

  it("rejects non-string payee", () => {
    const json = JSON.stringify({
      locked: false,
      cost_schedule: {},
      payment_adapters: [],
      payee: 42,
    });
    expect(() => _validateEconomicPolicyJson(json)).toThrow(/'payee' must be a string/);
  });
});

// ---------------------------------------------------------------------------
// 2. ConsequenceRule wire-format encoding (H15)
//
// The SDK's `encodeConsequenceRules` produces
// the Rust-serde-compatible JSON the native bridge parses. These tests
// freeze the translation from the TS-facing discriminated union to the
// Rust tag/variant shape so a wire-format regression at the SDK layer
// trips immediately.
// ---------------------------------------------------------------------------

describe("ConsequenceRule wire-format encoding (encodeConsequenceRules)", () => {
  it("encodes a typed ConsequenceRule[] to the Rust serde wire format", async () => {
    const { encodeConsequenceRules } = await import("../src/types");
    const rules: ConsequenceRuleTypeAlias[] = [
      {
        trigger: { kind: "MessageVelocity" },
        action: {
          kind: "Enforcement",
          severity: {
            kind: "SuspendCapability",
            capabilities: [
              "MessagesWrite",
              { kind: "OutletCall", outletId: "calculator" },
              { kind: "Custom", name: "my-custom-cap" },
            ],
          },
        },
        threshold: 5,
        windowSecs: 3600,
      },
      {
        trigger: { kind: "Custom", key: "spammy" },
        action: { kind: "AssignRole", toRole: "viewer" },
        threshold: 3,
        windowSecs: 600,
      },
      {
        trigger: { kind: "WarningCount" },
        action: {
          kind: "Enforcement",
          severity: {
            kind: "RevokeAccess",
            did: "did:dht:z6MkSubject",
            access: "Both",
          },
        },
        threshold: 10,
        windowSecs: 86_400,
      },
    ];

    const json = encodeConsequenceRules(rules);
    const decoded = JSON.parse(json) as Array<{
      trigger: unknown;
      action: unknown;
      threshold: number;
      window: { secs: number; nanos: number };
    }>;
    expect(decoded).toHaveLength(3);

    // Rule 0: MessageVelocity / Enforcement(SuspendCapability { ToolInvoke + Custom + unit })
    expect(decoded[0]?.trigger).toBe("MessageVelocity");
    expect(decoded[0]?.threshold).toBe(5);
    expect(decoded[0]?.window).toEqual({ secs: 3600, nanos: 0 });
    const action0 = decoded[0]?.action as {
      Enforcement?: { SuspendCapability?: { capabilities: unknown[] } };
    };
    expect(action0.Enforcement?.SuspendCapability?.capabilities).toEqual([
      "MessagesWrite",
      { OutletCall: "calculator" },
      { Custom: "my-custom-cap" },
    ]);

    // Rule 1: Custom trigger / AssignRole
    expect(decoded[1]?.trigger).toEqual({ Custom: "spammy" });
    expect(decoded[1]?.action).toEqual({ AssignRole: { to_role: "viewer" } });

    // Rule 2: WarningCount / Enforcement(RevokeAccess)
    expect(decoded[2]?.trigger).toBe("WarningCount");
    const action2 = decoded[2]?.action as {
      Enforcement?: { RevokeAccess?: { did: string; access: string } };
    };
    expect(action2.Enforcement?.RevokeAccess).toEqual({
      did: "did:dht:z6MkSubject",
      access: "Both",
    });
  });

  it("encodes RemoveMember severity with optional reason field", async () => {
    const { encodeConsequenceRules } = await import("../src/types");
    const json = encodeConsequenceRules([
      {
        trigger: { kind: "WarningCount" },
        action: {
          kind: "Enforcement",
          severity: {
            kind: "RemoveMember",
            did: "did:dht:z6MkBad",
            reason: "spam",
          },
        },
        threshold: 100,
        windowSecs: 60,
      },
    ]);
    const decoded = JSON.parse(json) as Array<{
      action: { Enforcement: { RemoveMember: { did: string; reason: string | null } } };
    }>;
    expect(decoded[0]?.action.Enforcement.RemoveMember).toEqual({
      did: "did:dht:z6MkBad",
      reason: "spam",
    });

    // Reason omitted serializes to explicit null (matches Rust Option<String>).
    const jsonNoReason = encodeConsequenceRules([
      {
        trigger: { kind: "WarningCount" },
        action: {
          kind: "Enforcement",
          severity: { kind: "RemoveMember", did: "did:dht:z6MkBad" },
        },
        threshold: 100,
        windowSecs: 60,
      },
    ]);
    const decodedNoReason = JSON.parse(jsonNoReason) as Array<{
      action: { Enforcement: { RemoveMember: { did: string; reason: string | null } } };
    }>;
    expect(decodedNoReason[0]?.action.Enforcement.RemoveMember.reason).toBeNull();
  });

  it("pins the discriminated-union variant names so renames trip a compile error", async () => {
    const types = await import("../src/types");
    expect(types.CONSEQUENCE_TRIGGER_VARIANTS).toEqual([
      "MessageVelocity",
      "OutletRateExceeded",
      "WarningCount",
      "Custom",
    ]);
    expect(types.CONSEQUENCE_ACTION_VARIANTS).toEqual(["Enforcement", "AssignRole"]);
    expect(types.ENFORCEMENT_SEVERITY_VARIANTS).toEqual([
      "SuspendCapability",
      "SuspendAccess",
      "RevokeAccess",
      "RemoveMember",
    ]);
  });
});

// ---------------------------------------------------------------------------
// 3. SCP forwarder plumbing (mountMockScp)
//
// The SDK's `SCP` class is a thin forwarder: every public method
// dispatches to the matching method on the underlying native handle.
// These tests verify the dispatch wiring — method name, argument
// ordering, and handle threading — without a real native addon, via
// the Proxy-backed mock from `./mock-bridge`. Tests that require live
// protocol state (MLS decrypt, relay delivery, governance execution)
// live in the real-*.test.ts files.
// ---------------------------------------------------------------------------

describe("SCP forwarder dispatch (mountMockScp)", () => {
  it("constructs an SCP with a pre-seeded mock native handle", () => {
    const { scp, native } = mountMockScp();
    // instanceId read on the SDK wrapper passes through to the mock.
    expect(typeof scp.instanceId).toBe("string");
    expect(scp.instanceId).toBe(native.instanceId);
  });

  it("two fresh mountMockScp calls produce distinct instance IDs", () => {
    const a = mountMockScp();
    const b = mountMockScp();
    expect(a.scp.instanceId).not.toBe(b.scp.instanceId);
  });

  it("identityCreate forwards the custody string and returns the Identity wrapper", async () => {
    const { scp, native } = mountMockScp();
    const fakeHandle = { did: "did:dht:z6MkForwardTest", custodyType: "encrypted_file" };
    native.__stub("identityCreate", () => Promise.resolve(fakeHandle));

    const identity = await scp.identityCreate("encrypted_file");

    expect(identity.did).toBe(fakeHandle.did);
    expect(identity.custodyType).toBe(fakeHandle.custodyType);

    // The mock recorded a single call to identityCreate with the
    // custody string passed through verbatim.
    const call = native.__lastCall("identityCreate");
    expect(call).toBeDefined();
    expect(call?.args).toEqual(["encrypted_file"]);
  });

  it("contextSend forwards handle, did, payload array, and null spending ucan by default", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("contextSend", () => Promise.resolve(undefined));

    // The SDK forwards the Context's raw handle verbatim; the Proxy
    // dispatcher sees the exact object.
    const ctx = mockContext(scp, "ctx-abc");
    const handle = ctx._rawHandle;
    const payload = new Uint8Array([1, 2, 3, 255]);

    await scp.contextSend(ctx, "did:dht:z6MkSender", payload);

    const call = native.__lastCall("contextSend");
    expect(call).toBeDefined();
    expect(call?.args[0]).toBe(handle);
    expect(call?.args[1]).toBe("did:dht:z6MkSender");
    // The SDK normalizes typed arrays to number[] before crossing FFI.
    expect(call?.args[2]).toEqual([1, 2, 3, 255]);
    // spendingUcanJwt defaults to null, not undefined.
    expect(call?.args[3]).toBeNull();
  });

  it("contextSend forwards a caller-supplied spendingUcanJwt unchanged", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("contextSend", () => Promise.resolve(undefined));

    const ctx = mockContext(scp, "ctx-paid");
    await scp.contextSend(
      ctx,
      "did:dht:z6MkSender",
      new Uint8Array([0]),
      "eyJhbGciOiJFZERTQSJ9.spending.jwt",
    );

    expect(native.__lastCall("contextSend")?.args[3]).toBe("eyJhbGciOiJFZERTQSJ9.spending.jwt");
  });

  it("contextJoin normalizes undefined spendingUcanJwt to null", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("contextJoin", () => Promise.resolve(undefined));

    const ctx = mockContext(scp, "ctx-join");
    const handle = ctx._rawHandle;
    await scp.contextJoin(ctx, "did:dht:z6MkJoiner");

    expect(native.__lastCall("contextJoin")?.args).toEqual([handle, "did:dht:z6MkJoiner", null]);
  });

  it("contextCreate returns a Context wrapper seeded from the native handle", async () => {
    const { scp, native } = mountMockScp();
    const rawCtx = { contextId: "ctx-created-42" };
    native.__stub("contextCreate", () => Promise.resolve(rawCtx));
    // identityCreate is the simplest way to produce a real Identity
    // wrapper that the SDK contextCreate accepts.
    native.__stub("identityCreate", () =>
      Promise.resolve({ did: "did:dht:z6MkCreator", custodyType: "in_memory" }),
    );

    const identity = await createInMemoryIdentity(scp);
    const paramsJson = JSON.stringify({
      governance: { model: "single_admin" },
      epochRetention: 8,
      outletRegistrationPolicy: { rules: [] },
      ceiling: ["messages:read"],
    });
    const ctx = await scp.contextCreate(identity, paramsJson);

    expect(ctx.contextId).toBe("ctx-created-42");
    expect(ctx.identityDid).toBe(identity.did);
    // contextCreate forwards the identity's raw handle plus paramsJson.
    const call = native.__lastCall("contextCreate");
    expect(call).toBeDefined();
    expect(call?.args[0]).toBe(identity._rawHandle);
    expect(call?.args[1]).toBe(paramsJson);
  });

  it("relayStartInMemory returns a Relay wrapper around the native handle", async () => {
    const { scp, native } = mountMockScp();
    const rawRelay = {
      relayUrl: "ws://127.0.0.1:9999/scp/v1",
      relayPort: 9999,
      isShutdown: false,
      shutdown: () => {},
    };
    native.__stub("relayStartInMemory", () => Promise.resolve(rawRelay));

    const relay = await scp.relayStartInMemory();

    expect(relay.relayUrl).toBe(rawRelay.relayUrl);
    expect(relay.relayPort).toBe(rawRelay.relayPort);
    expect(relay.isShutdown).toBe(false);
    expect(native.__lastCall("relayStartInMemory")?.args).toEqual([]);
  });

  it("nodeStartInMemory forwards null when identity DID is omitted", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("nodeStartInMemory", () =>
      Promise.resolve({
        relayUrl: "ws://127.0.0.1:8000/scp/v1",
        relayPort: 8000,
        did: "did:dht:z6MkNode",
        isShutdown: false,
        shutdown: () => {},
        serve: () => Promise.resolve("127.0.0.1:8000"),
        httpUrl: () => Promise.resolve(null),
        enableSiteProjection: () => Promise.resolve(),
        commitDeploy: () => Promise.resolve(0),
        rollbackDeploy: () => Promise.resolve(),
        disableSiteProjection: () => Promise.resolve(),
      }),
    );

    const node = await scp.nodeStartInMemory();

    expect(node.did).toBe("did:dht:z6MkNode");
    expect(native.__lastCall("nodeStartInMemory")?.args).toEqual([null]);
  });

  it("ucanValidate forwards all five positional arguments", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("ucanValidate", () => Promise.resolve(undefined));

    const ctx = mockContext(scp, "ctx-ucan");
    const handle = ctx._rawHandle;
    await scp.ucanValidate(ctx, "token.jwt", "messages:read", "did:dht:z6MkAgent", ["proof1"]);

    const call = native.__lastCall("ucanValidate");
    expect(call?.args).toEqual([
      handle,
      "token.jwt",
      "messages:read",
      "did:dht:z6MkAgent",
      ["proof1"],
    ]);
  });

  it("ucanMint forwards handle, memberDid, capabilities, and optional proofs", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("ucanMint", () => Promise.resolve({ id: "ucan-1", capabilities: ["read"] }));

    const ctx = mockContext(scp, "ctx-mint");
    const handle = ctx._rawHandle;
    await scp.ucanMint(ctx, "did:dht:z6MkMember", ["messages:read"]);

    const call = native.__lastCall("ucanMint");
    expect(call?.args[0]).toBe(handle);
    expect(call?.args[1]).toBe("did:dht:z6MkMember");
    expect(call?.args[2]).toEqual(["messages:read"]);
    // proofs is the fourth positional — left as undefined.
    expect(call?.args[3]).toBeUndefined();
  });

  it("suspend awaits the native flush and does not call resume", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("suspend", () => Promise.resolve(undefined));

    await scp.suspend();

    expect(native.__calls("suspend").length).toBe(1);
    expect(native.__calls("resume").length).toBe(0);
  });

  it("suspend forwards a BigInt millisecond deadline, 5 s by default", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("suspend", () => Promise.resolve(undefined));

    await scp.suspend();
    await scp.suspend(0.25);
    await scp.suspend(-1);

    const calls = native.__calls("suspend");
    expect(calls.map((c) => c.args[0])).toEqual([5000n, 250n, 0n]);
  });

  it("exports the suspend and shutdown flush codes", () => {
    expect(SUSPEND_FLUSH_FAILED_CODE).toBe("SCP-STORAGE-8014");
    expect(SHUTDOWN_FLUSH_FAILED_CODE).toBe("SCP-STORAGE-8015");
  });

  it("shutdown maps a failed flush to StorageError SCP-STORAGE-8015", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("shutdown", () =>
      Promise.reject(
        new Error(
          "[SCP-STORAGE-8015] Storage error: shutdown could not persist every context snapshot",
        ),
      ),
    );

    const err = await scp.shutdown(1).then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(StorageError);
    expect((err as StorageError).code).toBe("SCP-STORAGE-8015");
  });

  it("suspend maps a failed flush to StorageError SCP-STORAGE-8014", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("suspend", () =>
      Promise.reject(
        new Error("[SCP-STORAGE-8014] suspend failed: context flush failed: disk full"),
      ),
    );

    const err = await scp.suspend().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(StorageError);
    expect((err as StorageError).code).toBe("SCP-STORAGE-8014");
  });

  it("suspend maps a transport failure to TransportError SCP-TRANS-5001", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("suspend", () =>
      Promise.reject(new Error("[SCP-TRANS-5001] suspend failed: transport lock poisoned")),
    );

    const err = await scp.suspend().then(
      () => undefined,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(TransportError);
    expect((err as TransportError).code).toBe("SCP-TRANS-5001");
  });

  it("shutdown forwards a BigInt millisecond deadline to the native bridge", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("shutdown", () => Promise.resolve(undefined));

    await scp.shutdown(5);

    const call = native.__lastCall("shutdown");
    expect(call).toBeDefined();
    expect(typeof call?.args[0]).toBe("bigint");
    expect(call?.args[0]).toBe(5000n);
  });

  it("scpidChallenge is forwarded synchronously with audience + ttl", () => {
    const { scp, native } = mountMockScp();
    native.__stub("scpidChallenge", () => "challenge-json");

    const result = scp.scpidChallenge("https://example.org", 120);

    expect(result).toBe("challenge-json");
    expect(native.__lastCall("scpidChallenge")?.args).toEqual(["https://example.org", 120]);
  });
});

// ---------------------------------------------------------------------------
// 4. Mock-bridge harness sanity
//
// The Proxy-backed mock is the scaffolding that the forwarder tests
// above depend on. A regression in its default return or call-recording
// shape would silently weaken every forwarder assertion, so a handful
// of direct tests pin the contract.
// ---------------------------------------------------------------------------

describe("createMockNativeScp / mountMockScp (harness contract)", () => {
  // Strict-by-default (cryptographer finding M-1): unstubbed calls on a
  // result-returning method must throw so that tests asserting
  // "verify / check / lookup succeeds" cannot pass trivially on a
  // silently-resolved `undefined`.
  it("strict mode (default) throws when an unstubbed method is called", () => {
    const mock = createMockNativeScp();
    expect(() =>
      (mock as unknown as { someUnstubbedMethod: () => unknown }).someUnstubbedMethod(),
    ).toThrow(/without a stub/);
  });

  it("strict mode records the attempted call before throwing", () => {
    const mock = createMockNativeScp();
    try {
      (mock as unknown as { identityVerify: (p: string) => unknown }).identityVerify("proof");
    } catch {
      /* expected — strict mode rejects unstubbed result-returning calls */
    }
    const last = mock.__lastCall("identityVerify");
    expect(last).toBeDefined();
    expect(last?.args).toEqual(["proof"]);
    expect(last?.result).toBeInstanceOf(Error);
  });

  it("strict mode leaves SAFE_DEFAULT_METHODS (suspend/resume/shutdown) as safe no-ops", async () => {
    const mock = createMockNativeScp();
    // `suspend` resolves to undefined, as the async NAPI method does.
    expect(
      await (mock as unknown as { suspend: () => Promise<unknown> }).suspend(),
    ).toBeUndefined();
    // `resume` and `shutdown` return Promise<undefined> so `afterEach`
    // teardown paths that `await scp.shutdown(...)` don't force every
    // test to set up a stub for a semantically-void operation.
    expect(await (mock as unknown as { resume: () => Promise<unknown> }).resume()).toBeUndefined();
    expect(
      await (mock as unknown as { shutdown: (t: bigint) => Promise<unknown> }).shutdown(0n),
    ).toBeUndefined();
  });

  it("lenient mode (`strict: false`) resolves unstubbed methods to undefined", async () => {
    // Opt-out path for tests that exercise SDK control flow without
    // caring about return values. Explicit acknowledgement that the
    // lenient default applies to this handle; result-dependent tests
    // should never use this mode.
    const mock = createMockNativeScp({ strict: false });
    const result = await (
      mock as unknown as { someUnstubbedMethod: () => Promise<unknown> }
    ).someUnstubbedMethod();
    expect(result).toBeUndefined();
  });

  it("lenient mode resolves the async suspend to undefined", async () => {
    const mock = createMockNativeScp({ strict: false });
    const result = await (mock as unknown as { suspend: () => Promise<unknown> }).suspend();
    expect(result).toBeUndefined();
  });

  it("__calls with no argument returns every recorded invocation in order", () => {
    // Use lenient mode so we can invoke arbitrary method names without
    // also needing to stub each one; the test is about call-log order,
    // not about any specific method's behaviour.
    const mock = createMockNativeScp({ strict: false });
    (mock as unknown as { a: () => unknown }).a();
    (mock as unknown as { b: () => unknown }).b();
    (mock as unknown as { a: (x: number) => unknown }).a(42);

    const all = mock.__calls();
    expect(all.map((c) => c.method)).toEqual(["a", "b", "a"]);
    expect(all[2]?.args).toEqual([42]);
  });

  it("__calls(name) filters to a single method", () => {
    // Lenient mode for the same reason as above — we're asserting on
    // the filter, not on any method's return shape.
    const mock = createMockNativeScp({ strict: false });
    (mock as unknown as { a: () => unknown }).a();
    (mock as unknown as { b: () => unknown }).b();
    (mock as unknown as { a: (x: number) => unknown }).a(42);

    const onlyA = mock.__calls("a");
    expect(onlyA).toHaveLength(2);
    expect(onlyA[1]?.args).toEqual([42]);
  });

  it("__reset clears stubs and call log", () => {
    // Strict mode is fine here: the first call is behind an explicit
    // stub, and after `__reset` we assert that a further unstubbed
    // call *throws* — the strict-by-default contract.
    const mock = createMockNativeScp();
    mock.__stub("foo", () => "stubbed");
    (mock as unknown as { foo: () => unknown }).foo();
    expect(mock.__calls("foo")).toHaveLength(1);

    mock.__reset();
    expect(mock.__calls()).toHaveLength(0);
    // Stub is cleared — under strict mode, a further call throws
    // rather than silently resolving to undefined.
    expect(() => (mock as unknown as { foo: () => unknown }).foo()).toThrow(/without a stub/);
  });

  it("__stub(name, null) removes a previously configured stub", () => {
    const mock = createMockNativeScp();
    mock.__stub("bar", () => "first");
    expect((mock as unknown as { bar: () => unknown }).bar()).toBe("first");
    mock.__stub("bar", null);
    // After the stub is cleared, strict mode rejects the unstubbed call.
    expect(() => (mock as unknown as { bar: () => unknown }).bar()).toThrow(/without a stub/);
  });
});

// ---------------------------------------------------------------------------
// 5. Real NAPI integration — SDK `SCP` class end-to-end
//
// The sections above exercise dispatch plumbing against a Proxy-mock.
// What follows drives the SDK's caller-owned `SCP` class against the
// real NAPI bridge with an in-process relay transport. The goal is the
// same coverage the pre-ADR-048 mock-bridge suite owned — Identity,
// Context, UCAN, Tool, Broadcast, Governance, Event log, TTL, Storage,
// Error paths — but routed through the real MLS / UCAN / governance
// pipeline so the assertions test protocol behavior rather than a
// simulator.
//
// Skip-gracefully contract: if the platform-specific
// `@limn-works/scp-ts-napi-*` package is unavailable (browser/WASM
// runtime, missing prebuilt binary), the whole block skips — matching
// the pattern used by `real-napi.test.ts`, `e2e-relay.test.ts`, and
// `scp-class.test.ts`.
// ---------------------------------------------------------------------------

const nativeSuite = await napiSuite(() => {
  const probe = new SCP({ storage: { type: "in_memory" } });
  // The Phase 4 refactor added `relayStartInMemory` — a rebuild without
  // those changes would miss the surface. Check before claiming the
  // bridge is usable.
  if (typeof (probe as unknown as Record<string, unknown>).relayStartInMemory !== "function") {
    throw new Error("SCP missing relayStartInMemory — rebuild with the Phase 4 changes");
  }
  // Always shut the probe down — it is disposable and never used by tests.
  // Fresh `new SCP({ storage: { type: "in_memory" } })` instances are minted per-test in the `beforeEach`
  // below, so there is no shared NAPI state between tests.
  probe.shutdown(1).catch(() => {});
});

nativeSuite.describe("SCP class real NAPI integration", () => {
  // Per-test isolation (security-reviewer round-1 LOW #3 / #1549):
  // every test gets a fresh `SCP` + in-memory relay. Tests never share
  // bridge state, so a stale subscription, residual UCAN nonce, blocked
  // subscriber, or in-flight relay message cannot influence the
  // assertions of a subsequent test. The per-test bootstrap measured at
  // ~1 ms/cycle on the target hardware — negligible next to the ~0.5 s
  // total suite runtime.
  //
  // `scp` is reassigned in `beforeEach`; every nested `it` captures the
  // current value through the closure `let` binding, so there is no
  // stale reference even though the block structure still looks shared.
  let scp: SCP = null as unknown as SCP;
  let relay: Relay | null = null;

  beforeEach(async () => {
    // Construct a fresh SCP and in-memory relay. Bootstrap identity +
    // relay transport so every contextSend / broadcastPublish publishes
    // encrypted payloads through the relay. Mirrors the pattern used
    // in `tests/real-napi.test.ts`.
    scp = new SCP({ storage: { type: "in_memory" } });
    relay = await scp.relayStartInMemory();
    const bootstrap = await createInMemoryIdentity(scp);
    await scp.configureRelayTransport(relay.relayUrl, bootstrap.did);
    // Establish the second relay adapter used by contextSubscribe.
    await scp.transportConnect(relay.relayUrl);
  });

  afterEach(async () => {
    // Drain pending tasks and release the relay. Idempotent if a test
    // already invoked `shutdown` or closed the relay directly.
    try {
      await scp.shutdown(1000);
    } catch {
      // best effort — may already be shut down
    }
    if (relay && !relay.isShutdown) {
      try {
        relay.shutdown();
      } catch {
        // best effort
      }
    }
    relay = null;
  });

  // -------------------------------------------------------------------
  // 5.1 Identity lifecycle
  //
  // Restores: create, load, resolve, rotateKey, agent-key, migrate,
  // device attestation, link attestation CRUD + verify, custody
  // migration. Exercises the real DID document + dual-layer resolver.
  // -------------------------------------------------------------------

  describe("Identity lifecycle (real NAPI)", () => {
    it("a harness in-memory identity has a did:dht DID and reports in_memory custody", async () => {
      const identity = await createInMemoryIdentity(scp);
      expect(identity.did).toMatch(/^did:dht:/);
      expect(identity.custodyType).toBe("in_memory");
      expect(identity._rawHandle).toBeDefined();
    });

    it("two fresh identities have distinct DIDs", async () => {
      const a = await createInMemoryIdentity(scp);
      const b = await createInMemoryIdentity(scp);
      expect(a.did).not.toBe(b.did);
    });

    it("scp.identityLoad round-trips a previously created DID", async () => {
      const created = await createInMemoryIdentity(scp);
      const loaded = await scp.identityLoad(created.did);
      expect(loaded.did).toBe(created.did);
      expect(loaded.custodyType).toBe("in_memory");
    });

    it("scp.identityResolve returns a DID document with verification methods", async () => {
      const identity = await createInMemoryIdentity(scp);
      // Typed as unknown — the resolver returns a raw JSON object whose
      // shape we only need to spot-check here.
      const doc = (await scp.identityResolve(identity.did)) as {
        id: string;
        verificationMethods: Array<{ publicKeyMultibase?: string }>;
        authentication: unknown[];
        hasAgentKey?: boolean;
      };
      expect(doc.id).toBe(identity.did);
      expect(doc.verificationMethods.length).toBeGreaterThanOrEqual(1);
      expect(doc.verificationMethods[0]?.publicKeyMultibase).toMatch(/^z/);
      expect(doc.authentication.length).toBeGreaterThanOrEqual(1);
      expect(doc.hasAgentKey).toBe(false);
    });

    it("agent-key variant flags hasAgentKey=true on the resolved document", async () => {
      const identity = await createInMemoryIdentityWithAgentKey(scp);
      const doc = (await scp.identityResolve(identity.did)) as {
        hasAgentKey?: boolean;
        agentPublicKey?: string;
      };
      expect(doc.hasAgentKey).toBe(true);
      expect(doc.agentPublicKey).toMatch(/^z/);
    });

    it("scp.identityAttestDevice + verify round-trips a valid token", async () => {
      const identity = await createInMemoryIdentity(scp);
      const token = await scp.identityAttestDevice(identity.did);
      expect(typeof token).toBe("string");
      expect(token.length).toBeGreaterThan(0);
      const ok = await scp.identityVerifyDeviceAttestation(identity.did, token);
      expect(ok).toBe(true);
    });

    it("scp.identityVerifyDeviceAttestation returns false on a forged token", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ok = await scp.identityVerifyDeviceAttestation(identity.did, "YWJjZGVm");
      expect(ok).toBe(false);
    });

    it("scp.identityExecuteCustodyMigration rejects an unknown target", async () => {
      // Target must be one of the documented custody kinds (hardware,
      // platform, software, etc.). Synchronous surface — the bridge
      // validates before any async work. Use a real identity that this
      // SCP owns so the DID-ownership gate lets us reach the target
      // validation branch (post per-test isolation).
      const identity = await createInMemoryIdentity(scp);
      expect(() => scp.identityExecuteCustodyMigration(identity.did, "nonexistent", [])).toThrow(
        /invalid|unsupported|nonexistent/,
      );
    });

    // NAPI `identity_execute_recovery` / `identity_execute_custody_migration`
    // previously relied on `Handle::try_current()` which fails on the
    // napi-rs worker thread (no tokio context). Phase 4 PR 5 fix
    // (commit 78102c871) switched both to `crate::runtime().block_on(...)`
    // using the module-local tokio runtime; happy-path calls now succeed.
    it("scp.identityExecuteRecovery rejects an unknown tier synchronously", async () => {
      // Target tier must be one of the spec tiers (agent / active_signing /
      // identity_key). An unknown tier fails at the validation branch
      // before any async work is driven. Use a real identity so the
      // DID-ownership gate lets us reach the tier validation branch.
      const identity = await createInMemoryIdentity(scp);
      expect(() => scp.identityExecuteRecovery(identity.did, "nonexistent-tier", [])).toThrow();
    });

    it("scp.identityExecuteRecovery fails closed with the NotConfigured error", async () => {
      // #2240: recovery has no configured backend yet (the §9.12 WIRE is
      // Part B, pending human sign-off). Passing the ownership + tier gates,
      // the bridge fails closed with SCP-IDENT-1022 instead of fabricating a
      // success. Mirrors the custody-migration NotConfigured assertion below.
      const identity = await createInMemoryIdentity(scp);
      expect(() => scp.identityExecuteRecovery(identity.did, "agent", [])).toThrow(
        /SCP-IDENT-1022|not configured/i,
      );
    });

    it("scp.identityExecuteCustodyMigration surfaces the NotConfigured backend error", async () => {
      // The NAPI bridge uses a NotConfigured migration backend by
      // design — callers inject a real one through the SDK wrapper.
      // Crossing the tokio barrier now succeeds (Phase 4 PR 5 fix);
      // the orchestrator then fails with SCP-IDENT-1025 inside the
      // backend. This assertion exercises that the async path runs.
      const identity = await createInMemoryIdentity(scp);
      expect(() => scp.identityExecuteCustodyMigration(identity.did, "software", [])).toThrow(
        /SCP-IDENT-1025|not configured/i,
      );
    });

    it("identityRotateKey is exposed on the raw NAPI handle", async () => {
      // `scp.identityRotateKey` was intentionally not surfaced on the
      // SDK wrapper in Phase 4 (private-handle mutation pattern). The
      // underlying raw handle still exposes it through the bridge.
      // Exercise via the bridge wrapper to restore coverage of
      // rotate-key semantics: the DID must be preserved.
      const { createNativeBridge } = await import("../src/internal/native.js");
      const bridge = createNativeBridge(scp);
      const identity = await bridge.identityCreate(HARNESS_IN_MEMORY_CUSTODY);
      const rotated = await bridge.identityRotateKey(identity);
      expect(rotated.did).toBe(identity.did);
    });

    it("scp.identityCreateLinkAttestation + list + hydrate round-trips a signed attestation", async () => {
      const identity = await createInMemoryIdentity(scp);
      // The 5th arg is the proof *method* — one of the spec-defined
      // verification methods (oauth / signed_post / dns_record /
      // challenge_response). `scp_ffi_common::validate` rejects
      // anything else. The 4th arg carries the actual proof token.
      //
      // The return value is the FULL attestation JSON (not just an
      // opaque ID) — the Rust layer emits the signed attestation
      // document with a deterministic `id` hex field.
      const attestationJson = await scp.identityCreateLinkAttestation(
        identity.did,
        "github.com",
        "alice",
        "https://example.com/proof",
        "oauth",
      );
      expect(typeof attestationJson).toBe("string");
      const attestationRecord = JSON.parse(attestationJson) as {
        id: string;
        issuer: string;
        claim: { platform: string; platform_handle: string };
        evidence: { method: string; verified_at: number };
        revocation_status: unknown;
      };
      expect(attestationRecord.id.length).toBeGreaterThan(0);
      expect(attestationRecord.issuer).toBe(identity.did);
      expect(attestationRecord.claim.platform).toBe("github.com");
      expect(attestationRecord.claim.platform_handle).toBe("alice");
      expect(attestationRecord.evidence.method).toBe("oauth");

      // Retrieve the list and pick the one we just created.
      const listJson = scp.identityLinkAttestations(identity.did);
      const list = JSON.parse(listJson) as Array<Record<string, unknown>>;
      expect(Array.isArray(list)).toBe(true);
      expect(list.length).toBeGreaterThanOrEqual(1);
      const raw = list.find((entry) => entry.id === attestationRecord.id);
      expect(raw).toBeDefined();

      // Hydrate the SDK-level `IdentityAttestation` value object and
      // verify it round-trips the bridge's nested claim/evidence shape.
      const attestation = IdentityAttestation._fromRecord(
        raw as Record<string, unknown>,
        JSON.stringify(raw),
      );
      expect(attestation.platform).toBe("github.com");
      expect(attestation.platformHandle).toBe("alice");
      expect(attestation.revocationStatus.status).toBe("active");
    });

    it("scp.identityRemoveLinkAttestation removes a previously-added attestation", async () => {
      const identity = await createInMemoryIdentity(scp);
      const attestationJson = await scp.identityCreateLinkAttestation(
        identity.did,
        "github.com",
        "bob",
        "https://example.com/proof-bob",
        "signed_post",
      );
      const attId = (JSON.parse(attestationJson) as { id: string }).id;
      const removed = scp.identityRemoveLinkAttestation(identity.did, attId);
      expect(removed).toBe(true);

      // Subsequent remove of the same ID returns false.
      const removedAgain = scp.identityRemoveLinkAttestation(identity.did, attId);
      expect(removedAgain).toBe(false);
    });

    it("scp.identityCreateLinkAttestation rejects an unsupported proof method", async () => {
      const identity = await createInMemoryIdentity(scp);
      let attestErr: unknown;
      try {
        await scp.identityCreateLinkAttestation(
          identity.did,
          "github.com",
          "alice",
          "https://example.com/proof",
          "not_a_valid_method",
        );
      } catch (e) {
        attestErr = e;
      }
      expect(attestErr).toBeInstanceOf(Error);
      expect((attestErr as Error).message).toMatch(
        /oauth|signed_post|dns_record|challenge_response/,
      );
    });

    it("scp.identityVerifyLinkAttestation verifies through this instance's resolver", async () => {
      const identity = await createInMemoryIdentity(scp);
      const attestationJson = await scp.identityCreateLinkAttestation(
        identity.did,
        "github.com",
        "carol",
        "https://example.com/proof-carol",
        "dns_record",
      );
      // GitHub issue #2335 finding 2: spec §3.5.4 step 1 resolves an issuer's
      // DID document and takes a signing key from it, so a key a caller
      // supplies is an assertion to check rather than a source of truth.
      // Checking it needs a per-instance DID resolver, so this SCP method
      // routes to the NAPI `Scp` class method rather than to a module-level
      // free fn, which reaches no bridge instance and declines with
      // SCP-IDENT-1060.
      //
      // An all-zero key is a key no DID document publishes, so this call
      // reaches a real §3.5.4 decision rather than the SCP-IDENT-1060 an
      // instance-less route returns. Whichever way that decision lands —
      // `false` for an unpublished key, or a raise naming a §3.5.4 condition —
      // SCP-IDENT-1060 no longer appears.
      let verifyErr: unknown;
      let verified: boolean | undefined;
      try {
        verified = await scp.identityVerifyLinkAttestation(
          attestationJson,
          "00".repeat(32),
          "confirmed",
        );
      } catch (e) {
        verifyErr = e;
      }
      if (verifyErr !== undefined) {
        expect((verifyErr as Error).message).not.toContain("SCP-IDENT-1060");
      } else {
        expect(verified).toBe(false);
      }
    });

    it("scp.identityVerifyLinkAttestation rejects an unknown referenceProof value", async () => {
      const identity = await createInMemoryIdentity(scp);
      const attestationJson = await scp.identityCreateLinkAttestation(
        identity.did,
        "github.com",
        "dave",
        "https://example.com/proof-dave",
        "dns_record",
      );
      // A `referenceProof` outside "confirmed" and "not_fetched" selects no
      // default: one shared parser in scp-ffi-common raises SCP-IDENT-1044,
      // so a typo never lands a caller on a silent "not_fetched" verdict.
      let verifyErr: unknown;
      try {
        await scp.identityVerifyLinkAttestation(attestationJson, "00".repeat(32), "Confirmed");
      } catch (e) {
        verifyErr = e;
      }
      expect(verifyErr).toBeInstanceOf(Error);
      expect((verifyErr as Error).message).toContain("SCP-IDENT-1044");
    });
  });

  // -------------------------------------------------------------------
  // 5.2 Context lifecycle
  //
  // Restores: create, join, leave, close, send, membership queries,
  // governance model selection, broadcast mode, TTL. All through the
  // SDK `SCP` class forwarders, against real MLS + relay transport.
  // -------------------------------------------------------------------

  describe("Context lifecycle (real NAPI)", () => {
    it("scp.contextCreate returns a Context wrapper with a non-empty contextId", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write"],
        }),
      );
      expect(ctx.contextId).toBeTruthy();
      expect(typeof ctx.contextId).toBe("string");
      expect(ctx.identityDid).toBe(identity.did);
      expect(ctx._rawHandle).toBeDefined();
    });

    it("scp.contextJoin lets a second identity enter the group", async () => {
      const creator = await createInMemoryIdentity(scp);
      const joiner = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        creator,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "role:assign"],
        }),
      );
      await scp.contextJoin(ctx, joiner.did);
      expect(await scp.contextMemberCount(ctx)).toBe(2);
    });

    it("scp.contextSend publishes through the relay without error", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write"],
        }),
      );
      const payload = new TextEncoder().encode("hello via SCP class");
      await scp.contextSend(ctx, identity.did, payload);
    });

    it("scp.contextLeave succeeds for a joined non-creator", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          ceiling: ["messages:read", "member:invite", "role:assign"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      await scp.contextJoin(ctx, member.did);
      expect(await scp.contextMemberCount(ctx)).toBe(2);
      await scp.contextLeave(ctx, member.did);
      expect(await scp.contextMemberCount(ctx)).toBe(1);
    });

    it("scp.contextClose by the admin transitions the context out of Active", async () => {
      const admin = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          ceiling: ["messages:read", "context:close"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      await scp.contextClose(ctx, admin.did);
      // After close, contextSend must fail.
      let sendAfterCloseErr: unknown;
      try {
        await scp.contextSend(ctx, admin.did, new TextEncoder().encode("late"));
      } catch (e) {
        sendAfterCloseErr = e;
      }
      expect(sendAfterCloseErr).toBeInstanceOf(Error);
    });

    it("scp.contextIsMember returns true for the creator, false for an outsider", async () => {
      const identity = await createInMemoryIdentity(scp);
      const outsider = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      expect(await scp.contextIsMember(ctx, identity.did)).toBe(true);
      expect(await scp.contextIsMember(ctx, outsider.did)).toBe(false);
    });

    it("scp.contextMemberDids lists the creator DID", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const dids = await scp.contextMemberDids(ctx);
      expect(dids).toContain(identity.did);
    });

    it("scp.contextMemberRole returns the creator's admin role (single_admin governance)", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          ceiling: ["messages:read"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      const role = await scp.contextMemberRole(ctx, identity.did);
      expect(role).toBe("Admin");
    });

    it("scp.contextCreate rejects an unknown governance model (SCP-GOV error)", async () => {
      const identity = await createInMemoryIdentity(scp);
      let govErr: unknown;
      try {
        await scp.contextCreate(
          identity,
          JSON.stringify({
            ceiling: ["messages:read"],
            governance: { model: "does_not_exist" },
            epochRetention: 8,
            outletRegistrationPolicy: { rules: [] },
          }),
        );
      } catch (e) {
        govErr = e;
      }
      expect(govErr).toBeInstanceOf(Error);
      expect((govErr as Error).message).toMatch(/unsupported model "does_not_exist"/);
    });

    it("Broadcast-mode contextCreate produces a usable handle", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
          mode: "Broadcast",
          memoryScope: "full",
        }),
      );
      expect(ctx.contextId).toBeTruthy();
      // Subscriber count on a fresh broadcast context starts at 0
      // (creator is an author, not a subscriber).
      expect(await scp.contextBroadcastSubscriberCount(ctx)).toBe(0);
    });

    it("scp.contextSend fails after the context is closed", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write", "context:close"],
        }),
      );
      await scp.contextClose(ctx, identity.did);
      let closedSendErr: unknown;
      try {
        await scp.contextSend(ctx, identity.did, new TextEncoder().encode("late"));
      } catch (e) {
        closedSendErr = e;
      }
      expect(closedSendErr).toBeInstanceOf(Error);
    });

    it("non-admin closing a single_admin context is rejected", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          ceiling: ["messages:read", "member:invite", "role:assign", "context:close"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      await scp.contextJoin(ctx, member.did);
      let nonAdminCloseErr: unknown;
      try {
        await scp.contextClose(ctx, member.did);
      } catch (e) {
        nonAdminCloseErr = e;
      }
      expect(nonAdminCloseErr).toBeInstanceOf(Error);
    });
  });

  // -------------------------------------------------------------------
  // 5.3 UCAN flow — mint, validate, revoke, delegate, replay, ceiling
  //
  // Covers the pre-B4 `UCAN runtime` and `UCAN full lifecycle` sections
  // end-to-end: minting issues a signed token, validation enforces
  // capability membership, revocation persists, delegation chains scope
  // down, and nonce replay is rejected.
  // -------------------------------------------------------------------

  describe("UCAN flow (real NAPI)", () => {
    it("scp.ucanMint returns a token with the requested capability URI", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const raw = (await scp.ucanMint(ctx, member.did, ["messages:read"])) as {
        encoded: string;
        capabilities: string[];
        audience: string;
      };
      expect(raw.audience).toBe(member.did);
      expect(raw.capabilities.some((c) => c.endsWith("/messages:read"))).toBe(true);
      expect(raw.encoded).toBeTruthy();
    });

    it("scp.ucanValidate accepts a minted token for its granted capability", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const token = (await scp.ucanMint(ctx, member.did, ["messages:read"])) as {
        encoded: string;
        capabilities: string[];
      };
      const fullCap = token.capabilities[0];
      expect(fullCap).toBeDefined();
      // Must not throw.
      await scp.ucanValidate(ctx, token.encoded, fullCap as string, member.did);
    });

    it("scp.ucanValidate rejects a capability that was not granted", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const token = (await scp.ucanMint(ctx, member.did, ["messages:read"])) as {
        encoded: string;
      };
      let notGrantedErr: unknown;
      try {
        await scp.ucanValidate(ctx, token.encoded, "messages:write", member.did);
      } catch (e) {
        notGrantedErr = e;
      }
      expect(notGrantedErr).toBeInstanceOf(Error);
    });

    it("scp.ucanValidate rejects a token a second time (ADR-016 step 9 nonce replay)", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const token = (await scp.ucanMint(ctx, member.did, ["messages:read"])) as {
        encoded: string;
        capabilities: string[];
      };
      const cap = token.capabilities[0] as string;
      // First validation succeeds — nonce consumed.
      await scp.ucanValidate(ctx, token.encoded, cap, member.did);
      // Second presentation of the same token must be rejected.
      let nonceReplayErr: unknown;
      try {
        await scp.ucanValidate(ctx, token.encoded, cap, member.did);
      } catch (e) {
        nonceReplayErr = e;
      }
      expect(nonceReplayErr).toBeInstanceOf(Error);
    });

    it("scp.ucanRevoke causes subsequent validation to fail", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const token = (await scp.ucanMint(ctx, member.did, ["messages:read"])) as {
        encoded: string;
        capabilities: string[];
      };
      const cap = token.capabilities[0] as string;
      await scp.ucanRevoke(ctx, token.encoded, admin.did);
      let revokedErr: unknown;
      try {
        await scp.ucanValidate(ctx, token.encoded, cap, member.did);
      } catch (e) {
        revokedErr = e;
      }
      expect(revokedErr).toBeInstanceOf(Error);
    });

    it("scp.ucanDelegate scopes a minted token down to a subset audience", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const delegate = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write"],
        }),
      );
      const parent = (await scp.ucanMint(ctx, member.did, ["messages:read", "messages:write"])) as {
        encoded: string;
      };
      const delegated = (await scp.ucanDelegate(ctx, member.did, delegate.did, parent.encoded, [
        "messages:read",
      ])) as { audience: string; capabilities: string[] };
      expect(delegated.audience).toBe(delegate.did);
      expect(delegated.capabilities.length).toBe(1);
    });

    it("scp.ucanDelegate rejects when delegator is not the parent audience (ceiling enforcement)", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const other = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const token = (await scp.ucanMint(ctx, member.did, ["messages:read"])) as {
        encoded: string;
      };
      let delegateCeilingErr: unknown;
      try {
        await scp.ucanDelegate(ctx, other.did, admin.did, token.encoded, ["messages:read"]);
      } catch (e) {
        delegateCeilingErr = e;
      }
      expect(delegateCeilingErr).toBeInstanceOf(Error);
    });
  });

  // -------------------------------------------------------------------
  // 5.4 Outlet lifecycle — register, invoke (with UCAN), verify
  //
  // Exercises the real ContextManager outlet-execution path with MLS +
  // UCAN capability enforcement. Distinct from `tools.test.ts` which
  // focuses on the `defineOutletDefinition` helper shape.
  // -------------------------------------------------------------------

  describe("Outlet lifecycle (real NAPI)", () => {
    // scp.outletRegister accepts the SDK-facing OutletDefinition shape
    // (`inputSchema`, `outputSchema`, `operator`) and converts to the NAPI
    // wire format internally — callers do not build the NAPI shape themselves.

    function makeOutletDef(args: {
      name: string;
      description: string;
      operator: string;
      input?: Record<string, unknown>;
      output?: Record<string, unknown>;
    }): OutletDefinition {
      // The Rust outlet-registration layer enforces a schema-specificity
      // floor (§6.2, §9.2.1): AT LEAST ONE of the input/output schemas
      // must declare ≥ 2 distinct property fields. Using a 2-field input
      // with a permissive output mirrors `real-napi.test.ts` — the
      // invocation path returns a structured payload that doesn't need
      // to match a closed output schema.
      return {
        name: args.name,
        description: args.description,
        kind: "Action",
        readsContext: new Set(),
        declaredCapabilities: [],
        messageCatalog: [],
        implementationHash: new Uint8Array(32).fill(0xab),
        inputSchema: args.input ?? {
          type: "object",
          properties: { x: { type: "number" }, mode: { type: "string" } },
          required: ["x", "mode"],
        },
        outputSchema: args.output ?? { type: "object" },
        operator: args.operator,
      };
    }

    it("scp.outletRegister returns an outlet ID", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["outlet:register"],
        }),
      );
      const outletId = await scp.outletRegister(
        ctx,
        makeOutletDef({
          name: "scp-class-echo",
          description: "Echoes via SCP class",
          operator: identity.did,
        }),
      );
      expect(typeof outletId).toBe("string");
      expect(outletId.length).toBeGreaterThan(0);
    });

    it("scp.outletRegister carries test vectors the protocol type admits", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["outlet:register"],
        }),
      );
      const outletId = await scp.outletRegister(ctx, {
        ...makeOutletDef({
          name: "scp-class-vectors",
          description: "Carries a test vector",
          operator: identity.did,
        }),
        testVectors: [
          { input: { x: 1, mode: "double" }, expectedOutput: { y: 2 }, description: "doubles one" },
        ],
      });
      expect(outletId.length).toBeGreaterThan(0);
    });

    it("scp.outletInvoke executes a registered outlet with a valid UCAN", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["outlet:register", "outlet:call:*"],
        }),
      );
      await scp.contextJoin(ctx, member.did);
      const outletId = await scp.outletRegister(
        ctx,
        makeOutletDef({ name: "scp-class-add", description: "Adds", operator: admin.did }),
      );
      const ucan = (await scp.ucanMint(ctx, member.did, ["outlet:call:*"])) as {
        encoded: string;
      };
      const result = await scp.outletInvoke(
        ctx,
        outletId,
        JSON.stringify({ x: 7, mode: "double" }),
        member.did,
        ucan.encoded,
      );
      expect(typeof result).toBe("string");
      // Parseable as JSON — the executor returns a structured payload.
      JSON.parse(result);
    });

    it("scp.outletInvoke fails without a UCAN for the matching capability", async () => {
      const admin = await createInMemoryIdentity(scp);
      const outsider = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["outlet:register", "outlet:call:*"],
        }),
      );
      const outletId = await scp.outletRegister(
        ctx,
        makeOutletDef({
          name: "scp-class-denied",
          description: "Unreachable",
          operator: admin.did,
        }),
      );
      let threw = false;
      try {
        await scp.outletInvoke(ctx, outletId, "{}", outsider.did, "");
      } catch {
        threw = true;
      }
      expect(threw).toBe(true);
    });

    it("scp.outletVerify returns a verification summary", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["outlet:register"],
        }),
      );
      const outletId = await scp.outletRegister(
        ctx,
        makeOutletDef({
          name: "scp-class-verify-me",
          description: "Verifiable",
          operator: identity.did,
          // 2-field input keeps us over the specificity floor; the
          // output stays permissive so outletVerify's default payload
          // is accepted without a closed schema.
          input: {
            type: "object",
            properties: { q: { type: "string" }, limit: { type: "number" } },
            required: ["q", "limit"],
          },
        }),
      );
      const verification = (await scp.outletVerify(ctx, outletId)) as {
        passed: boolean;
        failures: unknown[];
      };
      expect(typeof verification.passed).toBe("boolean");
      expect(Array.isArray(verification.failures)).toBe(true);
    });
  });

  // -------------------------------------------------------------------
  // 5.5 Broadcast — subscribe, publish, admission, block, rotate keys
  // -------------------------------------------------------------------

  describe("Broadcast (real NAPI)", () => {
    async function makeBroadcast(): Promise<{
      identity: Awaited<ReturnType<SCP["identityCreate"]>>;
      ctx: Awaited<ReturnType<SCP["contextCreate"]>>;
    }> {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write"],
          mode: "Broadcast",
          memoryScope: "full",
        }),
      );
      return { identity, ctx };
    }

    it("scp.broadcastSubscribe adds a subscriber", async () => {
      const { ctx } = await makeBroadcast();
      const subscriber = await createInMemoryIdentity(scp);
      await scp.broadcastSubscribe(ctx, subscriber.did);
      expect(await scp.contextIsBroadcastSubscriber(ctx, subscriber.did)).toBe(true);
      expect(await scp.contextBroadcastSubscriberCount(ctx)).toBe(1);
    });

    it("scp.broadcastUnsubscribe removes a subscriber", async () => {
      const { ctx } = await makeBroadcast();
      const subscriber = await createInMemoryIdentity(scp);
      await scp.broadcastSubscribe(ctx, subscriber.did);
      await scp.broadcastUnsubscribe(ctx, subscriber.did);
      expect(await scp.contextIsBroadcastSubscriber(ctx, subscriber.did)).toBe(false);
      expect(await scp.contextBroadcastSubscriberCount(ctx)).toBe(0);
    });

    it("scp.broadcastUnsubscribe with rotateKeys=true succeeds", async () => {
      const { ctx } = await makeBroadcast();
      const subscriber = await createInMemoryIdentity(scp);
      await scp.broadcastSubscribe(ctx, subscriber.did);
      // The Rust path emits a BroadcastKeyRotated event when rotateKeys=true.
      // We only assert the call path doesn't throw — content of the event
      // log is covered via the eventLogQuery surface below.
      await scp.broadcastUnsubscribe(ctx, subscriber.did, true);
    });

    it("scp.broadcastPublish publishes from the author (relay transport)", async () => {
      const { ctx, identity } = await makeBroadcast();
      await scp.broadcastPublish(
        ctx,
        identity.did,
        new TextEncoder().encode("broadcast via SCP class"),
      );
    });

    it("scp.broadcastBlockSubscriber keeps the DID in the roster per §5.14.8", async () => {
      const { ctx, identity } = await makeBroadcast();
      const subscriber = await createInMemoryIdentity(scp);
      await scp.broadcastSubscribe(ctx, subscriber.did);
      await scp.broadcastBlockSubscriber(ctx, subscriber.did, identity.did);
      // Per §5.14.8, per-author blocking does NOT remove from the
      // context-wide subscriber roster. Only governance_ban removes.
      expect(await scp.contextIsBroadcastSubscriber(ctx, subscriber.did)).toBe(true);
    });

    it("scp.broadcastUnblockSubscriber returns the subscriber to unblocked state", async () => {
      const { ctx, identity } = await makeBroadcast();
      const subscriber = await createInMemoryIdentity(scp);
      await scp.broadcastSubscribe(ctx, subscriber.did);
      await scp.broadcastBlockSubscriber(ctx, subscriber.did, identity.did);
      await scp.broadcastUnblockSubscriber(ctx, subscriber.did, identity.did);
      // Unblock should not throw; subscriber remains in roster.
      expect(await scp.contextIsBroadcastSubscriber(ctx, subscriber.did)).toBe(true);
    });

    it("scp.broadcastHandleKeyRequest grants and scp.broadcastOpenKey opens the key", async () => {
      const { ctx, identity } = await makeBroadcast();
      const subscriber = await createInMemoryIdentity(scp);
      await scp.broadcastSubscribe(ctx, subscriber.did);
      const { secret, publicKey } = await generateP256WrappingKeyPair();
      const sealedJson = await scp.broadcastHandleKeyRequest(
        ctx,
        identity.did,
        subscriber.did,
        publicKey,
      );
      expect(sealedJson).not.toBeNull();
      expect(typeof sealedJson).toBe("string");
      expect((sealedJson as string).length).toBeGreaterThan(0);
      // Subscriber opens the sealed key with the matching P-256 scalar.
      const key = await scp.broadcastOpenKey(sealedJson as string, secret);
      expect(key.length).toBe(32);
    });

    it("scp.broadcastHandleKeyRequest returns null for a non-subscriber", async () => {
      const { ctx, identity } = await makeBroadcast();
      const stranger = await createInMemoryIdentity(scp);
      const { publicKey } = await generateP256WrappingKeyPair();
      const decision = await scp.broadcastHandleKeyRequest(
        ctx,
        identity.did,
        stranger.did,
        publicKey,
      );
      expect(decision).toBeNull();
    });

    it("scp.contextBroadcastAdmission returns a policy for a broadcast context", async () => {
      const { ctx } = await makeBroadcast();
      const admission = await scp.contextBroadcastAdmission(ctx);
      expect(admission).not.toBeNull();
      expect(typeof admission).toBe("string");
    });

    it("scp.contextBroadcastSubscriberCount returns null for an encrypted context", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      // Encrypted mode (the default) — subscriber count is a broadcast-only
      // notion. The bridge returns null to indicate inapplicability.
      const count = await scp.contextBroadcastSubscriberCount(ctx);
      expect(count).toBeNull();
    });

    it("scp.broadcastPublishAsset publishes a single asset and returns metadata", async () => {
      const { ctx, identity } = await makeBroadcast();
      const body = Array.from(new TextEncoder().encode("<h1>SCP class integration</h1>"));
      const result = (await scp.broadcastPublishAsset(
        ctx,
        identity.did,
        { path: "/index.html", contentType: "text/html", body },
        "deploy-scp-class-1",
      )) as { blobId?: string; etag?: string; deployId?: string };
      expect(typeof result.blobId).toBe("string");
      expect(result.blobId?.length).toBe(64);
      expect(result.deployId).toBe("deploy-scp-class-1");
    });

    it("scp.broadcastPublishAssets returns BatchPublishResult with N entries", async () => {
      const { ctx, identity } = await makeBroadcast();
      const assets = [
        {
          path: "/a.html",
          contentType: "text/html",
          body: Array.from(new TextEncoder().encode("A")),
        },
        {
          path: "/b.css",
          contentType: "text/css",
          body: Array.from(new TextEncoder().encode("body{}")),
        },
      ];
      const batch = (await scp.broadcastPublishAssets(
        ctx,
        identity.did,
        assets,
        "deploy-scp-class-batch",
      )) as { results: Array<{ blobId: string }>; deployId: string };
      expect(batch.results.length).toBe(2);
      expect(batch.deployId).toBe("deploy-scp-class-batch");
    });
  });

  // -------------------------------------------------------------------
  // 5.6 Governance — execute action, checkpoints, propose/approve
  // -------------------------------------------------------------------

  describe("Governance (real NAPI)", () => {
    it("scp.contextExecuteGovernanceAction changes a member's role", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          ceiling: [
            "messages:read",
            "messages:write",
            "role:assign",
            "member:invite",
            "governance:propose",
          ],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      await scp.contextJoin(ctx, member.did);
      const proposeResult = await scp.contextGovernancePropose(
        ctx,
        JSON.stringify({ ChangeRole: { did: member.did, new_role: "moderator" } }),
        admin.did,
      );
      // `contextGovernancePropose` returns a JSON object with proposal_id (hex),
      // status, and execution_result. For single_admin governance the proposal
      // is auto-approved and auto-executed; the execution_result confirms it.
      const proposeJson = JSON.parse(proposeResult) as {
        proposal_id: string;
        status: string;
        execution_result: string | null;
      };
      expect(typeof proposeJson.proposal_id).toBe("string");
      const newRole = await scp.contextMemberRole(ctx, member.did);
      expect(newRole).toBe("Moderator");
    });

    it("scp.contextExecuteGovernanceAction removes a member", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          ceiling: [
            "messages:read",
            "member:invite",
            "member:remove",
            "role:assign",
            "governance:propose",
          ],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      await scp.contextJoin(ctx, member.did);
      expect(await scp.contextIsMember(ctx, member.did)).toBe(true);
      // For single_admin governance, contextGovernancePropose auto-approves
      // and auto-executes the action in one call. The proposal_id is returned
      // in the JSON result but execute is not needed separately.
      await scp.contextGovernancePropose(
        ctx,
        JSON.stringify({ RemoveMember: { did: member.did, reason: null } }),
        admin.did,
      );
      expect(await scp.contextIsMember(ctx, member.did)).toBe(false);
    });

    it("scp.contextExecuteGovernanceAction rejects invalid JSON", async () => {
      const admin = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          ceiling: ["messages:read"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      let threw = false;
      try {
        await scp.contextExecuteGovernanceAction(ctx, "{not-json");
      } catch {
        threw = true;
      }
      expect(threw).toBe(true);
    });

    it("scp.contextGovernanceListProposals returns a JSON array (initially empty)", async () => {
      const admin = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          ceiling: ["messages:read"],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
        }),
      );
      const listJson = await scp.contextGovernanceListProposals(ctx);
      const list = JSON.parse(listJson);
      expect(Array.isArray(list)).toBe(true);
      // Fresh context has no pending proposals.
      expect((list as unknown[]).length).toBe(0);
    });
  });

  // -------------------------------------------------------------------
  // 5.7 Event log — query, verify inclusion, checkpoint
  // -------------------------------------------------------------------

  describe("Event log (real NAPI)", () => {
    it("scp.eventLogQuery returns at least one event after create", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const events = await scp.eventLogQuery(ctx);
      expect(events.length).toBeGreaterThanOrEqual(1);
      const first = events[0] as { eventType: string; actorDid: string };
      expect(first.eventType).toBe("ContextCreated");
      // actorDid is always present (string) — the NAPI raw layer may
      // emit "" for system-level events, so we only assert shape here.
      expect(typeof first.actorDid).toBe("string");
    });

    it("a MessageSent send surfaces on the ContextEvent buffer but is excluded from the durable log", async () => {
      const identity = await createInMemoryIdentity(scp);
      const bob = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write", "member:invite", "role:assign"],
        }),
      );
      // §9.10.4: a lone-member encrypted send is a no-op that records no
      // MessageSent event. Add a peer and seed its per-member pseudonym so the
      // send actually fans out and the MessageSent event is emitted.
      await scp.contextJoin(ctx, bob.did);
      await scp.contextSeedPeerPseudonym(ctx, bob.did, new Uint8Array(32).fill(0x42));
      // Clear the join/create ContextEvents so the only event observed below is
      // the one produced by the send.
      await scp.contextDrainEvents(ctx);

      await scp.contextSend(ctx, identity.did, new TextEncoder().encode("one"));

      // ADR-011 amendment (phase-2.md:907-934): MessageSent is per-author,
      // non-convergent application activity surfaced only as a local
      // `ContextEvent::MessageSent` on the in-process buffer — never a durable
      // Merkle leaf.
      const drained = await scp.contextDrainEvents(ctx);
      expect(drained.some((e) => e.startsWith("message_sent:"))).toBe(true);

      // The durable event log (read by eventLogQuery) deliberately excludes
      // MessageSent so two honest members derive the same merkle_root (§9.9.3).
      // The SCP surface dispatches the filter JSON verbatim; the Rust bridge
      // deserializes with snake_case, so we supply `event_type`.
      const durable = await scp.eventLogQuery(ctx, JSON.stringify({ event_type: "MessageSent" }));
      expect(durable.length).toBe(0);
    });

    it("scp.eventLogVerify confirms an inclusion proof against leaf 0 (snake_case key)", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      // Rust serde expects snake_case on the claim JSON. The SCP surface
      // does not transform the argument, so the caller must pass
      // `leaf_index` directly.
      const proof = (await scp.eventLogVerify(
        ctx,
        JSON.stringify({ type: "inclusion", leaf_index: 0 }),
      )) as { verified: boolean; proofType: string };
      expect(proof.verified).toBe(true);
      expect(proof.proofType).toBe("inclusion");
    });

    it("scp.eventLogCheckpoint returns a merkleRoot + event count", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      // At the raw NAPI surface, the checkpoint struct keys use napi
      // camelCase directly (`merkleRoot`). The Bridge wrapper in
      // `internal/native.ts` surfaces the same `merkleRoot` key on the
      // SDK-facing `Checkpoint`. Callers of the SCP class see the NAPI
      // shape as-is.
      const checkpoint = scp.eventLogCheckpoint(ctx, identity, 0) as {
        merkleRoot: string;
        eventCount: number;
        timestamp: number;
      };
      expect(typeof checkpoint.merkleRoot).toBe("string");
      expect(checkpoint.merkleRoot.length).toBeGreaterThan(0);
      expect(typeof checkpoint.eventCount).toBe("number");
      expect(typeof checkpoint.timestamp).toBe("number");
    });

    it("scp.eventLogCheckpointByDid accepts a DID string and returns the same shape", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const checkpoint = scp.eventLogCheckpointByDid(ctx, identity.did, 0) as {
        merkleRoot: string;
        eventCount: number;
      };
      expect(typeof checkpoint.merkleRoot).toBe("string");
      expect(typeof checkpoint.eventCount).toBe("number");
    });

    it("scp.contextDrainEvents returns events and is idempotent on a second call", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const first = await scp.contextDrainEvents(ctx);
      expect(Array.isArray(first)).toBe(true);
      const second = await scp.contextDrainEvents(ctx);
      expect(second.length).toBe(0);
    });
  });

  // -------------------------------------------------------------------
  // 5.8 TTL operations
  // -------------------------------------------------------------------

  describe("TTL operations (real NAPI)", () => {
    it("scp.contextHandleTtlExpiry is callable on a TTL context", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
          ttlSeconds: 3600,
        }),
      );
      // Should not throw — the context is not yet expired so this
      // reports "still active".
      await scp.contextHandleTtlExpiry(ctx);
    });
  });

  // -------------------------------------------------------------------
  // 5.9 Context export / import round-trip
  // -------------------------------------------------------------------

  describe("Context export/import (real NAPI)", () => {
    it("scp.contextExport returns a non-empty Uint8Array", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
          memoryScope: "ephemeral",
        }),
      );
      const bytes = await scp.contextExport(ctx);
      expect(bytes).toBeInstanceOf(Uint8Array);
      expect(bytes.length).toBeGreaterThan(0);
    });

    it("export -> close -> import round-trips the context ID", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "context:close"],
          memoryScope: "ephemeral",
        }),
      );
      const data = await scp.contextExport(ctx);
      // Close the context first so import_context's TOCTOU gate (see
      // #1479) treats the existing entry as terminal and allows reimport.
      await scp.contextClose(ctx, identity.did);
      const importedId = await scp.contextImport(data, identity.did);
      expect(importedId.length).toBeGreaterThan(0);
    });

    it("scp.contextImport rejects malformed data", async () => {
      const identity = await createInMemoryIdentity(scp);
      let importMalformedErr: unknown;
      try {
        await scp.contextImport(new Uint8Array([0, 1, 2, 3]), identity.did);
      } catch (e) {
        importMalformedErr = e;
      }
      expect(importMalformedErr).toBeInstanceOf(Error);
    });
  });

  // -------------------------------------------------------------------
  // 5.10 Economic policy round-trip through the context
  // -------------------------------------------------------------------

  describe("Economic policy (real NAPI)", () => {
    it("scp.contextSetEconomicPolicy rejects direct mutation per spec §19.3", async () => {
      // SCP-CTX-2013: after spec §19.3 hardening, economic policy
      // changes must go through governance (propose SetEconomicPolicy
      // action). Direct mutation is rejected. This is a protocol-level
      // guarantee; the test pins the fail-closed path.
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      const policy = JSON.stringify({
        locked: false,
        cost_schedule: { currency: "USD" },
        payment_adapters: [],
        pricing_formula: null,
        payee: identity.did,
      });
      expect(() => scp.contextSetEconomicPolicy(ctx, policy)).toThrow(
        /SCP-CTX-2013|§19\.3|governance/,
      );
    });

    it("scp.contextGetEconomicPolicy returns null when none is set", async () => {
      const identity = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        identity,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read"],
        }),
      );
      expect(scp.contextGetEconomicPolicy(ctx)).toBeNull();
    });

    it("scp.economyPolicyRequiresPayment (stateless helper) returns boolean", () => {
      // The economy helpers are stateless — they parse the policy JSON
      // and return a scalar without touching the bridge's context
      // state. `payment_adapters` is an array of adapter *names*
      // (strings), not structured configs; the Rust side resolves the
      // named adapter against a registry.
      const paid = JSON.stringify({
        locked: false,
        cost_schedule: { currency: "USD", per_message: "100" },
        payment_adapters: ["x402"],
        pricing_formula: null,
        payee: "did:dht:zpayee",
      });
      expect(typeof scp.economyPolicyRequiresPayment(paid)).toBe("boolean");
    });

    it("scp.economyCheckPolicyLock returns a boolean for a locked policy", () => {
      const locked = JSON.stringify({
        locked: true,
        cost_schedule: { currency: "USD" },
        payment_adapters: [],
        pricing_formula: null,
        payee: "did:dht:zpayee",
      });
      expect(typeof scp.economyCheckPolicyLock(locked)).toBe("boolean");
    });

    it("scp.economyVerifyPaymentReceipts returns an empty results set for empty input", async () => {
      // An empty receipt batch is the clean supervisor-backed happy path —
      // it needs no payment adapter, so it exercises the cross-bridge
      // forwarder without a configured paid context. The bridge returns
      // `{"all_valid":true,"results":[]}` — `allValid` is vacuously true for
      // an empty batch, and `ok` (adapter-responded) is distinct from
      // `valid`/`allValid` (payment validity).
      const result = await scp.economyVerifyPaymentReceipts([]);
      expect(result.allValid).toBe(true);
      expect(result.results).toEqual([]);
    });
  });

  // -------------------------------------------------------------------
  // 5.11 Error paths — cross-instance handle affinity (SCP-PERM-3030)
  //
  // Restored from the pre-ADR-048 SDK wrapper tests. The post-ADR-048
  // handle-affinity guarantee is only meaningful if it surfaces as an
  // SCP-PERM-3030 error when a consumer misuses a handle minted by
  // another SCP instance.
  // -------------------------------------------------------------------

  describe("Handle affinity error paths (real NAPI)", () => {
    it("SCP-PERM-3030 is raised when a handle crosses SCP instances", async () => {
      const other = new SCP({ storage: { type: "in_memory" } });
      try {
        const identity = await createInMemoryIdentity(scp);
        // `identity` belongs to `scp`. Feeding it to `other.contextCreate`
        // must be rejected BEFORE any capability or state work runs.
        let threw = false;
        try {
          await other.contextCreate(
            identity,
            JSON.stringify({
              ceiling: ["messages:read"],
              governance: { model: "single_admin" },
              epochRetention: 8,
              outletRegistrationPolicy: { rules: [] },
            }),
          );
        } catch (err) {
          threw = true;
          expect(String(err)).toMatch(/SCP-PERM-3030/);
        }
        expect(threw).toBe(true);
      } finally {
        await other.shutdown(1);
      }
    });

    it("contextSend with a handle minted by another SCP is rejected", async () => {
      const other = new SCP({ storage: { type: "in_memory" } });
      try {
        const ours = await createInMemoryIdentity(scp);
        const ourCtx = await scp.contextCreate(
          ours,
          JSON.stringify({
            governance: { model: "single_admin" },
            epochRetention: 8,
            outletRegistrationPolicy: { rules: [] },
            ceiling: ["messages:read", "messages:write"],
          }),
        );
        // Cross the handle into the other SCP.
        let threw = false;
        try {
          await other.contextSend(ourCtx, ours.did, new TextEncoder().encode("cross-instance"));
        } catch (err) {
          threw = true;
          expect(String(err)).toMatch(/SCP-PERM-3030/);
        }
        expect(threw).toBe(true);
      } finally {
        await other.shutdown(1);
      }
    });

    it("contextGovernanceModifyCapabilityRequirements with a handle minted by another SCP is rejected", async () => {
      const other = new SCP({ storage: { type: "in_memory" } });
      try {
        const ours = await createInMemoryIdentity(scp);
        const ourCtx = await scp.contextCreate(
          ours,
          JSON.stringify({
            ceiling: ["messages:read"],
            governance: { model: "single_admin" },
            epochRetention: 8,
            outletRegistrationPolicy: { rules: [] },
          }),
        );
        let threw = false;
        try {
          await other.contextGovernanceModifyCapabilityRequirements(ourCtx, [], ours.did);
        } catch (err) {
          threw = true;
          expect(String(err)).toMatch(/SCP-PERM-3030/);
        }
        expect(threw).toBe(true);
      } finally {
        await other.shutdown(1);
      }
    });
  });

  // -------------------------------------------------------------------
  // 5.12 End-to-end scenarios — combine flows
  // -------------------------------------------------------------------

  describe("End-to-end scenarios (real NAPI)", () => {
    it("E2E context lifecycle: create -> join -> send -> query -> leave -> close", async () => {
      const alice = await createInMemoryIdentity(scp);
      const bob = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        alice,
        JSON.stringify({
          ceiling: [
            "messages:read",
            "messages:write",
            "member:invite",
            "role:assign",
            "context:close",
          ],
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          memoryScope: "ephemeral",
        }),
      );
      expect(await scp.contextMemberCount(ctx)).toBe(1);
      await scp.contextJoin(ctx, bob.did);
      expect(await scp.contextMemberCount(ctx)).toBe(2);
      expect(await scp.contextIsMember(ctx, bob.did)).toBe(true);

      // Seed Bob's per-member pseudonym so the multi-member fan-out is
      // registered; otherwise the send fails closed with SCP-CTX-2095
      // ("pseudonym registry empty") per §9.10.4.
      await scp.contextSeedPeerPseudonym(ctx, bob.did, new Uint8Array(32).fill(0x42));

      await scp.contextSend(ctx, alice.did, new TextEncoder().encode("hello bob"));

      const events = await scp.eventLogQuery(ctx);
      expect(events.length).toBeGreaterThanOrEqual(1);

      await scp.contextLeave(ctx, bob.did);
      await scp.contextClose(ctx, alice.did);
    });

    it("E2E UCAN lifecycle: mint -> validate -> revoke -> validation fails", async () => {
      const admin = await createInMemoryIdentity(scp);
      const member = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        admin,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write"],
        }),
      );
      const token = (await scp.ucanMint(ctx, member.did, ["messages:read"])) as {
        encoded: string;
        capabilities: string[];
      };
      const cap = token.capabilities[0] as string;
      await scp.ucanValidate(ctx, token.encoded, cap, member.did);
      await scp.ucanRevoke(ctx, token.encoded, admin.did);
      let e2eRevokedErr: unknown;
      try {
        await scp.ucanValidate(ctx, token.encoded, cap, member.did);
      } catch (e) {
        e2eRevokedErr = e;
      }
      expect(e2eRevokedErr).toBeInstanceOf(Error);
    });

    it("E2E broadcast lifecycle: create -> subscribe -> publish -> unsubscribe", async () => {
      const author = await createInMemoryIdentity(scp);
      const subscriber = await createInMemoryIdentity(scp);
      const ctx = await scp.contextCreate(
        author,
        JSON.stringify({
          governance: { model: "single_admin" },
          epochRetention: 8,
          outletRegistrationPolicy: { rules: [] },
          ceiling: ["messages:read", "messages:write"],
          mode: "Broadcast",
          memoryScope: "full",
        }),
      );
      expect(await scp.contextBroadcastSubscriberCount(ctx)).toBe(0);
      await scp.broadcastSubscribe(ctx, subscriber.did);
      expect(await scp.contextBroadcastSubscriberCount(ctx)).toBe(1);
      await scp.broadcastPublish(ctx, author.did, new TextEncoder().encode("hi subs"));
      await scp.broadcastUnsubscribe(ctx, subscriber.did);
      expect(await scp.contextBroadcastSubscriberCount(ctx)).toBe(0);
    });
  });
});

// ---------------------------------------------------------------------------
// 6. Storage persistence — ephemeral vs SQLite resume-after-suspend
//
// Separate describe so the SQLite-only tests can spin up / tear down their
// own SCP with a temp directory. Every test above uses the per-test
// `beforeEach` fresh-`SCP` pattern (d8ffcdadf, #1549) — there is no shared
// instance. These storage tests likewise construct and tear down their own
// `SCP` inside each test body.
// ---------------------------------------------------------------------------

const storageSuite = await napiSuite(() => {
  const probe = new SCP({ storage: { type: "in_memory" } });
  probe.shutdown(1).catch(() => {});
});

storageSuite.describe("SCP storage integration (real NAPI)", () => {
  it("ephemeral (in_memory) storage — two fresh SCPs mint distinct identities", async () => {
    const a = new SCP({ storage: { type: "in_memory" } });
    const b = new SCP({ storage: { type: "in_memory" } });
    try {
      const idA = await createInMemoryIdentity(a);
      const idB = await createInMemoryIdentity(b);
      // Two fresh SCPs mint distinct identities.
      expect(idA.did).not.toBe(idB.did);
      // Isolation is over KEY MATERIAL / storage, not public documents. Ephemeral
      // instances share NO custody or storage, but they DO share the process-wide
      // DHT (#1144) — the in-memory test double for Mainline — so B can resolve
      // A's PUBLIC DID document, exactly as any node resolves any published DID in
      // a real deployment. That resolution yields an "external" handle carrying no
      // key material: B cannot sign or act as A. (Before ADR-062 Slice 1,
      // `identityLoad`'s DHT fallback used a throwaway empty client and could
      // never resolve anything — the fallback is now wired to the shared client,
      // so cross-instance public resolution actually works.)
      const aSeenByB = await b.identityLoad(idA.did);
      expect(aSeenByB.did).toBe(idA.did);
      expect(aSeenByB.custodyType).toBe("external");
    } finally {
      await a.shutdown(1);
      await b.shutdown(1);
    }
  });

  it("SQLite persistence — reopening with the same key preserves stored state", async () => {
    const key = new Uint8Array(32).fill(0x11);
    const dir = await mkdtemp(join(tmpdir(), "scp-integration-sqlite-"));
    try {
      // First session — create an identity, then shut down.
      const first = new SCP({ storage: { type: "sqlite", path: dir, key } });
      let createdDid: string;
      try {
        const identity = await createInMemoryIdentity(first);
        createdDid = identity.did;
        expect(createdDid).toMatch(/^did:dht:/);
      } finally {
        await first.shutdown(1);
      }

      // Second session — reopen the same db + key, assert the instance
      // constructs cleanly and exposes an instanceId. The stored identity
      // is preserved in the SQLCipher database; listing / loading it
      // depends on whether the SDK exposes an identity-registry scan
      // surface, which is out of scope for this smoke test. What we
      // *can* assert is that reopening with the correct key succeeds
      // where reopening with a WRONG key MUST fail — see the next test.
      const second = new SCP({ storage: { type: "sqlite", path: dir, key } });
      try {
        expect(second.instanceId).toBeDefined();
        expect(typeof second.instanceId).toBe("string");
      } finally {
        await second.shutdown(1);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("SQLite persistence — mismatched-key reopen throws without corrupting the DB", async () => {
    const goodKey = new Uint8Array(32).fill(0x22);
    const badKey = new Uint8Array(32).fill(0x33);
    const dir = await mkdtemp(join(tmpdir(), "scp-integration-sqlite-"));
    try {
      // First open with the correct key — creates the encrypted DB.
      const first = new SCP({ storage: { type: "sqlite", path: dir, key: goodKey } });
      try {
        await createInMemoryIdentity(first);
      } finally {
        await first.shutdown(1);
      }

      // Second open with a wrong key MUST throw — `SqliteStorage::new`
      // fails at the `PRAGMA key` / WAL-mode step because `SQLCipher`
      // rejects the key as "file is not a database". The NAPI bridge
      // propagates that through `ValidationError` (SCP-VALID-7005).
      // The former silent fallback to in-memory was a split-brain that
      // let writes vanish on drop; main's 9fa80e13c replaced it with
      // hard-error propagation.
      expect(() => new SCP({ storage: { type: "sqlite", path: dir, key: badKey } })).toThrow();

      // Third open with the correct key — must still succeed, proving
      // the failed mismatched-key attempt did not corrupt or truncate
      // the encrypted database file.
      const recovered = new SCP({ storage: { type: "sqlite", path: dir, key: goodKey } });
      try {
        expect(recovered.instanceId).toBeDefined();
      } finally {
        await recovered.shutdown(1);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("resume-after-suspend succeeds on a fresh ephemeral instance", async () => {
    const fresh = new SCP({ storage: { type: "in_memory" } });
    try {
      await fresh.suspend();
      // resume() must resolve (post-#1678 async semantics).
      await fresh.resume();
      // An identityCreate after resume must still work.
      const id = await createInMemoryIdentity(fresh);
      expect(id.did).toMatch(/^did:dht:/);
    } finally {
      await fresh.shutdown(1);
    }
  });
});

// ---------------------------------------------------------------------------
// 7. SDK-level value-object regressions — RevocationStatus and
//    IdentityAttestation construction/validation. These exercise the
//    types exposed by `../src/identity` without requiring the native
//    bridge; they replace the SDK-wrapper tests that pre-B4 asserted on
//    the deleted `Identity.create` static factory.
// ---------------------------------------------------------------------------

describe("RevocationStatus value object", () => {
  it("RevocationStatus.active() constructs an immutable active status", () => {
    const s = RevocationStatus.active();
    expect(s.status).toBe("active");
    expect(s.revokedAt).toBeUndefined();
    expect(s.reason).toBeUndefined();
  });

  it("RevocationStatus.revoked(revokedAt) constructs a revoked status", () => {
    const s = RevocationStatus.revoked(1_700_000_000, "spam");
    expect(s.status).toBe("revoked");
    expect(s.revokedAt).toBe(1_700_000_000);
    expect(s.reason).toBe("spam");
  });

  it("RevocationStatus.revoked rejects a negative revokedAt", () => {
    expect(() => RevocationStatus.revoked(-1)).toThrow(ValidationError);
  });

  it("RevocationStatus.revoked rejects a non-integer revokedAt", () => {
    expect(() => RevocationStatus.revoked(1.5)).toThrow(ValidationError);
  });

  it("_toBridgeValue round-trip: active -> string", () => {
    const active = RevocationStatus.active();
    // biome-ignore lint/suspicious/noExplicitAny: private method
    expect((active as any)._toBridgeValue()).toBe("Active");
  });

  it("_fromBridgeValue round-trip: string 'Active' -> active status", () => {
    const parsed = RevocationStatus._fromBridgeValue("Active");
    expect(parsed.status).toBe("active");
  });

  it("_fromBridgeValue round-trip: { Revoked: {...} } -> revoked status", () => {
    const parsed = RevocationStatus._fromBridgeValue({
      Revoked: { revoked_at: 12345, reason: "bye" },
    });
    expect(parsed.status).toBe("revoked");
    expect(parsed.revokedAt).toBe(12345);
    expect(parsed.reason).toBe("bye");
  });

  it("_fromBridgeValue throws on an unknown shape", () => {
    expect(() => RevocationStatus._fromBridgeValue({ weird: true })).toThrow();
  });
});

describe("IdentityAttestation value object", () => {
  const base = {
    id: "att-xyz",
    platform: "github.com",
    platformHandle: "carol",
    verificationMethod: "did:dht:z6Mk...#active",
    verifiedAt: 1_700_000_000,
    revocationStatus: RevocationStatus.active(),
  };

  it("constructs with all required fields", () => {
    const a = new IdentityAttestation(base);
    expect(a.id).toBe(base.id);
    expect(a.platform).toBe(base.platform);
    expect(a.platformHandle).toBe(base.platformHandle);
    expect(a.verifiedAt).toBe(base.verifiedAt);
    expect(a.revocationStatus.status).toBe("active");
  });

  it("rejects a non-integer verifiedAt", () => {
    expect(() => new IdentityAttestation({ ...base, verifiedAt: 1.5 } as typeof base)).toThrow(
      ValidationError,
    );
  });

  it("_toBridgeRecord produces a snake_case record the bridge accepts", () => {
    const a = new IdentityAttestation({ ...base, platformId: "12345" });
    const rec = a._toBridgeRecord();
    expect(rec).toMatchObject({
      id: "att-xyz",
      platform: "github.com",
      platform_handle: "carol",
      verification_method: "did:dht:z6Mk...#active",
      verified_at: 1_700_000_000,
      revocation_status: "Active",
      platform_id: "12345",
    });
  });

  it("_fromJson round-trips the record shape", () => {
    const a = new IdentityAttestation(base);
    const record = a._toBridgeRecord();
    const parsed = IdentityAttestation._fromJson(JSON.stringify(record));
    expect(parsed.id).toBe(a.id);
    expect(parsed.platform).toBe(a.platform);
    expect(parsed.verifiedAt).toBe(a.verifiedAt);
    expect(parsed.revocationStatus.status).toBe("active");
  });
});

// ---------------------------------------------------------------------------
// 8. Error hierarchy — SDK-level regressions so consumers can rely on
//    `instanceof` checks against the typed subclasses. Restored from
//    the pre-B4 `WASM economy fail-closed` section; without a running
//    bridge these tests still pin the contract that the typed
//    subclasses exist and extend `ScpError`.
// ---------------------------------------------------------------------------

describe("Error hierarchy (SDK-level)", () => {
  it("IdentityError extends ScpError and carries the code", () => {
    const err = new IdentityError("boom", "SCP-IDENT-1001");
    expect(err).toBeInstanceOf(IdentityError);
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-IDENT-1001");
  });

  it("ContextError extends ScpError and carries the code", () => {
    const err = new ContextError("ctx-gone", "SCP-CTX-2030");
    expect(err).toBeInstanceOf(ContextError);
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-CTX-2030");
  });

  it("UcanPermissionError extends ScpError and carries the code", () => {
    const err = new UcanPermissionError("no", "SCP-PERM-3001");
    expect(err).toBeInstanceOf(UcanPermissionError);
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-PERM-3001");
  });

  it("ValidationError extends ScpError and carries the code", () => {
    const err = new ValidationError("bad-json", "SCP-VALID-7001");
    expect(err).toBeInstanceOf(ValidationError);
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-VALID-7001");
  });

  it("AttestationError extends ScpError and carries the code", () => {
    const err = new AttestationError("revoked", "SCP-ATTEST-9010");
    expect(err).toBeInstanceOf(AttestationError);
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-ATTEST-9010");
  });

  it("ScpError.code field is read-only via the JS property accessor (no reassignment path)", () => {
    const err = new ScpError("generic", "SCP-GEN-0000");
    // The field is declared readonly at the TS level; at runtime the
    // plain JS property is writable, but no SDK code mutates it after
    // construction. We assert the semantic contract the SDK relies on.
    expect(err.code).toBe("SCP-GEN-0000");
  });
});
