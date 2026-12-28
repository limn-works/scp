/**
 * `SCP.ucanMint` and `SCP.ucanDelegate` hand the caller's invocation caveats
 * to the native bridge unchanged, and refuse a field outside the twelve of
 * spec 07 §7.3.8 before the bridge is called ("Caller-supplied caveats at
 * mint").
 */

import { describe, expect, it } from "bun:test";
import { ValidationError } from "../src/errors";
import type { InvocationCaveats, RateWindow } from "../src/ucan";
import { mockContext, mountMockScp } from "./mock-bridge";

const EVERY_FIELD: InvocationCaveats = {
  amountMaxPerCall: 100n,
  amountMaxCumulative: 18446744073709551615n,
  validFrom: 1000n,
  validUntil: 4000000000n,
  hoursOfDay: 0x00ffffff,
  daysOfWeek: 0x7f,
  maxCalls: 50n,
  rateWindow: { max: 10, windowSecs: 60 },
  inputSchema: '{"type":"object"}',
  allowedAdapters: ["x402"],
  allowedTargetDids: ["did:dht:z6MkTarget"],
  originKind: "Action",
};

async function refusal(call: () => Promise<unknown>): Promise<ValidationError> {
  let thrown: unknown;
  try {
    await call();
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(ValidationError);
  return thrown as ValidationError;
}

describe("UCAN invocation caveats", () => {
  it("ucanMint hands every caveat field to the bridge unchanged", async () => {
    const { scp, native } = mountMockScp();
    let seen: unknown[] = [];
    native.__stub("ucanMint", (...args: unknown[]) => {
      seen = args;
      return Promise.resolve({ encoded: "t" });
    });
    await scp.ucanMint(
      mockContext(scp),
      "did:key:z6MkMember",
      ["outlet_call:*"],
      undefined,
      EVERY_FIELD,
    );
    expect(seen[4]).toEqual(EVERY_FIELD);
  });

  it("ucanDelegate hands the overlay to the bridge unchanged", async () => {
    const { scp, native } = mountMockScp();
    let seen: unknown[] = [];
    native.__stub("ucanDelegate", (...args: unknown[]) => {
      seen = args;
      return Promise.resolve({ encoded: "t" });
    });
    await scp.ucanDelegate(
      mockContext(scp),
      "did:key:z6MkFrom",
      "did:key:z6MkTo",
      "parent",
      ["c"],
      {
        maxCalls: 4n,
      },
    );
    expect(seen[5]).toEqual({ maxCalls: 4n });
  });

  it("refuses an unknown caveat field before the bridge is called", async () => {
    const { scp, native } = mountMockScp();
    let called = false;
    native.__stub("ucanMint", () => {
      called = true;
      return Promise.resolve({ encoded: "t" });
    });
    const err = await refusal(() =>
      scp.ucanMint(mockContext(scp), "did:key:z6MkMember", ["outlet_call:*"], undefined, {
        maxSpend: 1n,
      } as unknown as InvocationCaveats),
    );
    expect(err.code).toBe("SCP-VALID-7005");
    expect(err.message).toContain("maxSpend");
    const window = await refusal(() =>
      scp.ucanMint(mockContext(scp), "did:key:z6MkMember", ["outlet_call:*"], undefined, {
        rateWindow: {
          max: 1,
          windowSecs: 60,
          burst: 2,
        } as unknown as RateWindow,
      }),
    );
    expect(window.code).toBe("SCP-VALID-7005");
    expect(called).toBe(false);
  });

  it("refuses a mask that is not a u32 instead of letting the bridge coerce it", async () => {
    const { scp, native } = mountMockScp();
    native.__stub("ucanMint", () => Promise.resolve({ encoded: "t" }));
    for (const hoursOfDay of [-1, 0.5, 2 ** 32]) {
      const err = await refusal(() =>
        scp.ucanMint(mockContext(scp), "did:key:z6MkMember", ["outlet_call:*"], undefined, {
          hoursOfDay,
        }),
      );
      expect(err.code).toBe("SCP-VALID-7005");
    }
  });
});
