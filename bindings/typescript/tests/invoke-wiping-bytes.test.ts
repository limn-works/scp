/**
 * `invokeWipingBytes`, the one function every custody-host helper (the P-256
 * pseudonym points, the composite signing seed helpers and the
 * MLKEM1024-P384 seed helpers) routes its byte arguments through: it passes
 * `number[]` copies to the native function and wipes them, and the
 * `number[]` result, with `fill(0)` on return and on throw.
 *
 * Stubs the native function, so it always runs.
 */

import { describe, expect, test } from "bun:test";

import { invokeWipingBytes } from "../src/scp";

describe("invokeWipingBytes (stubbed native function)", () => {
  const seed = new Uint8Array(32).fill(0x11);
  const contextId = new Uint8Array(32).fill(0x22);

  test("passes number[] copies of the arguments, then wipes them and leaves the caller's seed intact", () => {
    let passed: number[][] = [];
    let valuesAtCall: number[][] = [];
    invokeWipingBytes(
      (...a) => {
        passed = a;
        valuesAtCall = a.map((r) => r.slice());
        return new Array<number>(32).fill(0x33);
      },
      [seed, contextId],
    );
    expect(valuesAtCall).toEqual([Array.from(seed), Array.from(contextId)]);
    expect(passed.length).toBe(2);
    for (const r of passed) {
      expect(r).toEqual(new Array<number>(32).fill(0));
    }
    expect(seed.every((b) => b === 0x11)).toBe(true);
  });

  test("copies a number[] result into the returned Uint8Array, then wipes the number[]", () => {
    const result = new Array<number>(32).fill(0x44);
    const out = invokeWipingBytes(() => result, [seed]);
    expect(out).toBeInstanceOf(Uint8Array);
    expect(Array.from(out)).toEqual(new Array<number>(32).fill(0x44));
    expect(result).toEqual(new Array<number>(32).fill(0));
  });

  test("wipes the argument copies when the native function throws", () => {
    let passed: number[][] = [];
    expect(() =>
      invokeWipingBytes(
        (...a) => {
          passed = a;
          throw new Error("boom");
        },
        [seed, contextId],
      ),
    ).toThrow();
    expect(passed.length).toBe(2);
    for (const r of passed) {
      expect(r).toEqual(new Array<number>(32).fill(0));
    }
  });
});
