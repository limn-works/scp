/**
 * The invocation caveats a UCAN mint or delegation signs into a token's `nb`
 * (spec 07 §7.3.8, "Caller-supplied caveats at mint").
 *
 * `SCP.ucanMint` signs an {@link InvocationCaveats} into a root token;
 * `SCP.ucanDelegate` folds one onto the parent's set as the child's overlay,
 * where each field it sets replaces the parent's value and must narrow it and
 * each field it leaves out inherits the parent's value. Every field crosses
 * the bridge unchanged; the Rust core checks the mint limits and refuses a
 * violation with `SCP-OUTLET-6114`.
 *
 * @module
 */

import { ValidationError } from "./errors";
import type { OutletKind } from "./types";

/** A sliding-window rate cap (spec 07 §7.3.8 `RateWindow`). */
export interface RateWindow {
  /** Maximum calls within the window. */
  readonly max: number;
  /** Sliding window length in seconds, in `[1, 86400]`. */
  readonly windowSecs: number;
}

/** The twelve invocation caveats of spec 07 §7.3.8; every field is optional. */
export interface InvocationCaveats {
  /** Per-invocation economic ceiling, in the smallest currency unit. */
  readonly amountMaxPerCall?: bigint;
  /** Cumulative economic ceiling across invocations. */
  readonly amountMaxCumulative?: bigint;
  /** Unix seconds before which the token is not valid. */
  readonly validFrom?: bigint;
  /** Unix seconds after which the token is not valid. */
  readonly validUntil?: bigint;
  /** 24-bit UTC-hour mask (bit 0 is 00:00 UTC). */
  readonly hoursOfDay?: number;
  /** 7-bit weekday mask (bit 0 is Sunday). */
  readonly daysOfWeek?: number;
  /** Absolute invocation cap. */
  readonly maxCalls?: bigint;
  /** Sliding-window rate cap. */
  readonly rateWindow?: RateWindow;
  /** The JSON text of a JSON Schema narrowing the parent's `inputSchema`. */
  readonly inputSchema?: string;
  /** Payment adapter identifiers the invocation may use. */
  readonly allowedAdapters?: readonly string[];
  /** Peer DIDs a cross-context invocation may target. */
  readonly allowedTargetDids?: readonly string[];
  /** The Query/Action amplification pin. */
  readonly originKind?: OutletKind;
}

const CAVEAT_FIELDS: ReadonlySet<string> = new Set([
  "amountMaxPerCall",
  "amountMaxCumulative",
  "validFrom",
  "validUntil",
  "hoursOfDay",
  "daysOfWeek",
  "maxCalls",
  "rateWindow",
  "inputSchema",
  "allowedAdapters",
  "allowedTargetDids",
  "originKind",
]);

const RATE_WINDOW_FIELDS: ReadonlySet<string> = new Set(["max", "windowSecs"]);

function refuseUnknown(keys: readonly string[], known: ReadonlySet<string>, what: string): void {
  for (const key of keys) {
    if (!known.has(key)) {
      throw new ValidationError(`unknown ${what} field: ${key}`, "SCP-VALID-7005");
    }
  }
}

/**
 * Refuses a `u32` field that is not an integer in `[0, 2^32)`, so the native
 * conversion never wraps or truncates it.
 */
function checkU32(value: unknown, field: string): void {
  if (
    value !== undefined &&
    !(Number.isInteger(value) && (value as number) >= 0 && (value as number) <= 0xffff_ffff)
  ) {
    throw new ValidationError(`${field} must be an integer in [0, 2^32)`, "SCP-VALID-7005");
  }
}

/**
 * Returns `caveats` as the object the native `ucanMint` / `ucanDelegate`
 * take, refusing with `SCP-VALID-7005` a field outside the twelve of §7.3.8,
 * a `rateWindow` field outside `max` and `windowSecs`, or a `number` field
 * that is not a `u32`. A field set to
 * `undefined` is left out; every other field passes unchanged.
 *
 * @internal
 */
export function caveatsToNative(caveats: InvocationCaveats | undefined): object | undefined {
  if (caveats === undefined) {
    return undefined;
  }
  refuseUnknown(Object.keys(caveats), CAVEAT_FIELDS, "invocation caveat");
  checkU32(caveats.hoursOfDay, "hoursOfDay");
  checkU32(caveats.daysOfWeek, "daysOfWeek");
  if (caveats.rateWindow !== undefined) {
    refuseUnknown(Object.keys(caveats.rateWindow), RATE_WINDOW_FIELDS, "rateWindow");
    checkU32(caveats.rateWindow.max, "rateWindow.max");
    checkU32(caveats.rateWindow.windowSecs, "rateWindow.windowSecs");
  }
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(caveats)) {
    if (value === undefined) {
      continue;
    }
    if (key === "rateWindow") {
      const window = value as RateWindow;
      out[key] = { max: window.max, windowSecs: window.windowSecs };
    } else if (Array.isArray(value)) {
      out[key] = [...value];
    } else {
      out[key] = value;
    }
  }
  return out;
}
