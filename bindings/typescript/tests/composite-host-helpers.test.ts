/**
 * The SDK's composite signing custody-host helpers (`compositePublicKey`,
 * `signWithCompositeSeed`, exported from the package root; spec 09 §9.5,
 * spec §17.8) against spec §25 Vector 158: the vector's 32-byte seed gives the
 * 2,689-byte public key whose SHA-256 the spec prints, and signs a 4,732-byte
 * signature field. A seed that is not 32 bytes or is all zero, a context
 * string §9.5 does not register, and the recovery context, which belongs to
 * SLH-DSA, are each the custody error `SCP-CRYPTO-4060`.
 *
 * Skips when the native addon is not installed.
 */

import { expect, test } from "bun:test";
import * as crypto from "node:crypto";

import { CryptoError, type ScpError } from "../src/errors";
import { compositePublicKey, signWithCompositeSeed } from "../src/index";
import { loadNativeAddon } from "../src/internal/native";
import {
  COMPOSITE_PUBLIC_KEY_LEN,
  COMPOSITE_SIGNATURE_LEN,
  COMPOSITE_VECTOR_PUBLIC_SHA256,
  COMPOSITE_VECTOR_SEED,
} from "./host-seed-keys";
import { napiSuite } from "./napi-guard";

const suite = await napiSuite(() => {
  if (typeof loadNativeAddon().signWithCompositeSeed !== "function") {
    throw new Error("native addon has no signWithCompositeSeed export");
  }
});

const unhex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));

/** The typed error `call` throws. */
function thrown(call: () => unknown): unknown {
  try {
    call();
  } catch (e: unknown) {
    return e;
  }
  return undefined;
}

const MESSAGE = new Uint8Array(Buffer.from("composite-host-helpers"));

suite.describe("composite signing host helpers", () => {
  const seed = unhex(COMPOSITE_VECTOR_SEED);

  test("Vector 158: the seed gives the published public key and signs a 4,732-byte field", () => {
    const publicKey = compositePublicKey(seed);
    expect(publicKey.length).toBe(COMPOSITE_PUBLIC_KEY_LEN);
    expect(crypto.createHash("sha256").update(publicKey).digest("hex")).toBe(
      COMPOSITE_VECTOR_PUBLIC_SHA256,
    );
    const field = signWithCompositeSeed(seed, MESSAGE, "SCP-ACTIVE-SIGNATURE-V1");
    expect(field.length).toBe(COMPOSITE_SIGNATURE_LEN);
    // The MLS content context is the empty string (spec 09 §9.5).
    expect(signWithCompositeSeed(seed, MESSAGE, "").length).toBe(COMPOSITE_SIGNATURE_LEN);
    // The caller's seed is the caller's to wipe.
    expect(Buffer.from(seed).toString("hex")).toBe(COMPOSITE_VECTOR_SEED);
  });

  test("a malformed seed, an unregistered context and the recovery context are SCP-CRYPTO-4060", () => {
    const calls: [string, () => unknown][] = [
      ...[0, 31, 33].flatMap((size): [string, () => unknown][] => [
        [`public key, ${size}-byte seed`, () => compositePublicKey(new Uint8Array(size))],
        [
          `sign, ${size}-byte seed`,
          () => signWithCompositeSeed(new Uint8Array(size), MESSAGE, "SCP-ACTIVE-SIGNATURE-V1"),
        ],
      ]),
      ["public key, all-zero seed", () => compositePublicKey(new Uint8Array(32))],
      [
        "sign, all-zero seed",
        () => signWithCompositeSeed(new Uint8Array(32), MESSAGE, "SCP-ACTIVE-SIGNATURE-V1"),
      ],
      [
        "unregistered context",
        () => signWithCompositeSeed(seed, MESSAGE, "SCP-NOT-A-REGISTERED-CONTEXT"),
      ],
      ["recovery context", () => signWithCompositeSeed(seed, MESSAGE, "SCP-RECOVERY-SIGNATURE-V1")],
    ];
    for (const [label, call] of calls) {
      const caught = thrown(call);
      expect({
        label,
        crypto: caught instanceof CryptoError,
        code: (caught as ScpError | undefined)?.code,
      }).toEqual({ label, crypto: true, code: "SCP-CRYPTO-4060" });
    }
  });
});
