/**
 * The SDK's MLKEM1024-P384 custody-host helpers (`mlkem1024p384PublicKey`,
 * `mlkem1024p384Decapsulate`, exported from the package root; ADR-073
 * decision 7) against spec §25 Vector 154: the vector's 32-byte seed gives
 * the 1,665-byte public key whose SHA-256 the spec prints, and decapsulates
 * the vector's `enc` to its shared secret. A wrong-length seed is rejected
 * with `SCP-VALID-7005`, and a wrong-length `enc` with `SCP-CRYPTO-4076`.
 *
 * Skips when the native addon is not installed.
 */

import { expect, test } from "bun:test";
import * as crypto from "node:crypto";

import { CryptoError, type ScpError, ValidationError } from "../src/errors";
import { mlkem1024p384Decapsulate, mlkem1024p384PublicKey } from "../src/index";
import { loadNativeAddon } from "../src/internal/native";
import {
  MLKEM_VECTOR_ENC,
  MLKEM_VECTOR_PUBLIC_SHA256,
  MLKEM_VECTOR_SEED,
  MLKEM_VECTOR_SHARED_SECRET,
} from "./mlkem1024p384-vector";
import { napiSuite } from "./napi-guard";

const suite = await napiSuite(() => {
  if (typeof loadNativeAddon().mlkem1024p384Decapsulate !== "function") {
    throw new Error("native addon has no mlkem1024p384Decapsulate export");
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

suite.describe("MLKEM1024-P384 host helpers", () => {
  const seed = unhex(MLKEM_VECTOR_SEED);
  const enc = unhex(MLKEM_VECTOR_ENC);

  test("Vector 154: the seed gives the published public key and decapsulates the published enc", () => {
    const publicKey = mlkem1024p384PublicKey(seed);
    expect(publicKey.length).toBe(1665);
    expect(crypto.createHash("sha256").update(publicKey).digest("hex")).toBe(
      MLKEM_VECTOR_PUBLIC_SHA256,
    );
    expect(Buffer.from(mlkem1024p384Decapsulate(seed, enc)).toString("hex")).toBe(
      MLKEM_VECTOR_SHARED_SECRET,
    );
    // The caller's seed is the caller's to wipe.
    expect(Buffer.from(seed).toString("hex")).toBe(MLKEM_VECTOR_SEED);
  });

  test("a wrong-length seed is SCP-VALID-7005 and a wrong-length enc is SCP-CRYPTO-4076", () => {
    const seedCalls = [0, 31, 33].flatMap((size) => [
      () => mlkem1024p384PublicKey(new Uint8Array(size)),
      () => mlkem1024p384Decapsulate(new Uint8Array(size), enc),
    ]);
    for (const call of seedCalls) {
      const caught = thrown(call);
      expect(caught).toBeInstanceOf(ValidationError);
      expect((caught as ScpError).code).toBe("SCP-VALID-7005");
    }
    const encCalls = [
      () => mlkem1024p384Decapsulate(seed, enc.subarray(0, 1664)),
      () => mlkem1024p384Decapsulate(seed, new Uint8Array(1666)),
    ];
    for (const call of encCalls) {
      const caught = thrown(call);
      expect(caught).toBeInstanceOf(CryptoError);
      expect((caught as ScpError).code).toBe("SCP-CRYPTO-4076");
    }
  });
});
