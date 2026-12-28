/**
 * The test-harness custody signs key events through the addon's testing
 * export. PQ-013: napi exports, under its `testing` feature alone,
 * `testingKeyEventSeedGenerate`, `TestingKeyEventSeed` and
 * `testingSignKeyEvent`, through which `KeyEventHarnessCustody`
 * (`harness-custody.ts`) signs a key event with a seed held in Rust memory
 * (spec 17 §17.8; spec 09 §9.5, §9.5.1).
 *
 * - A composite key signs the whole preimage into the 4,732-byte signature
 *   field `BE16(len) ‖ signature ‖ zero fill`. Its ECDSA P-384 part verifies,
 *   through `node:crypto` and not the addon, over RFC 10073's
 *   `M' = Prefix ‖ Label ‖ u8(len(ctx)) ‖ ctx ‖ SHA-512(preimage)` under the
 *   P-384 point the key's public key ends with, and under no other context,
 *   preimage or key.
 * - A recovery key signs a 16,224-byte SLH-DSA-SHA2-192s signature under the
 *   recovery context alone; a composite key refuses the recovery context.
 * - An unknown kind and an unregistered context are `SCP-CRYPTO-4060`.
 *
 * Skips when the native addon is not installed.
 */

import { expect, test } from "bun:test";
import * as crypto from "node:crypto";

import { CryptoError, type ScpError } from "../src/errors";
import { loadNativeAddon } from "../src/internal/native";
import { KeyEventHarnessCustody } from "./harness-custody";
import { napiSuite } from "./napi-guard";

const suite = await napiSuite(() => {
  if (typeof loadNativeAddon().testingSignKeyEvent !== "function") {
    throw new Error("native addon has no testingSignKeyEvent: build it with the `testing` feature");
  }
});

const ROOT = "SCP-ROOT-SIGNATURE-V1";
const ACTIVE = "SCP-ACTIVE-SIGNATURE-V1";
const RECOVERY = "SCP-RECOVERY-SIGNATURE-V1";
const PREIMAGE = new TextEncoder().encode("a whole key-event preimage, spec 09 section 9.5.1");

const COMPOSITE_PUBLIC_KEY_LEN = 2689;
const MLDSA87_PUBLIC_KEY_LEN = 2592;
const MLDSA87_SIGNATURE_LEN = 4627;
const SIGNATURE_FIELD_LEN = 4732;
const MAX_SIGNATURE_LEN = 4730;
const RECOVERY_PUBLIC_KEY_LEN = 48;
const RECOVERY_SIGNATURE_LEN = 16224;
/** The length of one P-384 coordinate. */
const P384_COORDINATE_LEN = 48;

// RFC 10073 §2.2 Prefix and §6 Label of id-MLDSA87-ECDSA-P384-SHA512.
const PREFIX = Buffer.from("CompositeAlgorithmSignatures2025");
const LABEL = Buffer.from("COMPSIG-MLDSA87-ECDSA-P384-SHA512");

/** The RFC 10073 signature a 4,732-byte field holds, after checking its form. */
function signatureOf(field: Uint8Array): Uint8Array {
  expect(field.length).toBe(SIGNATURE_FIELD_LEN);
  const length = (field[0] ?? 0) * 256 + (field[1] ?? 0);
  expect(length).toBeGreaterThan(MLDSA87_SIGNATURE_LEN);
  expect(length).toBeLessThanOrEqual(MAX_SIGNATURE_LEN);
  expect(field.subarray(2 + length).every((b) => b === 0)).toBe(true);
  return field.subarray(2, 2 + length);
}

/** Whether the ECDSA P-384 part of `signature` verifies over `M'`. */
function p384Verifies(
  publicKey: Uint8Array,
  preimage: Uint8Array,
  context: string,
  signature: Uint8Array,
): boolean {
  // The uncompressed SEC1 point `04 ‖ x ‖ y` after the ML-DSA-87 key.
  const point = Buffer.from(publicKey.subarray(MLDSA87_PUBLIC_KEY_LEN));
  const key = crypto.createPublicKey({
    key: {
      kty: "EC",
      crv: "P-384",
      x: point.subarray(1, 1 + P384_COORDINATE_LEN).toString("base64url"),
      y: point.subarray(1 + P384_COORDINATE_LEN).toString("base64url"),
    },
    format: "jwk",
  });
  const ctx = Buffer.from(context);
  const mPrime = Buffer.concat([
    PREFIX,
    LABEL,
    Buffer.from([ctx.length]),
    ctx,
    crypto.createHash("sha512").update(preimage).digest(),
  ]);
  return crypto.verify(
    "sha384",
    mPrime,
    { key, dsaEncoding: "der" },
    signature.subarray(MLDSA87_SIGNATURE_LEN),
  );
}

/** The typed error `call` throws. */
function thrown(call: () => unknown): unknown {
  try {
    call();
  } catch (e: unknown) {
    return e;
  }
  return undefined;
}

function expectCustodyError(call: () => unknown): void {
  const err = thrown(call);
  expect(err).toBeInstanceOf(CryptoError);
  expect((err as ScpError).code).toBe("SCP-CRYPTO-4060");
}

suite.describe("key-event signing through the testing export", () => {
  test("a composite key-event signature verifies under its key and context only", () => {
    const custody = new KeyEventHarnessCustody();
    const keyId = custody.generate("composite");
    expect(custody.kind(keyId)).toBe("composite");
    const publicKey = custody.publicKey(keyId);
    expect(publicKey.length).toBe(COMPOSITE_PUBLIC_KEY_LEN);

    const signature = signatureOf(custody.signKeyEvent(keyId, PREIMAGE, ROOT));
    expect(p384Verifies(publicKey, PREIMAGE, ROOT, signature)).toBe(true);
    expect(p384Verifies(publicKey, PREIMAGE, ACTIVE, signature)).toBe(false);
    const altered = Uint8Array.from([...PREIMAGE, 0x21]);
    expect(p384Verifies(publicKey, altered, ROOT, signature)).toBe(false);

    const other = custody.publicKey(custody.generate("composite"));
    expect(Buffer.from(other).equals(Buffer.from(publicKey))).toBe(false);
    expect(p384Verifies(other, PREIMAGE, ROOT, signature)).toBe(false);
  });

  // SLH-DSA-SHA2-192s signing runs for seconds in the debug addon CI tests,
  // past bun's 5-second default.
  test("a recovery key signs under the recovery context alone", () => {
    const custody = new KeyEventHarnessCustody();
    const recovery = custody.generate("recovery");
    expect(custody.kind(recovery)).toBe("recovery");
    expect(custody.publicKey(recovery).length).toBe(RECOVERY_PUBLIC_KEY_LEN);
    expect(custody.signKeyEvent(recovery, PREIMAGE, RECOVERY).length).toBe(RECOVERY_SIGNATURE_LEN);
    expectCustodyError(() => custody.signKeyEvent(recovery, PREIMAGE, ROOT));

    const composite = custody.generate("composite");
    expectCustodyError(() => custody.signKeyEvent(composite, PREIMAGE, RECOVERY));
  }, 60_000);

  test("an unknown kind or an unregistered context is SCP-CRYPTO-4060", () => {
    const custody = new KeyEventHarnessCustody();
    expectCustodyError(() => custody.generate("p256"));
    const keyId = custody.generate("composite");
    expectCustodyError(() => custody.signKeyEvent(keyId, PREIMAGE, "SCP-NOT-A-CONTEXT"));
  });
});
