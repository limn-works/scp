/**
 * The napi callback-custody adapter (§9.10.4), driven through the SDK's
 * production custody record (`toNativeCustodyProvider`) and the napi
 * `TestingCallbackCustody` hook, whose derivations return the 32-byte routing
 * id the bridge computes from the host's point.
 *
 * The forwarding test fails if `derive_pseudonym` or
 * `derive_rotatable_pseudonym` in `crates/scp-ffi/napi/src/custody.rs`, or
 * `derivePseudonym` or `deriveRotatablePseudonym` in
 * `src/internal/custody-adapter.ts`, hands the host anything but the caller's
 * context bytes and epoch, routes v2 to the v1 callback, or computes any
 * routing id but §25.19 Vector 30's from the host's point.
 *
 * The derivation-failure tests fail if the bridge accepts host bytes that are
 * not a compressed P-256 point (`SCP-IDENT-1055`) or reports a host
 * key-not-found as anything but `SCP-CRYPTO-4006`.
 *
 * The host-failure tests fail if `hostCall` in
 * `src/internal/custody-adapter.ts` stops turning a host failure into a typed
 * rejection: a host throw (including a thrown value with no readable
 * message), a Promise return and a wrongly typed return must each reject the
 * SDK call with a typed error (key-not-found `SCP-CRYPTO-4006` for a host
 * error carrying that code, the custody error `SCP-CRYPTO-4060` otherwise)
 * and never reach the process as an uncaught exception or an unhandled
 * rejection.
 *
 * The secret-wipe test fails if `dhAgree` in
 * `src/internal/custody-adapter.ts` stops zero-filling the adapter's copy of
 * the host secret once napi-rs has read it, wipes it before the bridge reads
 * it (the bridge would then return zeros), or writes to the host's buffer.
 */

import { expect, test } from "bun:test";
import * as crypto from "node:crypto";

import { CryptoError, IdentityError, KeyNotFoundError, mapBridgeError } from "../src/errors";
import { toNativeCustodyProvider } from "../src/internal/custody-adapter";
import { loadNativeAddon } from "../src/internal/native";
import type {
  CustodyKeyRole,
  CustodyKeyType,
  CustodyPublicKey,
  KeyCustodyProvider,
} from "../src/scp";
import {
  mlkem1024p384Decapsulate,
  mlkem1024p384PublicKey,
  p256SoftwarePseudonymPoint,
} from "../src/scp";
import { ECDH_VECTOR_PUBLIC_I, ECDH_VECTOR_SCALAR_I, HpkeP256Keys } from "./hpke-p256-keys";
import {
  MLKEM_VECTOR_ENC,
  MLKEM_VECTOR_SEED,
  MLKEM_VECTOR_SHARED_SECRET,
} from "./mlkem1024p384-vector";
import { napiSuite } from "./napi-guard";

interface TestingCustody {
  generateKeypair(): Promise<string>;
  /** Generates an operational key, as `KeyCustody::generate_keypair` does. */
  generateOperationalKeypair(keyType: CustodyKeyType): Promise<string>;
  /** Returns the 32-byte routing id of the host's v1 point. */
  derivePseudonym(identityKeyId: string, contextId: string): Promise<Buffer>;
  /** Returns the 32-byte routing id of the host's v2 point. */
  deriveRotatablePseudonym(
    identityKeyId: string,
    contextId: string,
    epoch: bigint,
  ): Promise<Buffer>;
  sign(keyId: string, data: Buffer): Promise<Buffer>;
  /**
   * A new adapter around `provider` over this adapter's custody records; its
   * first use of a recorded key asks `provider.getPublicKey`.
   */
  reopen(provider: unknown): TestingCustody;
  /** Returns the 32-byte shared secret the bridge read from the host. */
  dhAgree(keyId: string, peerPublic: Buffer): Promise<Buffer>;
  /** Returns the 32-byte KEM shared secret the bridge read from the host. */
  decapsulate(keyId: string, enc: Buffer): Promise<Buffer>;
  destroyKey(keyId: string): Promise<void>;
}

type TestingCustodyCtor = new (
  provider: ReturnType<typeof toNativeCustodyProvider>,
) => TestingCustody;

const suite = await napiSuite(() => {
  const native: Record<string, unknown> = loadNativeAddon();
  if (typeof native.TestingCallbackCustody !== "function") {
    throw new Error(
      "native addon has no TestingCallbackCustody: build it with the `testing` feature",
    );
  }
  return native.TestingCallbackCustody as TestingCustodyCtor;
});

/** The addon's `TestingCallbackCustody`; only the suite below calls this. */
function testingCustodyCtor(): TestingCustodyCtor {
  if (suite.addon === undefined) {
    throw new Error(`no TestingCallbackCustody: ${suite.skipReason}`);
  }
  return suite.addon;
}

/** A host fault the keychain injects into signing or derivation. */
type Fault = "signThrows" | "sign4001" | "legacy32";

/**
 * A host keychain of Ed25519 identity seeds, real HPKE P-256 keys and
 * MLKEM1024-P384 seeds it runs through the SDK helpers; it stores no
 * pseudonym.
 */
class StoreKeychain implements KeyCustodyProvider {
  seeds = new Map<string, Uint8Array>();
  hpke = new HpkeP256Keys();
  /** MLKEM1024-P384 key id -> its 32-byte seed (spec §17.8). */
  kem = new Map<string, Uint8Array>();
  /** How many times the bridge called `decapsulate`. */
  decapsulateCalls = 0;
  /** Key id -> the role `generateKeypair` minted it in. */
  roles = new Map<string, CustodyKeyRole>();
  next = 1;
  /** How many times the bridge called `dhAgree`. */
  dhAgreeCalls = 0;

  constructor(readonly fault?: Fault) {}

  generateKeypair(keyType: CustodyKeyType, role: CustodyKeyRole): string {
    if (keyType !== "ed25519" && keyType !== "hpke-p256" && keyType !== "hpke-mlkem1024-p384") {
      throw new Error(`this keychain holds no ${keyType} keys`);
    }
    const kid = String(this.next++);
    if (keyType === "hpke-p256") this.hpke.generate(kid);
    else if (keyType === "hpke-mlkem1024-p384") {
      this.kem.set(kid, new Uint8Array(crypto.randomBytes(32)));
    } else this.seeds.set(kid, new Uint8Array(crypto.randomBytes(32)));
    this.roles.set(kid, role);
    return kid;
  }

  #seed(keyId: string): Uint8Array {
    const seed = this.seeds.get(keyId);
    // The contract's key-not-found signal (`KeyCustodyProvider` in `src/scp.ts`).
    if (seed === undefined) throw new CryptoError(`key not found: ${keyId}`, "SCP-CRYPTO-4006");
    return seed;
  }

  #privateKey(keyId: string): crypto.KeyObject {
    const der = Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      Buffer.from(this.#seed(keyId)),
    ]);
    return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  }

  sign(keyId: string, message: Uint8Array): Uint8Array {
    if (this.fault === "signThrows") throw new Error("keystore offline");
    if (this.fault === "sign4001") throw new CryptoError("hsm offline", "SCP-CRYPTO-4001");
    return new Uint8Array(crypto.sign(null, Buffer.from(message), this.#privateKey(keyId)));
  }

  getPublicKey(keyId: string): CustodyPublicKey {
    const kemSeed = this.kem.get(keyId);
    if (kemSeed !== undefined) {
      return {
        keyType: "hpke-mlkem1024-p384",
        publicKey: mlkem1024p384PublicKey(kemSeed),
        role: roleOf(this.roles, keyId),
      };
    }
    if (this.hpke.has(keyId)) {
      return {
        keyType: "hpke-p256",
        publicKey: this.hpke.publicKey(keyId),
        role: roleOf(this.roles, keyId),
      };
    }
    const spki = crypto
      .createPublicKey(this.#privateKey(keyId))
      .export({ format: "der", type: "spki" });
    return {
      keyType: "ed25519",
      publicKey: new Uint8Array(spki.subarray(spki.length - 32)),
      role: roleOf(this.roles, keyId),
    };
  }

  destroyKey(keyId: string): void {
    this.seeds.delete(keyId);
    this.hpke.delete(keyId);
    this.kem.get(keyId)?.fill(0);
    this.kem.delete(keyId);
    this.roles.delete(keyId);
  }

  dhAgree(keyId: string, peerPublic: Uint8Array): Uint8Array {
    this.dhAgreeCalls++;
    if (this.hpke.has(keyId)) return this.hpke.agree(keyId, peerPublic);
    // An Ed25519 seed cannot agree; an unknown id is the contract's key-not-found.
    this.#seed(keyId);
    throw new Error(`key ${keyId} is ed25519; it cannot agree`);
  }

  decapsulate(keyId: string, enc: Uint8Array): Uint8Array {
    this.decapsulateCalls++;
    const seed = this.kem.get(keyId);
    if (seed !== undefined) return mlkem1024p384Decapsulate(seed, enc);
    this.#seed(keyId);
    throw new Error(`key ${keyId} is not an MLKEM1024-P384 key`);
  }

  derivePseudonym(keyId: string, contextId: Uint8Array): Uint8Array {
    // The SDK's software helper derives the point; the host stores nothing.
    const point = p256SoftwarePseudonymPoint(this.#seed(keyId), contextId);
    // A host still on the retired 32-byte Ed25519 pseudonym shape.
    return this.fault === "legacy32" ? point.subarray(1) : point;
  }

  deriveRotatablePseudonym(): Uint8Array {
    throw new Error("unused");
  }

  custodyType(_keyId: string): string {
    return "software";
  }
}

/** The role `roles` recorded for `keyId`; key-not-found when none was. */
function roleOf(roles: Map<string, CustodyKeyRole>, keyId: string): CustodyKeyRole {
  const role = roles.get(keyId);
  if (role === undefined) throw new KeyNotFoundError(`no role recorded for ${keyId}`);
  return role;
}

/**
 * A host keychain of ECDSA P-256 signing keys that answers in DER. Node signs
 * only over a message, never over a digest, so the test registers the
 * preimage of every digest it hands the bridge, and `sign` signs that
 * preimage with SHA-256: the signature covers exactly the digest the bridge
 * passed.
 */
class P256Keychain implements KeyCustodyProvider {
  keys = new Map<string, crypto.KeyObject>();
  hpke = new HpkeP256Keys();
  roles = new Map<string, CustodyKeyRole>();
  /** Hex SHA-256 digest -> the message it hashes. */
  preimages = new Map<string, Buffer>();
  next = 1;
  /** How many times the bridge called `dhAgree`. */
  dhAgreeCalls = 0;

  generateKeypair(keyType: CustodyKeyType, role: CustodyKeyRole): string {
    if (keyType !== "p256" && keyType !== "hpke-p256") {
      throw new Error(`this keychain holds p256 and hpke-p256 keys, not ${keyType}`);
    }
    const kid = String(this.next++);
    if (keyType === "hpke-p256") this.hpke.generate(kid);
    else {
      this.keys.set(kid, crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey);
    }
    this.roles.set(kid, role);
    return kid;
  }

  #key(keyId: string): crypto.KeyObject {
    const key = this.keys.get(keyId);
    if (key === undefined) throw new KeyNotFoundError(`unknown key id: ${keyId}`);
    return key;
  }

  /** Returns the SHA-256 digest of `message` and records its preimage. */
  digestOf(message: Buffer): Buffer {
    const digest = crypto.createHash("sha256").update(message).digest();
    this.preimages.set(digest.toString("hex"), message);
    return digest;
  }

  sign(keyId: string, digest: Uint8Array): Uint8Array {
    const message = this.preimages.get(Buffer.from(digest).toString("hex"));
    if (message === undefined) throw new Error("the bridge passed a digest the test never made");
    return new Uint8Array(
      crypto.sign("sha256", message, { key: this.#key(keyId), dsaEncoding: "der" }),
    );
  }

  getPublicKey(keyId: string): CustodyPublicKey {
    if (this.hpke.has(keyId)) {
      return {
        keyType: "hpke-p256",
        publicKey: this.hpke.publicKey(keyId),
        role: roleOf(this.roles, keyId),
      };
    }
    const jwk = crypto.createPublicKey(this.#key(keyId)).export({ format: "jwk" }) as {
      x: string;
      y: string;
    };
    const x = Buffer.from(jwk.x, "base64url");
    const y = Buffer.from(jwk.y, "base64url");
    // The 33-byte compressed SEC1 point: 0x02 or 0x03 by the parity of y.
    const prefix = 0x02 | ((y[y.length - 1] ?? 0) & 1);
    return {
      keyType: "p256",
      publicKey: new Uint8Array(Buffer.concat([Buffer.from([prefix]), x])),
      role: roleOf(this.roles, keyId),
    };
  }

  destroyKey(keyId: string): void {
    this.keys.delete(keyId);
    this.hpke.delete(keyId);
    this.roles.delete(keyId);
  }

  dhAgree(keyId: string, peerPublic: Uint8Array): Uint8Array {
    this.dhAgreeCalls++;
    if (this.hpke.has(keyId)) return this.hpke.agree(keyId, peerPublic);
    this.#key(keyId);
    throw new Error(`key ${keyId} is a p256 signing key; it cannot agree`);
  }

  decapsulate(): Uint8Array {
    throw new Error("unused");
  }

  derivePseudonym(): Uint8Array {
    throw new Error("unused");
  }

  deriveRotatablePseudonym(): Uint8Array {
    throw new Error("unused");
  }

  custodyType(_keyId: string): string {
    return "software";
  }
}

function adapter(host: KeyCustodyProvider): TestingCustody {
  const Ctor = testingCustodyCtor();
  return new Ctor(toNativeCustodyProvider(host));
}

/**
 * A provider whose `overrides` replace some methods, typed loosely so a test
 * can return what a misbehaving host returns.
 */
function adapterWith(overrides: Record<string, (...args: unknown[]) => unknown>): TestingCustody {
  const Ctor = testingCustodyCtor();
  const provider = Object.assign(new StoreKeychain(), overrides) as KeyCustodyProvider;
  return new Ctor(toNativeCustodyProvider(provider));
}

/**
 * `adapterWith(overrides)` reopened over the records of an adapter that
 * minted `keyType` (`"identity"` for an identity key) through a well-behaved
 * host, with the minted key id. The reopened adapter caches no key, so its
 * first use of that id asks the overridden `getPublicKey`.
 */
async function reopenedWith(
  keyType: CustodyKeyType | "identity",
  overrides: Record<string, (...args: unknown[]) => unknown>,
): Promise<{ custody: TestingCustody; keyId: string }> {
  const minting = adapter(new StoreKeychain());
  const keyId =
    keyType === "identity"
      ? await minting.generateKeypair()
      : await minting.generateOperationalKeypair(keyType);
  const provider = Object.assign(new StoreKeychain(), overrides) as KeyCustodyProvider;
  return { custody: minting.reopen(toNativeCustodyProvider(provider)), keyId };
}

const MESSAGE = Buffer.from("custody-bridge-checks");

/**
 * Runs `body` and returns every error that reached the process as an uncaught
 * exception or an unhandled rejection meanwhile, waiting two macrotasks for a
 * late report.
 */
async function uncaughtDuring(body: () => Promise<void>): Promise<unknown[]> {
  const seen: unknown[] = [];
  const record = (e: unknown) => seen.push(e);
  process.on("uncaughtException", record);
  process.on("unhandledRejection", record);
  try {
    await body();
    await new Promise((resolve) => setTimeout(resolve, 0));
    await new Promise((resolve) => setTimeout(resolve, 0));
  } finally {
    process.off("uncaughtException", record);
    process.off("unhandledRejection", record);
  }
  return seen;
}

/** Awaits `call`, returning its rejection mapped to an SDK error. */
async function rejectionOf(call: () => Promise<unknown>): Promise<Error & { code?: string }> {
  let err: unknown;
  const escaped = await uncaughtDuring(async () => {
    err = await call().then(
      () => undefined,
      (e: unknown) => e,
    );
  });
  expect(escaped).toEqual([]);
  expect(err).toBeDefined();
  return mapBridgeError(err);
}

suite.describe("napi callback custody", () => {
  test("an operational key reaches the host as role operational and does not derive", async () => {
    const host = new StoreKeychain();
    const custody = adapter(host);
    const operational = await custody.generateOperationalKeypair("ed25519");
    expect(host.roles.get(operational)).toBe("operational");
    const refused = await rejectionOf(() => custody.derivePseudonym(operational, "context-alpha"));
    expect(refused).toBeInstanceOf(CryptoError);
    expect(refused.code).toBe("SCP-CRYPTO-4060");
    const identity = await custody.generateKeypair();
    expect(host.roles.get(identity)).toBe("identity");
  });

  test("a p256 host's DER signature over the bridge's digest verifies as low-s r || s", async () => {
    const host = new P256Keychain();
    const custody = adapter(host);
    const key = await custody.generateOperationalKeypair("p256");
    const digest = host.digestOf(MESSAGE);
    const signature = await custody.sign(key, digest);
    expect(signature.length).toBe(64);
    // The bridge normalises to low-s: s <= n / 2.
    const halfOrder = BigInt("0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8");
    expect(BigInt(`0x${signature.subarray(32).toString("hex")}`) <= halfOrder).toBe(true);
    const publicKey = crypto.createPublicKey(host.keys.get(key) as crypto.KeyObject);
    expect(
      crypto.verify("sha256", MESSAGE, { key: publicKey, dsaEncoding: "ieee-p1363" }, signature),
    ).toBe(true);
  });

  test("an hpke-p256 host key agrees through the bridge with the 65-byte point, matching the pinned vector's scalar", async () => {
    for (const host of [new P256Keychain(), new StoreKeychain()]) {
      const custody = adapter(host);
      const key = await custody.generateOperationalKeypair("hpke-p256");
      const own = host.getPublicKey(key).publicKey;
      expect(own.length).toBe(65);
      const peer = Buffer.from(ECDH_VECTOR_PUBLIC_I, "hex");
      const shared = await custody.dhAgree(key, peer);
      expect(host.dhAgreeCalls).toBe(1);
      const vector = crypto.createECDH("prime256v1");
      vector.setPrivateKey(Buffer.from(ECDH_VECTOR_SCALAR_I, "hex"));
      expect(shared.toString("hex")).toBe(vector.computeSecret(Buffer.from(own)).toString("hex"));
      // A compressed peer, a 32-byte peer, and a 65-byte uncompressed point
      // that is off the curve are each refused before the host is asked.
      const compressed = Buffer.from(vector.getPublicKey(null, "compressed"));
      const offCurve = Buffer.from(peer);
      offCurve[64] = (offCurve[64] as number) ^ 1;
      // The flipped y no longer satisfies the curve equation for x, so only
      // the bridge's on-curve check, not its length check, can refuse it.
      expect(offCurve.length).toBe(65);
      expect(offCurve[0]).toBe(0x04);
      expect(() => vector.computeSecret(offCurve)).toThrow();
      const badPeers: [string, Buffer][] = [
        ["compressed", compressed],
        ["32-byte", peer.subarray(1, 33)],
        ["off-curve", offCurve],
      ];
      for (const [label, bad] of badPeers) {
        const refused = await rejectionOf(() => custody.dhAgree(key, bad));
        expect(refused).toBeInstanceOf(CryptoError);
        // Keyed by the peer, so a failure names the one that reached the host.
        expect({ peer: label, hostCalls: host.dhAgreeCalls }).toEqual({
          peer: label,
          hostCalls: 1,
        });
      }
    }
  });

  test("an hpke-mlkem1024-p384 host key decapsulates through the bridge, and a short enc or a signing key never reaches the host", async () => {
    const host = new StoreKeychain();
    const custody = adapter(host);
    const key = await custody.generateOperationalKeypair("hpke-mlkem1024-p384");
    expect(host.getPublicKey(key).publicKey.length).toBe(1665);
    // The host holds Vector 154's seed, so the vector's enc opens to its secret.
    host.kem.get(key)?.set(Buffer.from(MLKEM_VECTOR_SEED, "hex"));
    const enc = Buffer.from(MLKEM_VECTOR_ENC, "hex");
    const shared = await custody.decapsulate(key, enc);
    expect(shared.toString("hex")).toBe(MLKEM_VECTOR_SHARED_SECRET);
    expect(host.decapsulateCalls).toBe(1);
    // A malformed enc is the caller's input, so it reports its own code,
    // not the custody-failure code.
    const malformed = await rejectionOf(() => custody.decapsulate(key, enc.subarray(0, 1664)));
    expect(malformed).toBeInstanceOf(CryptoError);
    expect((malformed as CryptoError).code).toBe("SCP-CRYPTO-4076");
    const identity = await custody.generateKeypair();
    expect(await rejectionOf(() => custody.decapsulate(identity, enc))).toBeInstanceOf(CryptoError);
    expect(host.decapsulateCalls).toBe(1);
  });

  test("decapsulate: the adapter's copy of the host secret is zero after the bridge's synchronous read", async () => {
    const secret = Uint8Array.from({ length: 32 }, (_, i) => 0x60 + i);
    const provider = Object.assign(new StoreKeychain(), {
      decapsulate: () => secret,
    }) as KeyCustodyProvider;
    const result = toNativeCustodyProvider(provider).decapsulate([
      "1",
      Array.from(Buffer.alloc(1665, 1)),
    ]);
    if (!result.ok) throw new Error(`host call failed: ${result.message}`);
    const copy = result.value;
    expect(copy).toEqual(Array.from(secret));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(copy).toEqual(new Array(32).fill(0));
    expect(secret.every((b, i) => b === 0x60 + i)).toBe(true);
  });

  test("a host that throws KeyNotFoundError for an unseen id rejects with SCP-CRYPTO-4006", async () => {
    const custody = adapterWith({
      getPublicKey: () => {
        throw new KeyNotFoundError("unseen key id");
      },
    });
    const missing = await rejectionOf(() => custody.sign("99", MESSAGE));
    expect(missing).toBeInstanceOf(CryptoError);
    expect(missing.code).toBe("SCP-CRYPTO-4006");
  });

  test("the host receives the caller's context and epoch unchanged and the bridge returns the §25.19 Vector 30 routing ids", async () => {
    // §25.19 Vector 30 (`context_id` = "context-alpha", epoch 1): the points
    // and routing ids, copied verbatim from the spec.
    const V1 = "0367e9d3809d6f9bc6854132aff27c2a399463bb516db76f844d79a7b0453c8f72";
    const V2 = "0276c50b92dacbe6ae1a3761d007b7fe75016a4c076f214694c95d13162ff24479";
    const V1_ROUTING = "b7faa05dea2cef1b7aff6a48fa5b7b9ffe217b25f3152d78d597bb9078e98307";
    const V2_ROUTING = "b19754a5e88c993683f99e48646ba518cba80dec0693f920c5671263650b6ae9";
    const received: unknown[][] = [];
    const custody = adapterWith({
      derivePseudonym: (...args: unknown[]) => {
        received.push(["v1", ...args]);
        return new Uint8Array(Buffer.from(V1, "hex"));
      },
      deriveRotatablePseudonym: (...args: unknown[]) => {
        received.push(["v2", ...args]);
        return new Uint8Array(Buffer.from(V2, "hex"));
      },
    });
    const identity = await custody.generateKeypair();
    const v1 = await custody.derivePseudonym(identity, "context-alpha");
    const v2 = await custody.deriveRotatablePseudonym(identity, "context-alpha", 1n);
    const context = new Uint8Array(Buffer.from("context-alpha"));
    expect(received).toEqual([
      ["v1", identity, context],
      ["v2", identity, context, 1n],
    ]);
    expect(Buffer.from(v1).toString("hex")).toBe(V1_ROUTING);
    expect(Buffer.from(v2).toString("hex")).toBe(V2_ROUTING);
  });

  test("host pseudonym bytes that are not a compressed P-256 point reject with SCP-IDENT-1055", async () => {
    const custody = adapter(new StoreKeychain("legacy32"));
    const identity = await custody.generateKeypair();
    const mapped = await rejectionOf(() => custody.derivePseudonym(identity, "ctx"));
    expect(mapped).toBeInstanceOf(IdentityError);
    expect(mapped.code).toBe("SCP-IDENT-1055");
    expect(mapped.message).toContain("got 32 bytes");
  });

  test("deriving under a destroyed identity rejects with CryptoError SCP-CRYPTO-4006", async () => {
    const custody = adapter(new StoreKeychain());
    const identity = await custody.generateKeypair();
    await custody.derivePseudonym(identity, "ctx");
    await custody.destroyKey(identity);
    const mapped = await rejectionOf(() => custody.derivePseudonym(identity, "ctx"));
    expect(mapped).toBeInstanceOf(CryptoError);
    expect(mapped.code).toBe("SCP-CRYPTO-4006");
  });

  test("a non-canonical key id from generateKeypair is SCP-CRYPTO-4060", async () => {
    const generated = adapterWith({ generateKeypair: () => "007" });
    const onGenerate = await rejectionOf(() => generated.generateKeypair());
    expect(onGenerate).toBeInstanceOf(CryptoError);
    expect(onGenerate.code).toBe("SCP-CRYPTO-4060");
    expect(onGenerate.message).toContain("non-canonical key_id");
  });

  test("a host method that throws another error rejects with a custody error", async () => {
    const custody = adapter(new StoreKeychain("signThrows"));
    const identity = await custody.generateKeypair();
    let err: unknown;
    const uncaught = await uncaughtDuring(async () => {
      err = await custody.sign(identity, MESSAGE).catch((e: unknown) => e);
    });
    expect(uncaught).toEqual([]);
    const mapped = mapBridgeError(err);
    expect(mapped.code).toBe("SCP-CRYPTO-4060");
    expect(mapped.message).toContain("keystore offline");
  });

  test("a host error carrying the generic SCP-CRYPTO-4001 is a custody error, not key-not-found", async () => {
    const custody = adapter(new StoreKeychain("sign4001"));
    const identity = await custody.generateKeypair();
    const err = await custody.sign(identity, MESSAGE).catch((e: unknown) => e);
    const mapped = mapBridgeError(err);
    expect(mapped.code).toBe("SCP-CRYPTO-4060");
    expect(mapped.message).toContain("SCP-CRYPTO-4001");
    expect(mapped.message).toContain("hsm offline");
  });

  test("an async host method's rejection is a custody error, never an unhandled rejection", async () => {
    const custody = adapterWith({
      sign: () => Promise.reject(new Error("async keystore offline")),
    });
    const identity = await custody.generateKeypair();
    const mapped = await rejectionOf(() => custody.sign(identity, MESSAGE));
    expect(mapped).toBeInstanceOf(CryptoError);
    expect(mapped.code).toBe("SCP-CRYPTO-4060");
    expect(mapped.message).toContain("Promise");
  });

  test("a wrongly typed or asynchronous host return is a custody error", async () => {
    const wrongType = adapterWith({ generateKeypair: () => 42 });
    const mapped = await rejectionOf(() => wrongType.generateKeypair());
    expect(mapped).toBeInstanceOf(CryptoError);
    expect(mapped.code).toBe("SCP-CRYPTO-4060");
    expect(mapped.message).toContain("not a string");

    const asyncKeypair = adapterWith({ generateKeypair: () => Promise.resolve("1") });
    expect((await rejectionOf(() => asyncKeypair.generateKeypair())).code).toBe("SCP-CRYPTO-4060");

    // A thenable whose `then` rejects is settled against a no-op handler.
    const thenable = adapterWith({
      generateKeypair: () => ({
        // biome-ignore lint/suspicious/noThenProperty: a host-returned thenable is the case under test
        then: (_: unknown, reject: (e: unknown) => void) => reject(new Error("late")),
      }),
    });
    expect((await rejectionOf(() => thenable.generateKeypair())).code).toBe("SCP-CRYPTO-4060");
  });

  test("a host that reports the retired x25519 key type is a custody error", async () => {
    const { custody, keyId } = await reopenedWith("identity", {
      getPublicKey: () => ({
        keyType: "x25519",
        publicKey: new Uint8Array(32),
        role: "operational",
      }),
    });
    const mapped = await rejectionOf(() => custody.sign(keyId, MESSAGE));
    expect(mapped).toBeInstanceOf(CryptoError);
    expect(mapped.code).toBe("SCP-CRYPTO-4060");
    expect(mapped.message).toContain(
      "a { keyType: CustodyKeyType, publicKey: Uint8Array, role: CustodyKeyRole } result",
    );
  });

  test("a thrown value with no readable message is a custody error", async () => {
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    for (const thrown of [Object.create(null), proxy, Object.assign(new Error(), { message: 7 })]) {
      const custody = adapterWith({
        sign: () => {
          throw thrown;
        },
      });
      const identity = await custody.generateKeypair();
      const mapped = await rejectionOf(() => custody.sign(identity, MESSAGE));
      expect(mapped).toBeInstanceOf(CryptoError);
      expect(mapped.code).toBe("SCP-CRYPTO-4060");
    }
  });

  test("the bridge reads the host's shared secret intact, then the adapter's copy is zeroed", async () => {
    // A secret no wipe or truncation produces: 32 distinct non-zero bytes.
    const secret = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);
    // A valid uncompressed P-256 peer point, which the bridge checks first.
    const peerEcdh = crypto.createECDH("prime256v1");
    const peer = peerEcdh.generateKeys();
    const seen: unknown[][] = [];
    // An HPKE P-256 key the host holds: the adapter resolves it through
    // `getPublicKey`, since `dhAgree` refuses a signing key.
    const hostEcdh = crypto.createECDH("prime256v1");
    const hostPublic = hostEcdh.generateKeys();
    const { custody, keyId } = await reopenedWith("hpke-p256", {
      getPublicKey: () => ({
        keyType: "hpke-p256",
        publicKey: new Uint8Array(hostPublic),
        role: "operational",
      }),
      dhAgree: (...args: unknown[]) => {
        seen.push(args);
        return secret;
      },
    });
    const shared = await custody.dhAgree(keyId, peer);
    expect(Buffer.from(shared).toString("hex")).toBe(Buffer.from(secret).toString("hex"));
    expect(seen).toEqual([[keyId, new Uint8Array(peer)]]);
    // The host's own buffer is the host's to wipe.
    expect(secret.every((b, i) => b === 0xa0 + i)).toBe(true);
  });

  test("getPublicKey: the adapter passes a p256-key-event answer to the bridge and refuses an unknown type", () => {
    // Spec 09 §9.7.4.1 (SCP-345): a key-event key reports its own type, which
    // the bridge checks against the record it wrote at mint.
    const answer = (keyType: string) =>
      toNativeCustodyProvider(
        Object.assign(new StoreKeychain(), {
          getPublicKey: () => ({
            keyType,
            publicKey: new Uint8Array(33).fill(2),
            role: "operational",
          }),
        }) as KeyCustodyProvider,
      ).getPublicKey("1");
    const keyEvent = answer("p256-key-event");
    if (!keyEvent.ok) throw new Error(`host call failed: ${keyEvent.message}`);
    expect(keyEvent.value.keyType).toBe("p256-key-event");
    expect(keyEvent.value.role).toBe("operational");
    expect(keyEvent.value.publicKey).toHaveLength(33);
    const unknown = answer("p256-keyevent");
    expect(unknown.ok).toBe(false);
  });

  test("dhAgree: the adapter's copy of the host secret is zero after the bridge's synchronous read", async () => {
    const secret = Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i);
    const provider = Object.assign(new StoreKeychain(), {
      dhAgree: () => secret,
    }) as KeyCustodyProvider;
    const record = toNativeCustodyProvider(provider);
    const result = record.dhAgree(["1", Array.from(Buffer.alloc(32, 1))]);
    if (!result.ok) throw new Error(`host call failed: ${result.message}`);
    const copy = result.value;
    // What napi-rs copies into Rust as the callback returns.
    expect(copy).toEqual(Array.from(secret));
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(copy).toEqual(new Array(32).fill(0));
    expect(secret.every((b, i) => b === 0x40 + i)).toBe(true);
  });
});
