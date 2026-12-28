/**
 * Unit tests for {@link WebCryptoCustody} — the DID binding is wired; the
 * signing SEAMs fail closed; construction fails closed on missing
 * preconditions; and the one key it holds, an MLKEM1024-P384 HPKE key, is a
 * seed sealed under a non-extractable WebCrypto AES-256-GCM key in IndexedDB
 * (spec §17.8) that decapsulates through the real wasm KEM (ADR-073 decision
 * 7). The KEM tests seal with the `testing` wasm build's oracle and fail if
 * the custody returns any secret but the one the seal was made under.
 */

import { expect, test } from "bun:test";
import { IDBFactory } from "fake-indexeddb";
import {
  CryptoError,
  type CustodyKeyType,
  type JsKeyCustody,
  KeyEventKeyRefusedError,
  mapBridgeError,
  ScpError,
  WebCryptoCustody,
} from "../src/index";
import { loadRealWasm } from "./support/load-wasm";
import { testGlue } from "./support/test-pointer";

const DID = "did:dht:z6MkExampleParticipantIdentityAAAAAAAAAAAA";

test("did() returns the bound DID (the one wired driver call site)", () => {
  const custody = WebCryptoCustody.create({ did: DID });
  expect(custody.did()).toBe(DID);
});

test("create fails closed when no DID is bound", () => {
  expect(() => WebCryptoCustody.create({ did: "" })).toThrow(/bound.*DID/i);
  expect(() => WebCryptoCustody.create({ did: "   " })).toThrow(/bound.*DID/i);
});

test("create fails closed when WebCrypto (crypto.subtle) is unavailable", () => {
  // A WebCryptoCustody is WebCrypto-backed by definition — absent crypto.subtle is
  // a type-identity precondition failure (like an empty DID), NOT the move's concern.
  // The injected `crypto` option is the seam that makes this precondition testable.
  const noSubtle = {} as unknown as Crypto;
  expect(() => WebCryptoCustody.create({ did: DID, crypto: noSubtle })).toThrow(
    /WebCrypto.*by definition|WebCrypto.*unavailable/i,
  );
});

test("the unwired signing SEAMs fail closed (no driver call site this slice)", async () => {
  const custody = WebCryptoCustody.create({ did: DID });
  const data = new Uint8Array([1, 2, 3]);
  expect(() => custody.sign("k", data)).toThrow(
    /WebCryptoCustody\.sign is an unwired custody SEAM/,
  );
  // The browser's composite signing key lives in scp-mls, so this custody
  // mints no signing key of either type.
  for (const keyType of ["ed25519", "composite-signing"] as const) {
    await expect(custody.generateKeypair(keyType)).rejects.toThrow(
      /WebCryptoCustody\.generateKeypair is an unwired custody SEAM/,
    );
  }
});

test("destroyKey of an unknown key resolves, and is idempotent", async () => {
  const custody = WebCryptoCustody.create({
    did: DID,
    indexedDB: new IDBFactory(),
    databaseName: "destroy-unknown",
  });
  await custody.destroyKey("k");
  await custody.destroyKey("k");
  expect(custody.did()).toBe(DID); // identity is the DID; unaffected
});

test("JsKeyCustody.generateKeypair accepts only the custody key types", async () => {
  const custody: JsKeyCustody = WebCryptoCustody.create({ did: DID });
  // `bun run check` type-checks this file: the line below compiles only while
  // `keyType` is the CustodyKeyType union, so widening it to `string` fails
  // the check on an unused directive.
  // @ts-expect-error "rsa" is not a CustodyKeyType.
  await expect(custody.generateKeypair("rsa")).rejects.toThrow(/unwired custody SEAM/);
});

test("generateKeypair refuses a key-event key with the typed refusal, not the unwired SEAM", async () => {
  const custody = WebCryptoCustody.create({ did: DID });
  let thrown: unknown;
  try {
    // @ts-expect-error "composite-key-event" is not a CustodyKeyType; the runtime check refuses it.
    await custody.generateKeypair("composite-key-event");
  } catch (e) {
    thrown = e;
  }
  expect(thrown).toBeInstanceOf(KeyEventKeyRefusedError);
  expect(thrown).toBeInstanceOf(CryptoError);
  expect(thrown).toBeInstanceOf(ScpError);
  const refusal = thrown as KeyEventKeyRefusedError;
  expect(refusal.code).toBe("SCP-CRYPTO-4060");
  expect(refusal.keyType).toBe("composite-key-event");
  expect(refusal.message).toMatch(/^\[SCP-CRYPTO-4060\] /);
  expect(refusal.message).not.toMatch(/unwired custody SEAM/);
  // mapBridgeError passes the typed refusal through, and classifies its message
  // to a CryptoError with the same code when it arrives as a plain Error.
  expect(mapBridgeError(refusal)).toBe(refusal);
  const mapped = mapBridgeError(new Error(refusal.message));
  expect(mapped).toBeInstanceOf(CryptoError);
  expect(mapped.code).toBe("SCP-CRYPTO-4060");
});

test("CustodyKeyType does not admit the key-event key type", () => {
  // `bun run check` type-checks this file: adding "composite-key-event" to
  // CustodyKeyType leaves the directive unused and fails the check.
  // @ts-expect-error "composite-key-event" is not a CustodyKeyType.
  const t: CustodyKeyType = "composite-key-event";
  expect(t as string).toBe("composite-key-event");
});

/** The test build's MLKEM1024-P384 seal oracle (`testingMlkem1024p384Seal`/`Open`). */
interface KemOracle {
  testingMlkem1024p384Seal(
    publicKey: Uint8Array,
    info: Uint8Array,
    plaintext: Uint8Array,
  ): Uint8Array;
  testingMlkem1024p384Open(
    shared: Uint8Array,
    info: Uint8Array,
    ciphertext: Uint8Array,
  ): Uint8Array;
}

const ENC_LEN = 1665;
const INFO = new TextEncoder().encode("browser custody conformance");
const PLAINTEXT = new TextEncoder().encode("a sealed sender key");

/** A custody over a fresh fake IndexedDB, and the oracle that seals to it. */
async function kemCustody(
  databaseName: string,
): Promise<{ custody: WebCryptoCustody; factory: IDBFactory; oracle: KemOracle }> {
  await loadRealWasm();
  const oracle = (await testGlue()) as unknown as KemOracle;
  const factory = new IDBFactory();
  return {
    custody: WebCryptoCustody.create({ did: DID, indexedDB: factory, databaseName }),
    factory,
    oracle,
  };
}

/** The typed error `promise` rejects with. */
async function rejection(promise: Promise<unknown>): Promise<ScpError> {
  try {
    await promise;
  } catch (e) {
    return e as ScpError;
  }
  throw new Error("expected a rejection");
}

test("browser_custody_decapsulate_opens_seal", async () => {
  const { custody, oracle } = await kemCustody("decapsulate-opens-seal");
  const keyId = await custody.generateKeypair("hpke-mlkem1024-p384");
  const publicKey = await custody.getPublicKey(keyId);
  expect(publicKey.length).toBe(ENC_LEN);
  const sealed = oracle.testingMlkem1024p384Seal(publicKey, INFO, PLAINTEXT);
  const enc = sealed.subarray(0, ENC_LEN);
  const shared = await custody.decapsulate(keyId, enc);
  expect(shared.length).toBe(32);
  expect(oracle.testingMlkem1024p384Open(shared, INFO, sealed.subarray(ENC_LEN))).toEqual(
    PLAINTEXT,
  );
  // A second key's secret does not open the first key's seal.
  const other = await custody.generateKeypair("hpke-mlkem1024-p384");
  expect(other).not.toBe(keyId);
  const otherShared = await custody.decapsulate(other, enc);
  expect(() =>
    oracle.testingMlkem1024p384Open(otherShared, INFO, sealed.subarray(ENC_LEN)),
  ).toThrow();
});

test("the HPKE key's seed is sealed in IndexedDB, survives a new custody and leaves on destroyKey", async () => {
  const { custody, factory, oracle } = await kemCustody("seed-survives");
  const keyId = await custody.generateKeypair("hpke-mlkem1024-p384");
  const sealed = oracle.testingMlkem1024p384Seal(
    await custody.getPublicKey(keyId),
    INFO,
    PLAINTEXT,
  );
  const enc = sealed.subarray(0, ENC_LEN);

  // The stored record holds the seed only under AES-GCM (32 bytes and a
  // 16-byte tag), and the AES key cannot be exported.
  const db: IDBDatabase = await new Promise((resolve, reject) => {
    const request = factory.open("seed-survives");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  const read = <T>(store: string, key: IDBValidKey): Promise<T> =>
    new Promise((resolve, reject) => {
      const request = db.transaction(store, "readonly").objectStore(store).get(key);
      request.onsuccess = () => resolve(request.result as T);
      request.onerror = () => reject(request.error);
    });
  // The record is keyed by the custody's DID and the key id.
  const record = await read<{ iv: Uint8Array; sealedSeed: Uint8Array }>("hpke-keys", [DID, keyId]);
  expect(record.sealedSeed.length).toBe(48);
  expect(record.iv.length).toBe(12);
  const aes = await read<CryptoKey>("wrapping-key", "aes-256-gcm");
  expect(aes.extractable).toBe(false);
  expect(aes.algorithm.name).toBe("AES-GCM");
  db.close();

  // A new custody over the same database opens the same seal.
  const reopened = WebCryptoCustody.create({
    did: DID,
    indexedDB: factory,
    databaseName: "seed-survives",
  });
  const shared = await reopened.decapsulate(keyId, enc);
  expect(oracle.testingMlkem1024p384Open(shared, INFO, sealed.subarray(ENC_LEN))).toEqual(
    PLAINTEXT,
  );

  await reopened.destroyKey(keyId);
  const gone = await rejection(custody.decapsulate(keyId, enc));
  expect(gone).toBeInstanceOf(CryptoError);
  expect(gone.code).toBe("SCP-CRYPTO-4006");
  expect((await rejection(custody.getPublicKey(keyId))).code).toBe("SCP-CRYPTO-4006");
});

test("decapsulate refuses a malformed enc and an unknown key", async () => {
  const { custody, oracle } = await kemCustody("decapsulate-refuses");
  const keyId = await custody.generateKeypair("hpke-mlkem1024-p384");
  const enc = oracle
    .testingMlkem1024p384Seal(await custody.getPublicKey(keyId), INFO, PLAINTEXT)
    .subarray(0, ENC_LEN);
  const offCurve = new Uint8Array(enc);
  offCurve[ENC_LEN - 1] = (offCurve[ENC_LEN - 1] ?? 0) ^ 1;
  const untagged = new Uint8Array(enc);
  untagged[ENC_LEN - 97] = 0x02;
  for (const bad of [
    enc.subarray(0, ENC_LEN - 1),
    new Uint8Array(ENC_LEN + 1),
    new Uint8Array(0),
    offCurve,
    untagged,
  ]) {
    const refused = await rejection(custody.decapsulate(keyId, bad));
    expect(refused).toBeInstanceOf(CryptoError);
    expect(refused.code).toBe("SCP-CRYPTO-4076");
  }
  // The enc is checked before any record is read, so a malformed enc under a
  // key this custody never held is still SCP-CRYPTO-4076, not key-not-found.
  expect((await rejection(custody.decapsulate("1", new Uint8Array(0)))).code).toBe(
    "SCP-CRYPTO-4076",
  );
  expect((await rejection(custody.decapsulate("1", enc))).code).toBe("SCP-CRYPTO-4006");
});

test("two custodies of different DIDs over one database neither find nor open each other's keys", async () => {
  const { custody, factory, oracle } = await kemCustody("did-bound");
  const keyId = await custody.generateKeypair("hpke-mlkem1024-p384");
  const enc = oracle
    .testingMlkem1024p384Seal(await custody.getPublicKey(keyId), INFO, PLAINTEXT)
    .subarray(0, ENC_LEN);
  const otherDid = "did:dht:z6MkAnotherParticipantIdentityBBBBBBBBBBBBBB";
  const other = WebCryptoCustody.create({
    did: otherDid,
    indexedDB: factory,
    databaseName: "did-bound",
  });
  expect((await rejection(other.getPublicKey(keyId))).code).toBe("SCP-CRYPTO-4006");
  expect((await rejection(other.decapsulate(keyId, enc))).code).toBe("SCP-CRYPTO-4006");

  // A record copied under the other DID's key fails its seal: the AAD names
  // the DID, so the shared AES key does not open it.
  const db: IDBDatabase = await new Promise((resolve, reject) => {
    const request = factory.open("did-bound");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  const record: unknown = await new Promise((resolve, reject) => {
    const request = db
      .transaction("hpke-keys", "readonly")
      .objectStore("hpke-keys")
      .get([DID, keyId]);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  expect(record).toBeDefined();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("hpke-keys", "readwrite");
    tx.objectStore("hpke-keys").put(record, [otherDid, keyId]);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
  const moved = await rejection(other.decapsulate(keyId, enc));
  expect(moved).toBeInstanceOf(CryptoError);
  expect(moved.code).toBe("SCP-CRYPTO-4060");
  // The owner still opens its own key.
  const shared = await custody.decapsulate(keyId, enc);
  expect(shared.length).toBe(32);
});

test("the HPKE key store fails closed with no IndexedDB", async () => {
  const custody = WebCryptoCustody.create({
    did: DID,
    indexedDB: undefined as unknown as IDBFactory,
  });
  await expect(custody.generateKeypair("hpke-mlkem1024-p384")).rejects.toThrow(
    /IndexedDB is unavailable/,
  );
});
