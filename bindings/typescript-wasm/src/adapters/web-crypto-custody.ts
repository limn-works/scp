/**
 * {@link WebCryptoCustody} — the browser-default {@link JsKeyCustody}: on-device
 * key custody backed by WebCrypto (`SubtleCrypto`), ADR-057 component 3.
 *
 * ## Security posture in this slice (READ THIS)
 *
 * The class NAME describes the target end-state of the MLS-signing-key → WebCrypto move, NOT the
 * current release.
 * In THIS slice the MLS signing key still lives in `scp-mls` (wasm linear memory)
 * and is **EXTRACTABLE**. **Non-extractable on-device WebCrypto key custody is NOT
 * yet in effect** — it lands with the MLS-signing-key → WebCrypto move.
 * Callers MUST NOT rely on WebCrypto non-extractability for signing-key protection
 * in this release: the signing key is not in WebCrypto and is not non-extractable.
 * The custody seams already fail closed (no false code-level guarantee), but the
 * NAME could mislead — hence this explicit statement.
 *
 * ## What this slice wires, and what lands with the MLS-signing-key → WebCrypto move
 *
 * The driver's identity abstraction (`Signer`) reads ONLY `did()` in this slice —
 * that is the single method with a driver call site. `did()` returns the bound
 * participant DID (created by the identity flow and bound here). That is all the
 * driver needs today, so this custody binds the DID and nothing else.
 *
 * On-device **signing lands with the MLS-signing-key → WebCrypto move**. Until
 * then the MLS signing key lives in `scp-mls`, so `sign`, and
 * `generateKeypair` for every signing type, are typed custody SEAMS with
 * NO driver call site. They FAIL CLOSED with a clear unwired-SEAM message rather
 * than fabricate a signature/secret: an honest "not yet wired" absence, never a
 * stand-in that masks a missing backend. That MLS signing key is the browser's
 * composite `LeafSigner`, held in wasm linear memory, so this custody holds no
 * composite seed: the store below seals MLKEM1024-P384 seeds only.
 *
 * ## The MLKEM1024-P384 HPKE key (ADR-073 decision 7)
 *
 * The one key this custody generates and holds is an `"hpke-mlkem1024-p384"`
 * key. No browser key store runs ML-KEM, so the key is its 32-byte seed under
 * the store `17-persistence-and-storage.md` §17.8 names for the browser: a
 * non-extractable WebCrypto AES-256-GCM key in IndexedDB encrypts each seed, and
 * the encrypted seed sits beside it in the same database. `decapsulate` checks
 * the `enc`'s length and P-384 tag (`SCP-CRYPTO-4076`) before it reads any
 * record, decrypts the seed, runs the KEM in the wasm32 build of `scp-crypto`'s
 * suite ({@link mlkem1024p384Decapsulate}), which checks the P-384 point before
 * it expands the seed, and wipes the seed. A script running in the page's
 * origin can ask the AES key to decrypt a seed, so it can copy the seed
 * (§17.8); storage is ephemeral in a private window. The key store opens on the
 * first call that needs it, so {@link WebCryptoCustody.create} stays synchronous.
 *
 * Each record is keyed by the custody's DID and the key id, and the seal's
 * additional data names both, so two custodies of different DIDs in one origin,
 * even over one database, neither find nor open each other's records.
 *
 * What destroying a key guarantees: {@link WebCryptoCustody.destroyKey} deletes
 * the key's record, so this custody and every other in the origin then report
 * the key as not found, and the sealed seed is gone from IndexedDB's live data.
 * What it does not: the AES-256-GCM key that sealed the seed lives on, and the
 * browser's backing store may keep the deleted ciphertext in files it has not
 * yet compacted, in disk blocks or in a backup of the profile. Anyone who later
 * holds such a copy and can run script in this origin opens it under the
 * surviving AES key. Rotating that key on destroy, so a deleted seal never
 * opens again, belongs to PQ-012, which seals the seeds this custody holds.
 *
 * ## The `crypto.subtle` precondition is this type's OWN identity, not the move's
 *
 * `create()` requires a WebCrypto environment (`crypto.subtle`) to exist and
 * rejects (fail-closed) when it does not — the same way it rejects an empty DID.
 * This is a precondition of *what this type IS*, independent of that move: a
 * `WebCryptoCustody` is, by definition, the WebCrypto-backed custody, so
 * constructing one where WebCrypto is absent is a contradiction. The check stands
 * on its own identity contract; it is NOT scaffolding that verifies WebCrypto "so
 * a later slice can wire it."
 */

import { mlkem1024p384Decapsulate, mlkem1024p384PublicKey } from "../client";
import { CryptoError } from "../errors";
import type { CustodyKeyType, JsKeyCustody } from "./types";

/** Options for {@link WebCryptoCustody.create}. */
export interface WebCryptoCustodyOptions {
  /**
   * The participant DID this custody is bound to (e.g. `did:dht:z6Mk…`),
   * created by the identity flow and bound here. REQUIRED — no anonymous
   * default (fail-closed).
   */
  readonly did: string;
  /**
   * The `Crypto` implementation. Defaults to `globalThis.crypto`. Used for the
   * `crypto.subtle` presence check, the key store's AES-256-GCM key and seed
   * randomness, and as the injection point for tests / non-standard hosts that
   * supply their own `Crypto`.
   */
  readonly crypto?: Crypto;
  /**
   * The `IDBFactory` the HPKE key store opens. Defaults to
   * `globalThis.indexedDB`. Supply one for a non-standard host or to inject a
   * test double (e.g. `fake-indexeddb`).
   */
  readonly indexedDB?: IDBFactory;
  /** The key store's database name. Default `"scp-custody"`. */
  readonly databaseName?: string;
}

/** The message thrown by every custody SEAM that has no driver call site yet. */
function unwiredSeam(method: string): Error {
  return new Error(
    `WebCryptoCustody.${method} is an unwired custody SEAM in this slice — ` +
      "the MLS signing key lives in scp-mls and has no browser custody call site " +
      "(ADR-057 custody friction). WebCrypto's SubtleCrypto is asynchronous and " +
      "cannot satisfy the driver's synchronous seam today; it fails closed rather " +
      "than fabricate a value. On-device key custody + signing land with the " +
      "MLS-signing-key → WebCrypto move.",
  );
}

/** The key type the native SDKs mint only through `generate_key_event_keypair` (spec 09 §9.7.4.2). */
const KEY_EVENT_KEY_TYPE = "composite-key-event";

/** The one key type this custody generates and holds (ADR-073 decision 7). */
const KEM_KEY_TYPE = "hpke-mlkem1024-p384";

/**
 * The code the native SDKs report for `PlatformError::WrongKeyType`
 * (`crates/scp-ffi/common/src/error_codes.rs` `CRYPTO_4060`).
 */
const WRONG_KEY_TYPE_CODE = "SCP-CRYPTO-4060";

/**
 * The code of any other custody failure (`CustodyFailureKind::Failed`), which
 * the native SDKs share with a wrong key type.
 */
const CUSTODY_FAILED_CODE = WRONG_KEY_TYPE_CODE;

/** The code the native SDKs report for `PlatformError::KeyNotFound`. */
const KEY_NOT_FOUND_CODE = "SCP-CRYPTO-4006";

/**
 * The code every custody reports for a malformed KEM `enc`
 * (`PlatformError::InvalidEnc`, `crates/scp-protocol/src/error_codes.rs`
 * `CRYPTO_4076`).
 */
const INVALID_ENC_CODE = "SCP-CRYPTO-4076";

/** The length of an MLKEM1024-P384 `enc`: 1,568 ML-KEM bytes, then a 97-byte P-384 point (§9.5). */
const ENC_LEN = 1665;

/** The offset of the `enc`'s P-384 point, whose first byte is the uncompressed tag `0x04`. */
const ENC_POINT_OFFSET = 1568;

/** The length of an MLKEM1024-P384 seed (§9.5). */
const SEED_LEN = 32;

/** The AES-GCM nonce length. */
const IV_LEN = 12;

/** The object store holding the AES-256-GCM key, under {@link WRAPPING_KEY_ID}. */
const WRAPPING_STORE = "wrapping-key";
const WRAPPING_KEY_ID = "aes-256-gcm";

/** The object store holding each HPKE key's record, by `[did, keyId]`. */
const KEY_STORE = "hpke-keys";

/** An HPKE key as the key store holds it. */
interface StoredKemKey {
  /** The AES-GCM nonce of `sealedSeed`. */
  readonly iv: Uint8Array<ArrayBuffer>;
  /** The 32-byte seed under the store's AES-256-GCM key, with its tag. */
  readonly sealedSeed: Uint8Array<ArrayBuffer>;
  /** The 1,665-byte public key, which is not secret. */
  readonly publicKey: Uint8Array;
}

/**
 * Thrown by {@link WebCryptoCustody.generateKeypair} for `"composite-key-event"`: the
 * browser client never mints a key-event key through `generateKeypair`, and that
 * type is not a `CustodyKeyType`. SCP-392 criterion 1 and SCP-312 own the browser's
 * key-event signer (SCP-345 AC19). It is a {@link CryptoError} with code
 * `SCP-CRYPTO-4060`, the code the native SDKs report for a wrong key type.
 */
export class KeyEventKeyRefusedError extends CryptoError {
  /** The refused key type, always `"composite-key-event"`. */
  readonly keyType: typeof KEY_EVENT_KEY_TYPE = KEY_EVENT_KEY_TYPE;

  constructor() {
    super(
      `[${WRONG_KEY_TYPE_CODE}] WebCryptoCustody.generateKeypair refuses "${KEY_EVENT_KEY_TYPE}": ` +
        "a key-event key is never minted through generateKeypair; the key-event signer " +
        "owns it (fails closed).",
      WRONG_KEY_TYPE_CODE,
    );
    this.name = "KeyEventKeyRefusedError";
  }
}

function promisifyRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function transactionDone(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
}

/**
 * The AES-GCM additional data of `did`'s key `keyId`, so a sealed seed moved
 * to another DID, another key id or another key type fails its tag. A bare DID
 * holds no `/` and a key id is decimal, so the string names one pair.
 */
function sealAad(did: string, keyId: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(`scp-browser-custody/${KEM_KEY_TYPE}/${did}/${keyId}`);
}

/**
 * Refuses an `enc` that is not 1,665 bytes or whose P-384 part lacks the
 * uncompressed tag, before any record is read (§9.5). The wasm KEM checks the
 * point itself before it expands the seed.
 */
function checkEnc(enc: Uint8Array): void {
  if (enc.length !== ENC_LEN || enc[ENC_POINT_OFFSET] !== 0x04) {
    throw new CryptoError(
      `[${INVALID_ENC_CODE}] enc must be ${ENC_LEN} bytes ending in an uncompressed P-384 point, ` +
        `got ${enc.length} bytes`,
      INVALID_ENC_CODE,
    );
  }
}

/** The custody-failure error for a sealed seed that does not open. */
function sealDoesNotOpen(keyId: string): CryptoError {
  return new CryptoError(
    `[${CUSTODY_FAILED_CODE}] WebCryptoCustody: the sealed seed of key ${keyId} does not open ` +
      "under this custody's DID and key store (fails closed)",
    CUSTODY_FAILED_CODE,
  );
}

/** The key-not-found error the native SDKs report for an unknown key id. */
function keyNotFound(keyId: string): CryptoError {
  return new CryptoError(
    `[${KEY_NOT_FOUND_CODE}] WebCryptoCustody holds no key ${keyId}`,
    KEY_NOT_FOUND_CODE,
  );
}

/**
 * The IndexedDB store of one DID's HPKE keys: the database's non-extractable
 * AES-256-GCM key, and each key's sealed seed and public key under
 * `[did, keyId]`.
 */
class KemKeyStore {
  private constructor(
    readonly db: IDBDatabase,
    readonly wrappingKey: CryptoKey,
    readonly did: string,
  ) {}

  /** Opens `databaseName`, minting its AES-256-GCM key on first open. */
  static async open(
    factory: IDBFactory,
    databaseName: string,
    crypto: Crypto,
    did: string,
  ): Promise<KemKeyStore> {
    const request = factory.open(databaseName, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(WRAPPING_STORE);
      request.result.createObjectStore(KEY_STORE);
    };
    const db = await promisifyRequest(request);
    const held = (await promisifyRequest(
      db.transaction(WRAPPING_STORE, "readonly").objectStore(WRAPPING_STORE).get(WRAPPING_KEY_ID),
    )) as CryptoKey | undefined;
    if (held !== undefined) return new KemKeyStore(db, held, did);
    const minted = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ]);
    // `add`, not `put`: when another tab minted the key first, this write
    // fails and the other tab's key is read back, so one key seals every seed.
    const tx = db.transaction(WRAPPING_STORE, "readwrite");
    tx.objectStore(WRAPPING_STORE).add(minted, WRAPPING_KEY_ID);
    try {
      await transactionDone(tx);
      return new KemKeyStore(db, minted, did);
    } catch {
      const raced = (await promisifyRequest(
        db.transaction(WRAPPING_STORE, "readonly").objectStore(WRAPPING_STORE).get(WRAPPING_KEY_ID),
      )) as CryptoKey | undefined;
      if (raced === undefined) {
        throw new Error("WebCryptoCustody could not store its AES-256-GCM key (fails closed).");
      }
      return new KemKeyStore(db, raced, did);
    }
  }

  /** The record key of this DID's key `keyId`. */
  #recordKey(keyId: string): [string, string] {
    return [this.did, keyId];
  }

  async get(keyId: string): Promise<StoredKemKey | undefined> {
    return (await promisifyRequest(
      this.db.transaction(KEY_STORE, "readonly").objectStore(KEY_STORE).get(this.#recordKey(keyId)),
    )) as StoredKemKey | undefined;
  }

  /** Stores `record` under `keyId`; fails when `keyId` already names a key. */
  async add(keyId: string, record: StoredKemKey): Promise<void> {
    const tx = this.db.transaction(KEY_STORE, "readwrite");
    tx.objectStore(KEY_STORE).add(record, this.#recordKey(keyId));
    await transactionDone(tx);
  }

  async delete(keyId: string): Promise<void> {
    const tx = this.db.transaction(KEY_STORE, "readwrite");
    tx.objectStore(KEY_STORE).delete(this.#recordKey(keyId));
    await transactionDone(tx);
  }
}

export class WebCryptoCustody implements JsKeyCustody {
  readonly #did: string;
  readonly #crypto: Crypto;
  readonly #indexedDB: IDBFactory | undefined;
  readonly #databaseName: string;
  #store: Promise<KemKeyStore> | undefined;

  private constructor(
    did: string,
    crypto: Crypto,
    indexedDB: IDBFactory | undefined,
    databaseName: string,
  ) {
    this.#did = did;
    this.#crypto = crypto;
    this.#indexedDB = indexedDB;
    this.#databaseName = databaseName;
  }

  /**
   * Binds the participant DID.
   *
   * Fails closed on either of this custody's two construction preconditions: a
   * WebCrypto environment (`crypto.subtle`) must exist — a `WebCryptoCustody` is
   * WebCrypto-backed by definition, so its absence is a type-identity
   * contradiction, NOT a concern of the MLS-signing-key → WebCrypto move — and a
   * non-empty DID must be provided. The HPKE key store opens on the first call
   * that needs it; a host with no IndexedDB fails that call closed.
   */
  static create(options: WebCryptoCustodyOptions): WebCryptoCustody {
    const crypto = options.crypto ?? globalThis.crypto;
    if (!crypto?.subtle) {
      throw new Error(
        "WebCrypto (crypto.subtle) is unavailable in this environment — a " +
          "WebCryptoCustody is WebCrypto-backed by definition and cannot be constructed " +
          "without it. Supply options.crypto or use a host that provides WebCrypto (fails closed).",
      );
    }
    if (options.did.trim() === "") {
      throw new Error(
        "WebCryptoCustody requires a bound participant DID — none was provided (fails closed).",
      );
    }
    return new WebCryptoCustody(
      options.did,
      crypto,
      options.indexedDB ?? globalThis.indexedDB,
      options.databaseName ?? "scp-custody",
    );
  }

  /** The bound participant DID. Throws if unbound (fail-closed — no anonymous default). */
  did(): string {
    if (this.#did.trim() === "") {
      throw new Error("WebCryptoCustody has no bound DID identity (fails closed).");
    }
    return this.#did;
  }

  /** The key store, opened once; a failed open is retried on the next call. */
  #keyStore(): Promise<KemKeyStore> {
    if (this.#store === undefined) {
      const factory = this.#indexedDB;
      if (factory === undefined) {
        return Promise.reject(
          new Error(
            "IndexedDB is unavailable in this environment — WebCryptoCustody holds its " +
              "HPKE keys there (spec §17.8). Supply options.indexedDB (fails closed).",
          ),
        );
      }
      const opening = KemKeyStore.open(factory, this.#databaseName, this.#crypto, this.#did);
      this.#store = opening;
      opening.catch(() => {
        if (this.#store === opening) this.#store = undefined;
      });
    }
    return this.#store;
  }

  /** Unwired custody SEAM — no driver call site this slice; fails closed. */
  sign(_keyId: string, _data: Uint8Array): Uint8Array {
    throw unwiredSeam("sign");
  }

  /**
   * The 1,665-byte public key of an `"hpke-mlkem1024-p384"` key. Rejects with
   * key-not-found (`SCP-CRYPTO-4006`) for an id this custody holds no key
   * under; every other key type is an unwired SEAM.
   */
  async getPublicKey(keyId: string): Promise<Uint8Array> {
    const record = await (await this.#keyStore()).get(keyId);
    if (record === undefined) throw keyNotFound(keyId);
    return new Uint8Array(record.publicKey);
  }

  /**
   * Generates an `"hpke-mlkem1024-p384"` key: a fresh 32-byte seed sealed
   * under the key store's AES-256-GCM key (spec §17.8), and resolves to its
   * key id. Refuses `"composite-key-event"` with {@link KeyEventKeyRefusedError}
   * before any other branch; every other type reaches the unwired custody SEAM
   * and fails closed. The check runs at runtime because a JS caller or the wasm
   * seam passes any string, whatever the declared {@link CustodyKeyType}.
   */
  async generateKeypair(keyType: CustodyKeyType): Promise<string> {
    if ((keyType as string) === KEY_EVENT_KEY_TYPE) {
      throw new KeyEventKeyRefusedError();
    }
    if (keyType !== KEM_KEY_TYPE) {
      throw unwiredSeam("generateKeypair");
    }
    const store = await this.#keyStore();
    const seed = this.#crypto.getRandomValues(new Uint8Array(SEED_LEN));
    try {
      const publicKey = mlkem1024p384PublicKey(seed);
      for (;;) {
        const keyId = this.#freshKeyId();
        const iv = this.#crypto.getRandomValues(new Uint8Array(IV_LEN));
        const sealedSeed = new Uint8Array(
          await this.#crypto.subtle.encrypt(
            { name: "AES-GCM", iv, additionalData: sealAad(this.#did, keyId) },
            store.wrappingKey,
            seed,
          ),
        );
        if ((await store.get(keyId)) !== undefined) continue;
        await store.add(keyId, { iv, sealedSeed, publicKey });
        return keyId;
      }
    } finally {
      seed.fill(0);
    }
  }

  /** A random key id: the canonical decimal form of a `u64`, as the native ids are. */
  #freshKeyId(): string {
    const [id] = this.#crypto.getRandomValues(new BigUint64Array(1));
    return String(id ?? 0n);
  }

  /**
   * Resolves to the 32-byte KEM shared secret of `enc` under the
   * `"hpke-mlkem1024-p384"` key `keyId` (ADR-073 decision 7): checks `enc`,
   * decrypts the key's seed under the key store's AES-256-GCM key, runs the
   * KEM in wasm and wipes the seed. Rejects with `SCP-CRYPTO-4076` for an `enc`
   * that is not 1,665 bytes or whose P-384 part is not a point, before any
   * record is read; with key-not-found (`SCP-CRYPTO-4006`) for an unknown or
   * destroyed key; and with `SCP-CRYPTO-4060` for a sealed seed that does not
   * open under this DID. The caller owns the returned secret and wipes it.
   */
  async decapsulate(keyId: string, enc: Uint8Array): Promise<Uint8Array> {
    checkEnc(enc);
    const store = await this.#keyStore();
    const record = await store.get(keyId);
    if (record === undefined) throw keyNotFound(keyId);
    let opened: ArrayBuffer;
    try {
      opened = await this.#crypto.subtle.decrypt(
        { name: "AES-GCM", iv: record.iv, additionalData: sealAad(this.#did, keyId) },
        store.wrappingKey,
        record.sealedSeed,
      );
    } catch {
      throw sealDoesNotOpen(keyId);
    }
    const seed = new Uint8Array(opened);
    try {
      return mlkem1024p384Decapsulate(seed, enc);
    } finally {
      seed.fill(0);
    }
  }

  /**
   * Destroys the key `keyId`: its record leaves the key store, so the key is
   * not found from then on. The AES-256-GCM key that sealed it survives, so a
   * copy of the sealed seed the browser's backing store retains still opens
   * under it (module doc, "What destroying a key guarantees").
   * Idempotent: an unknown id resolves.
   */
  async destroyKey(keyId: string): Promise<void> {
    await (await this.#keyStore()).delete(keyId);
  }
}
