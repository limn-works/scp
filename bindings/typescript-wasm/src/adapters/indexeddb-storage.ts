/**
 * {@link IndexedDbStorage} — the durable browser {@link JsStorage}, implementing
 * the synchronous-facade-over-async-mirror pattern the wasm driver mandates
 * (ADR-057 T2; `crates/scp-client-wasm/src/storage.rs`).
 *
 * The driver's `Storage` port is SYNCHRONOUS (it is called inline under
 * `&mut self`), but IndexedDB is asynchronous. The mandated bridge:
 *
 * 1. {@link open} preloads the whole persisted keyspace into an in-memory `Map`.
 * 2. `get` / `set` / `delete` / `listKeys` serve SYNCHRONOUSLY from that mirror.
 * 3. Each mutation is WRITE-BEHIND-flushed to IndexedDB, in FIFO order.
 *
 * ## The durable store is always a strict PREFIX (ordering + sticky poison)
 *
 * The driver's crash-consistency invariants depend on write ORDER between two
 * keys (join persists the snapshot THEN deletes the pending blob; close deletes
 * the snapshot before dropping in-memory state). The durable store must therefore
 * always be a strict PREFIX of the issued mutation sequence — never a gap (a
 * later op landing durably while an earlier one was lost). Two mechanisms
 * together give the prefix:
 *
 * 1. **Serialization → ordering.** The write-behind queue is a single serialized
 *    chain, so ops flush in issue order (no reorder).
 * 2. **Sticky poison → prefix.** A durable-write fault poisons the chain: once any
 *    op faults, NO op issued after it is ever flushed, and the instance fails
 *    every subsequent synchronous call closed. Losing the un-flushed tail from the
 *    first failed op onward is the accepted "lose the last unpersisted mutations"
 *    property. WITHOUT the sticky poison a non-uniform fault (e.g. a quota-exceeded
 *    `put` that aborts, followed by a `delete` that frees space and succeeds) would
 *    land the later op while the earlier was lost — a GAP that corrupts the
 *    driver's write-ordering (deleting a pending blob whose snapshot put was lost →
 *    a consumed KeyPackage with no recoverable context). Skipping every op after a
 *    fault keeps the store a strict prefix by construction.
 *
 * ## A durable-write fault fails closed STICKILY
 *
 * A write-behind flush that faults is captured and re-thrown on the NEXT
 * synchronous call — surfaced as `[SCP-STORAGE-8010]` at the client boundary (the
 * wasm adapter re-codes the thrown exception) — and STAYS surfaced on every call
 * thereafter (sticky, never cleared). The interface only promises "on a LATER
 * call": the fault surfaces on whichever `get`/`set`/`delete`/`listKeys` comes
 * next, which need NOT belong to the same context whose write failed (the
 * write-behind queue is a single cross-context chain; a durable fault like quota
 * is store-wide, so failing the whole instance closed is honest — it is NOT made
 * per-context). The driver treats the throw as a durable-write failure and fails
 * closed (poisoning the context it is operating on). **Recovery is closing and
 * re-opening the store**: {@link close} releases the database's lock, and a fresh
 * {@link open} re-preloads the durable prefix (all mutations up to, but not
 * including, the first failed op) into a clean, un-poisoned instance.
 *
 * ## One holder per database: the Web Locks lock
 *
 * The mirror answers every write before IndexedDB confirms it, so two holders of
 * one database could each release output derived from one single-use state (one
 * sender-key generation, one MLS message key, one KeyPackage private key) before
 * either learned of the other (`17-persistence-and-storage.md` §17.6, "Browser
 * Clients Run Storage In-Process"). {@link open} therefore takes an exclusive
 * Web Locks lock named after the database (`ifAvailable`) and holds it until
 * {@link close}. Web Locks are per origin across every window, tab, iframe and
 * worker, and are not re-entrant, so a second `open` of the database anywhere
 * in the origin, this tab included, fails with `SCP-STORAGE-8018`, and so does
 * an `open` given no lock API. {@link claim} then admits one client over this
 * object. A lock another context steals fails this instance closed.
 *
 * The store also keeps the revision the driver passes beside every value (in a
 * second object store, `<storeName>-revisions`), and the driver writes and
 * deletes each record a later value supersedes through {@link putIf}. `putIf`
 * compares against the mirror, which under the lock is the durable state, and
 * the write-behind flush compares again against the durable revision in the
 * readwrite transaction that writes the value; a durable mismatch writes
 * nothing and poisons the chain exactly as a durable-write fault does.
 *
 * Restore fail-closed (corrupt / foreign / unreadable snapshot) is the DRIVER's
 * job (`SCP-STORAGE-8011/8012`) over the faithful bytes this adapter serves; a
 * preload read fault fails the {@link open} construction outright.
 */

import { StorageError } from "../errors";
import { sameRevision } from "./revision";
import type { JsStorage } from "./types";

/** The code of every refusal to hold the database alone. */
const STORE_HELD = "SCP-STORAGE-8018";

/** Options for {@link IndexedDbStorage.open}. */
export interface IndexedDbStorageOptions {
  /**
   * The Web Locks `LockManager` that makes this instance the database's one
   * holder: `navigator.locks` in a window or a worker. Required, so the lock is
   * stated at the call; `undefined` (a platform with no Web Locks API) fails
   * the open closed with `SCP-STORAGE-8018`.
   */
  readonly locks: LockManager | undefined;
  /** Database name. Default `"scp-client"`. */
  readonly databaseName?: string;
  /** Object-store name. Default `"kv"`. */
  readonly storeName?: string;
  /**
   * The `IDBFactory` to use. Defaults to `globalThis.indexedDB`. Supply one for
   * a non-standard host or to inject a test double (e.g. `fake-indexeddb`).
   */
  readonly indexedDB?: IDBFactory;
}

/** A queued write-behind mutation, applied to IndexedDB in FIFO order. */
type WriteOp =
  | {
      readonly kind: "put";
      readonly key: string;
      readonly value: Uint8Array;
      readonly revision: Uint8Array;
    }
  | {
      readonly kind: "putIf";
      readonly key: string;
      readonly expected: Uint8Array | undefined;
      /** `undefined` deletes the key. */
      readonly value: Uint8Array | undefined;
      readonly revision: Uint8Array | undefined;
    }
  | {
      readonly kind: "delete";
      readonly key: string;
    };

/** A held Web Locks lock. */
interface LockHold {
  /** Ends the hold; resolves once the lock manager has let the lock go. */
  release(): Promise<void>;
  /** Runs `handler` once if another context steals the lock. */
  onLost(handler: (reason: unknown) => void): void;
}

/** The Web Locks name of the database `dbName`. */
function lockName(dbName: string): string {
  return `scp-client-store/${dbName}`;
}

/**
 * Takes the exclusive lock `name` if no context holds it; resolves to the hold,
 * or to `undefined` while another context holds it.
 */
function takeLock(locks: LockManager, name: string): Promise<LockHold | undefined> {
  return new Promise((resolve, reject) => {
    let done: () => void = () => {};
    const kept = new Promise<void>((resolveKept) => {
      done = resolveKept;
    });
    let granted = false;
    let lost: { reason: unknown } | undefined;
    let lostHandler: ((reason: unknown) => void) | undefined;
    // Settles when the lock manager lets the lock go: after `kept` resolves, or
    // when another context steals it. A release waits for it, so an open that
    // follows a close finds the lock free.
    const request = locks.request(name, { mode: "exclusive", ifAvailable: true }, (lock) => {
      if (lock === null) {
        resolve(undefined);
        return undefined;
      }
      granted = true;
      resolve({
        release() {
          done();
          return settled;
        },
        onLost(handler) {
          lostHandler = handler;
          if (lost !== undefined) {
            handler(lost.reason);
          }
        },
      });
      // The lock is held until this promise settles.
      return kept;
    });
    const settled: Promise<void> = request.then(
      () => undefined,
      (reason: unknown) => {
        if (!granted) {
          reject(reason);
          return;
        }
        // A granted request rejects only when another context stole the lock.
        lost = { reason };
        lostHandler?.(reason);
      },
    );
  });
}

/** The object store that keeps each value's revision, beside `storeName`. */
function revisionStoreName(storeName: string): string {
  return `${storeName}-revisions`;
}

function promisifyRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed"));
  });
}

export class IndexedDbStorage implements JsStorage {
  readonly #db: IDBDatabase;
  readonly #storeName: string;
  readonly #mirror: Map<string, Uint8Array>;
  /** The revision kept beside each mirrored value. */
  readonly #revisions: Map<string, Uint8Array>;

  /** The serialized write-behind chain — guarantees FIFO durable ordering. */
  #flushChain: Promise<void> = Promise.resolve();
  /**
   * A captured durable-write fault. Once set it stays set (sticky) — every
   * subsequent synchronous call fails closed until a fresh {@link open}.
   */
  #pendingFault: unknown;
  /**
   * Whether the write-behind chain is poisoned by a durable-write fault. Once
   * true, NO further queued op is flushed — so the durable store stays a strict
   * PREFIX of the issued mutation sequence (never a gap). Sticky until re-open.
   */
  #chainPoisoned = false;
  /** The database's Web Locks lock, held from {@link open} to {@link close}. */
  readonly #lock: LockHold;
  /** Whether a client holds this instance ({@link claim}). */
  #claimed = false;
  /** Whether {@link close} ran; every later call fails. */
  #closed = false;

  private constructor(
    db: IDBDatabase,
    storeName: string,
    mirror: Map<string, Uint8Array>,
    revisions: Map<string, Uint8Array>,
    lock: LockHold,
  ) {
    this.#db = db;
    this.#storeName = storeName;
    this.#mirror = mirror;
    this.#revisions = revisions;
    this.#lock = lock;
  }

  /**
   * Takes the database's lock, opens the database and preloads its keyspace
   * into the in-memory mirror.
   *
   * Fails closed: the promise rejects with a `StorageError` `SCP-STORAGE-8018`
   * when `options.locks` is `undefined` or another tab, worker, page or open of
   * this tab holds the database, and rejects when the store cannot be opened or
   * read (no partial/empty mirror is silently served in place of real data).
   */
  static async open(options: IndexedDbStorageOptions): Promise<IndexedDbStorage> {
    const dbName = options.databaseName ?? "scp-client";
    const storeName = options.storeName ?? "kv";
    const factory = options.indexedDB ?? globalThis.indexedDB;
    if (!factory) {
      throw new Error(
        "no IndexedDB is available in this environment — use InMemoryStorage, or pass options.indexedDB.",
      );
    }
    if (options.locks === undefined) {
      throw new StorageError(
        `no Web Locks API was given, so database '${dbName}' cannot be held by one holder alone; IndexedDbStorage refuses to open it`,
        STORE_HELD,
      );
    }
    const lock = await takeLock(options.locks, lockName(dbName));
    if (lock === undefined) {
      throw new StorageError(
        `another tab, worker, page or open of this tab holds database '${dbName}'; close it before opening the database here`,
        STORE_HELD,
      );
    }
    try {
      const db = await IndexedDbStorage.#openDatabase(factory, dbName, storeName);
      const mirror = await IndexedDbStorage.#preload(db, storeName);
      const revisions = await IndexedDbStorage.#preload(db, revisionStoreName(storeName));
      const storage = new IndexedDbStorage(db, storeName, mirror, revisions, lock);
      lock.onLost(() => storage.#lostLock(dbName));
      return storage;
    } catch (e) {
      await lock.release();
      throw e;
    }
  }

  /**
   * Waits for every queued write to flush, closes the database and releases its
   * lock, so another holder can open it and preload every write this one made.
   * Every later call on this instance fails. Closing again does nothing more.
   */
  async close(): Promise<void> {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    // The chain never rejects: a fault is captured, not thrown.
    await this.#flushChain;
    this.#db.close();
    await this.#lock.release();
  }

  /** Another context stole the lock: fail closed, and flush nothing more. */
  #lostLock(dbName: string): void {
    this.#chainPoisoned = true;
    if (this.#pendingFault === undefined) {
      this.#pendingFault = new StorageError(
        `another context took the lock of database '${dbName}'; this instance no longer holds it`,
        STORE_HELD,
      );
    }
  }

  static #openDatabase(
    factory: IDBFactory,
    dbName: string,
    storeName: string,
  ): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const request = factory.open(dbName, 1);
      request.onupgradeneeded = () => {
        const db = request.result;
        for (const name of [storeName, revisionStoreName(storeName)]) {
          if (!db.objectStoreNames.contains(name)) {
            db.createObjectStore(name);
          }
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error ?? new Error("IndexedDB open failed"));
    });
  }

  static async #preload(db: IDBDatabase, storeName: string): Promise<Map<string, Uint8Array>> {
    const tx = db.transaction(storeName, "readonly");
    const store = tx.objectStore(storeName);
    const keys = await promisifyRequest(store.getAllKeys());
    const values = await promisifyRequest(store.getAll());
    const mirror = new Map<string, Uint8Array>();
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      const value = values[i];
      if (typeof key === "string" && value !== undefined) {
        mirror.set(key, toBytes(value));
      }
    }
    return mirror;
  }

  get(key: string): Uint8Array | undefined {
    this.#throwIfFaulted();
    return this.#mirror.get(key);
  }

  set(key: string, value: Uint8Array, revision: Uint8Array): void {
    this.#throwIfFaulted();
    this.#mirror.set(key, value);
    this.#revisions.set(key, revision);
    this.#enqueue({ kind: "put", key, value, revision });
  }

  /**
   * Stores `value` under `key`, or deletes it where `value` is `undefined`, only
   * while the mirror holds the revision `expected` there (the key absent where
   * `expected` is `undefined`), and returns whether it did. Under the lock the
   * mirror is the durable state; the write-behind flush compares again against
   * the durable revision in the transaction that writes the value, and a
   * durable mismatch fails this instance closed (see the class doc).
   */
  putIf(
    key: string,
    expected: Uint8Array | undefined,
    value: Uint8Array | undefined,
    revision: Uint8Array | undefined,
  ): boolean {
    this.#throwIfFaulted();
    if (!sameRevision(expected, this.#revisions.get(key))) {
      return false;
    }
    if (value === undefined || revision === undefined) {
      this.#mirror.delete(key);
      this.#revisions.delete(key);
      this.#enqueue({ kind: "putIf", key, expected, value: undefined, revision: undefined });
    } else {
      this.#mirror.set(key, value);
      this.#revisions.set(key, revision);
      this.#enqueue({ kind: "putIf", key, expected, value, revision });
    }
    return true;
  }

  /**
   * Takes this instance for one client and returns `true`, or returns `false`
   * while a client holds it. The database's lock, taken at {@link open}, keeps
   * every other tab, worker and page out.
   */
  claim(): boolean {
    this.#throwIfFaulted();
    if (this.#claimed) {
      return false;
    }
    this.#claimed = true;
    return true;
  }

  /** Gives back the hold {@link claim} took. Never throws. */
  release(): void {
    this.#claimed = false;
  }

  delete(key: string): void {
    this.#throwIfFaulted();
    this.#mirror.delete(key);
    this.#revisions.delete(key);
    this.#enqueue({ kind: "delete", key });
  }

  listKeys(prefix: string): string[] {
    this.#throwIfFaulted();
    const out: string[] = [];
    for (const key of this.#mirror.keys()) {
      if (key.startsWith(prefix)) {
        out.push(key);
      }
    }
    return out;
  }

  /**
   * Resolves once every write-behind mutation issued so far has been durably
   * flushed (or rejects with the first flush fault). Useful for a test or an
   * embedder that wants a durability barrier; the driver never awaits it.
   */
  async flushed(): Promise<void> {
    await this.#flushChain;
    this.#throwIfFaulted();
  }

  #throwIfFaulted(): void {
    if (this.#closed) {
      throw new StorageError(
        "this IndexedDbStorage was closed; open the database again",
        "SCP-STORAGE-8010",
      );
    }
    if (this.#pendingFault !== undefined) {
      // STICKY: do NOT clear the fault. A durable-write fault (e.g. quota) is
      // store-wide, and every op issued after it was NEVER flushed (the chain is
      // poisoned), so the durable store is a strict prefix up to the failed op.
      // Failing every subsequent call closed — until a fresh open() re-preloads
      // that consistent prefix — is the honest crash-safe semantics; clearing the
      // fault would let the caller believe the store recovered when it did not.
      const fault = this.#pendingFault;
      throw fault instanceof Error ? fault : new Error(String(fault));
    }
  }

  #enqueue(op: WriteOp): void {
    // Chain each op after the previous so durable writes land in issue order
    // (FIFO), AND gate the run on the poison flag so once any op faults, no op
    // issued after it is ever flushed. Together these keep the durable store a
    // strict PREFIX (ordering + sticky poison — see the class doc for the worked
    // gap scenario). The fault is captured (fire-and-forget) and surfaced stickily
    // on the next synchronous call via #throwIfFaulted.
    this.#flushChain = this.#flushChain
      .then(() => {
        if (this.#chainPoisoned) {
          return; // skip — keep the durable store a strict prefix
        }
        return this.#runOp(op);
      })
      .catch((err: unknown) => {
        this.#chainPoisoned = true;
        if (this.#pendingFault === undefined) {
          this.#pendingFault = err;
        }
      });
  }

  #runOp(op: WriteOp): Promise<void> {
    return new Promise((resolve, reject) => {
      const revisionsName = revisionStoreName(this.#storeName);
      const tx = this.#db.transaction([this.#storeName, revisionsName], "readwrite");
      const store = tx.objectStore(this.#storeName);
      const revisions = tx.objectStore(revisionsName);
      let refused = false;
      if (op.kind === "put") {
        store.put(op.value, op.key);
        revisions.put(op.revision, op.key);
      } else if (op.kind === "putIf") {
        // The read, the compare and the write run in one readwrite
        // transaction, which IndexedDB serializes against every other tab's.
        const stored = revisions.get(op.key);
        stored.onsuccess = () => {
          const current = stored.result === undefined ? undefined : toBytes(stored.result);
          if (!sameRevision(op.expected, current)) {
            refused = true;
            tx.abort();
            return;
          }
          if (op.value === undefined || op.revision === undefined) {
            store.delete(op.key);
            revisions.delete(op.key);
          } else {
            store.put(op.value, op.key);
            revisions.put(op.revision, op.key);
          }
        };
      } else {
        store.delete(op.key);
        revisions.delete(op.key);
      }
      // A refusal aborts the transaction; report it as the refusal it is,
      // whichever of the two events fires first.
      const fail = (fallback: string) =>
        reject(
          refused
            ? new Error(
                `another holder of the store wrote '${op.key}' after this one read it; re-open the store`,
              )
            : (tx.error ?? new Error(fallback)),
        );
      tx.oncomplete = () => resolve();
      tx.onerror = () => fail("IndexedDB write failed");
      tx.onabort = () => fail("IndexedDB write aborted");
    });
  }
}

/** Normalizes an IndexedDB-stored binary value to a `Uint8Array`. */
function toBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    const view = value as ArrayBufferView;
    return new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
  }
  // A non-binary stored value cannot be a valid snapshot blob; surface it as
  // empty so the driver's restore fails closed on the malformed bytes rather
  // than this adapter guessing.
  return new Uint8Array(0);
}
