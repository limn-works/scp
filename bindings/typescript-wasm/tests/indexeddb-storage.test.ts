/**
 * Unit tests for {@link IndexedDbStorage} against `fake-indexeddb`: the
 * synchronous-mirror reads, FIFO write-behind durability, the fail-closed
 * durable-write fault surfaced on a later call (ADR-057 T2), and the one holder
 * a database admits (`17-persistence-and-storage.md` §17.6).
 */

import { expect, test } from "bun:test";
import { IDBFactory } from "fake-indexeddb";
import {
  checkJsStorageConformance,
  IndexedDbStorage,
  InMemoryStorage,
  type JsStorage,
  StorageError,
} from "../src/index";
import { FakeLocks } from "./support/fake-locks";

function bytes(...xs: number[]): Uint8Array {
  return new Uint8Array(xs);
}

/**
 * A stand-in revision for `value`: the store compares revisions as opaque
 * bytes and never hashes, so any value-determined 32 bytes serve.
 */
function rev(value: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  out.set(value.subarray(0, 32));
  out[31] = value.length;
  return out;
}

test("serves get/set/delete/listKeys synchronously from the mirror", async () => {
  const storage = await IndexedDbStorage.open({
    locks: new FakeLocks().manager,
    indexedDB: new IDBFactory(),
    databaseName: "mirror-db",
  });
  expect(storage.get("scp-client/ctx/a")).toBeUndefined();
  storage.set("scp-client/ctx/a", bytes(1, 2, 3), rev(bytes(1, 2, 3)));
  storage.set("scp-client/ctx/b", bytes(4), rev(bytes(4)));
  storage.set("scp-client/pending/a", bytes(9), rev(bytes(9)));
  expect(storage.get("scp-client/ctx/a")).toEqual(bytes(1, 2, 3));
  expect(storage.listKeys("scp-client/ctx/").sort()).toEqual([
    "scp-client/ctx/a",
    "scp-client/ctx/b",
  ]);
  storage.delete("scp-client/ctx/a");
  expect(storage.get("scp-client/ctx/a")).toBeUndefined();
});

test("write-behind persists in FIFO order and reload restores it", async () => {
  const factory = new IDBFactory();
  const origin = new FakeLocks();
  const s1 = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: "durable-db",
  });
  // A set THEN a delete of the same key: FIFO application means the delete lands
  // after the set, so the key is durably absent (the join/close ordering the
  // driver's crash-consistency invariants depend on).
  s1.set("scp-client/ctx/a", bytes(1, 2, 3), rev(bytes(1, 2, 3)));
  s1.set("scp-client/ctx/b", bytes(4), rev(bytes(4)));
  s1.set("scp-client/pending/a", bytes(9), rev(bytes(9)));
  s1.delete("scp-client/ctx/b");
  await s1.close();

  // A fresh instance over the SAME durable store preloads the persisted keyspace.
  const s2 = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: "durable-db",
  });
  expect(s2.get("scp-client/ctx/a")).toEqual(bytes(1, 2, 3));
  expect(s2.get("scp-client/ctx/b")).toBeUndefined(); // delete applied after set (FIFO)
  expect(s2.get("scp-client/pending/a")).toEqual(bytes(9));
  expect(s2.listKeys("scp-client/").sort()).toEqual(["scp-client/ctx/a", "scp-client/pending/a"]);
});

/**
 * Wraps a real `IDBFactory` so each database `transaction(...)` consults a
 * fault-policy predicate: `shouldFault(txArgs)` returns a message to THROW for
 * that transaction, or `undefined` to pass it through to the real store. The
 * caller keeps its arming state local — one helper serves both the uniform and
 * the non-uniform (fail-then-succeed) fault shapes. Faults are injected AFTER
 * open/preload succeed (open uses the same `transaction` path only for the
 * readonly preload, which policies below leave untouched).
 */
function faultingFactory(
  real: IDBFactory,
  shouldFault: (txArgs: unknown[]) => string | undefined,
): IDBFactory {
  const wrapDb = (db: IDBDatabase): IDBDatabase =>
    new Proxy(db, {
      get(target, prop, receiver) {
        if (prop === "transaction") {
          return (...args: unknown[]) => {
            const msg = shouldFault(args);
            if (msg !== undefined) {
              throw new Error(msg);
            }
            return (target.transaction as (...a: unknown[]) => unknown)(...args);
          };
        }
        const value = Reflect.get(target, prop, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });

  const wrapOpenRequest = (request: IDBOpenDBRequest): IDBOpenDBRequest =>
    new Proxy(request, {
      get(target, prop, receiver) {
        if (prop === "result") {
          return wrapDb(target.result);
        }
        const value = Reflect.get(target, prop, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      },
      set(target, prop, value) {
        return Reflect.set(target, prop, value);
      },
    });

  return {
    open: (name: string, version?: number) => wrapOpenRequest(real.open(name, version)),
  } as unknown as IDBFactory;
}

test("a durable-write fault surfaces fail-closed on a later call", async () => {
  // Uniform policy: fault every transaction once armed.
  const arm = { fail: false };
  const storage = await IndexedDbStorage.open({
    locks: new FakeLocks().manager,
    indexedDB: faultingFactory(new IDBFactory(), () =>
      arm.fail ? "simulated IndexedDB write fault" : undefined,
    ),
    databaseName: "fault-db",
  });

  // A clean write flushes fine.
  storage.set("scp-client/ctx/a", bytes(1), rev(bytes(1)));
  await storage.flushed();

  // Arm the fault: the next write-behind flush faults; it must surface (not be
  // swallowed) on a later synchronous call — the driver then poisons the context
  // rather than trusting a lost write durably landed.
  arm.fail = true;
  storage.set("scp-client/ctx/b", bytes(2), rev(bytes(2)));
  await expect(storage.flushed()).rejects.toThrow(/simulated IndexedDB write fault/);
});

test("a NON-UNIFORM fault keeps the durable store a strict PREFIX (sticky, no gap)", async () => {
  const factory = new IDBFactory();
  const origin = new FakeLocks();
  const dbName = "prefix-db";

  // Seed a pre-existing durable key K on a clean instance.
  const seed = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: dbName,
  });
  seed.set("scp-client/ctx/keep", bytes(7, 7, 7), rev(bytes(7, 7, 7)));
  await seed.close();

  // Open an instance whose FIRST readwrite tx faults; later ops would succeed —
  // the non-uniform crash-consistency trigger (a quota-exceeded `put` that aborts,
  // then a `delete` that frees space and would otherwise land).
  const arm = { failFirstWrite: false };
  const storage = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: faultingFactory(factory, (args) => {
      if (arm.failFirstWrite && args[1] === "readwrite") {
        arm.failFirstWrite = false; // fault ONLY the first readwrite tx
        return "simulated non-uniform IndexedDB write fault (first write only)";
      }
      return undefined;
    }),
    databaseName: dbName,
  });
  expect(storage.get("scp-client/ctx/keep")).toEqual(bytes(7, 7, 7)); // preloaded prefix

  // Mirror the driver's join write-ordering: persist the new snapshot (put),
  // THEN delete a DIFFERENT pre-existing key. The put faults; if the delete were
  // NOT skipped it would succeed (freeing "space") and remove K — a GAP.
  arm.failFirstWrite = true;
  storage.set("scp-client/ctx/new", bytes(1, 2, 3), rev(bytes(1, 2, 3)));
  storage.delete("scp-client/ctx/keep");

  // Drain the write-behind chain (the put faults → chain poisoned → delete skipped).
  await storage.flushed().catch(() => {});

  // (a) The next synchronous call throws (the fault is surfaced) …
  expect(() => storage.get("scp-client/ctx/keep")).toThrow(/non-uniform/);
  // (c) … and a FURTHER call still throws — the fault is STICKY, not cleared.
  expect(() => storage.set("scp-client/ctx/z", bytes(9), rev(bytes(9)))).toThrow(/non-uniform/);

  // (b) Close the faulted instance, which releases the database's lock, and
  // re-open a fresh, un-poisoned instance over the same durable store: the
  // delete was SKIPPED (poison gate), so K survives — the store is still a strict
  // prefix — and the faulted put's key is absent. Recovery = re-open re-preloads.
  await storage.close();
  const reopened = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: dbName,
  });
  expect(reopened.get("scp-client/ctx/keep")).toEqual(bytes(7, 7, 7)); // NOT deleted (no gap)
  expect(reopened.get("scp-client/ctx/new")).toBeUndefined(); // put faulted → never landed
});

test("putIf lands only over the revision the mirror holds", async () => {
  const storage = await IndexedDbStorage.open({
    locks: new FakeLocks().manager,
    indexedDB: new IDBFactory(),
    databaseName: "put-if-db",
  });
  expect(storage.putIf("scp-client/ctx/a", undefined, bytes(1), rev(bytes(1)))).toBe(true);
  expect(storage.putIf("scp-client/ctx/a", undefined, bytes(9), rev(bytes(9)))).toBe(false);
  expect(storage.putIf("scp-client/ctx/a", rev(bytes(1)), bytes(2), rev(bytes(2)))).toBe(true);
  expect(storage.putIf("scp-client/ctx/a", rev(bytes(1)), bytes(3), rev(bytes(3)))).toBe(false);
  expect(storage.get("scp-client/ctx/a")).toEqual(bytes(2));
  await storage.flushed();
});

/**
 * Two holders of one database (`17-persistence-and-storage.md` §17.6, "Browser
 * Clients Run Storage In-Process"): one `FakeLocks` is one origin, so the
 * second open stands for another tab, a worker beside the page, or a second
 * open in the same tab. It is refused with `SCP-STORAGE-8018` while the first
 * holds the database, and leaves the stored value alone; once the first holder
 * closes, the next open preloads every write the first made.
 *
 * Mutant: `open` takes no lock; the second open succeeds over the held
 * database, and its mirror misses the first holder's unflushed write.
 */
test("a second holder of one database is refused until the first closes", async () => {
  const factory = new IDBFactory();
  const origin = new FakeLocks();
  const dbName = "one-holder-db";
  const key = "scp-client/ctx/a";
  const first = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: dbName,
  });
  first.set(key, bytes(5), rev(bytes(5)));

  let refused: unknown;
  try {
    await IndexedDbStorage.open({
      locks: origin.manager,
      indexedDB: factory,
      databaseName: dbName,
    });
  } catch (e) {
    refused = e;
  }
  expect(refused).toBeInstanceOf(StorageError);
  expect((refused as StorageError).code).toBe("SCP-STORAGE-8018");
  expect(first.putIf(key, rev(bytes(5)), bytes(6), rev(bytes(6)))).toBe(true);

  await first.close();
  expect(() => first.get(key)).toThrow(/closed/);
  const next = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: dbName,
  });
  expect(next.get(key)).toEqual(bytes(6));
  await next.close();
});

/**
 * A platform with no Web Locks API cannot hold the database alone, so `open`
 * fails closed with `SCP-STORAGE-8018` and takes nothing.
 *
 * Mutant: `open` proceeds without a lock when `locks` is `undefined`.
 */
test("open fails closed where no Web Locks API is given", async () => {
  let refused: unknown;
  try {
    await IndexedDbStorage.open({
      locks: undefined,
      indexedDB: new IDBFactory(),
      databaseName: "no-locks-db",
    });
  } catch (e) {
    refused = e;
  }
  expect(refused).toBeInstanceOf(StorageError);
  expect((refused as StorageError).code).toBe("SCP-STORAGE-8018");
});

/**
 * A lock another context steals fails the instance closed: its next call
 * throws `SCP-STORAGE-8018`, and none of its later writes is flushed.
 *
 * Mutant: the adapter ignores the lost lock; the write after the steal lands.
 */
test("a stolen lock fails the instance closed", async () => {
  const factory = new IDBFactory();
  const origin = new FakeLocks();
  const dbName = "stolen-db";
  const storage = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: dbName,
  });
  origin.steal(`scp-client-store/${dbName}`);
  // The holder learns of the steal when its lock request rejects.
  await new Promise((resolve) => setTimeout(resolve, 0));
  let thrown: unknown;
  try {
    storage.set("scp-client/ctx/a", bytes(1), rev(bytes(1)));
  } catch (e) {
    thrown = e;
  }
  expect((thrown as StorageError).code).toBe("SCP-STORAGE-8018");
  await storage.close();
  const reopened = await IndexedDbStorage.open({
    locks: origin.manager,
    indexedDB: factory,
    databaseName: dbName,
  });
  expect(reopened.get("scp-client/ctx/a")).toBeUndefined();
  await reopened.close();
});

/**
 * Both shipped adapters pass the conformance check an embedder's adapter must
 * pass: two holders of one IndexedDB database (two opens over one origin), and
 * two clients over one `InMemoryStorage` object.
 *
 * Mutant: `claim` answers `true` without reading the flag; the check's second
 * claim of a held object takes it.
 */
test("IndexedDbStorage passes the storage conformance check", async () => {
  const factory = new IDBFactory();
  const origin = new FakeLocks();
  await checkJsStorageConformance({
    open: () =>
      IndexedDbStorage.open({
        locks: origin.manager,
        indexedDB: factory,
        databaseName: "conformance-db",
      }),
    close: (holder: JsStorage) => (holder as IndexedDbStorage).close(),
  });
});

test("InMemoryStorage passes the storage conformance check", async () => {
  const store = new InMemoryStorage();
  await checkJsStorageConformance({
    open: async () => store,
    close: async () => {},
  });
});

test("InMemoryStorage putIf lands only over the revision it holds", () => {
  const storage = new InMemoryStorage();
  storage.set("k", bytes(1), rev(bytes(1)));
  expect(storage.putIf("k", undefined, bytes(2), rev(bytes(2)))).toBe(false);
  expect(storage.putIf("k", rev(bytes(1)), bytes(2), rev(bytes(2)))).toBe(true);
  storage.delete("k");
  expect(storage.putIf("k", rev(bytes(2)), bytes(3), rev(bytes(3)))).toBe(false);
  expect(storage.putIf("k", undefined, bytes(3), rev(bytes(3)))).toBe(true);
  expect(storage.get("k")).toEqual(bytes(3));
  expect(storage.putIf("k", rev(bytes(2)), undefined, undefined)).toBe(false);
  expect(storage.putIf("k", rev(bytes(3)), undefined, undefined)).toBe(true);
  expect(storage.get("k")).toBeUndefined();
});
