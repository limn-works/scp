/**
 * Two holders of one store, through `ScpBrowserClient` over the REAL built wasm
 * (`17-persistence-and-storage.md` §17.6, "Browser Clients Run Storage
 * In-Process"). Alice's state, her sender-key generation included, is
 * single-use: two holders that both sent from it would release two ciphertexts
 * under one generation. The test drives every step in order and checks that
 * the second holder sends nothing and changes nothing in the store, that Bob
 * receives exactly the one message the holder sent, and that the store passes
 * to the next holder only once the first has closed.
 *
 * Mutant (the head before this rule): `IndexedDbStorage.open` takes no lock and
 * the client claims nothing; the second open and the second client both
 * succeed, and the second client's send releases a second ciphertext.
 */

import { beforeAll, expect, test } from "bun:test";
import { IDBFactory } from "fake-indexeddb";
import {
  IndexedDbStorage,
  InMemoryStorage,
  type JsStorage,
  type ReceivedEvent,
  ScpBrowserClient,
  type SenderKeyDistribution,
  StorageError,
} from "../src/index";
import { FakeLocks } from "./support/fake-locks";
import { loadRealWasm } from "./support/load-wasm";
import { stubCustody } from "./support/stubs";
import { MockWebSocket, TestRelay } from "./support/test-relay";

const CTX = "ctx-one-holder";
const ALICE = "did:key:z6MkAliceOneHolderFixtureKeyAAAAAAAAAAAAAAA";
const BOB = "did:key:z6MkBobOneHolderFixtureKeyBBBBBBBBBBBBBBBBBB";

beforeAll(async () => {
  await loadRealWasm();
});

/** Connects a client over `storage` and a fresh MockWebSocket, then opens it. */
async function connect(
  relay: TestRelay,
  did: string,
  storage: JsStorage,
): Promise<ScpBrowserClient> {
  let ws: MockWebSocket | undefined;
  const client = await ScpBrowserClient.connect({
    custody: stubCustody(did),
    storage,
    url: "ws://relay.test",
    createWebSocket: () => {
      ws = new MockWebSocket(relay);
      return ws;
    },
    reconnect: { enabled: false },
  });
  if (ws === undefined) {
    throw new Error("connect() did not build its WebSocket");
  }
  ws.open();
  return client;
}

/** Hands each sender-key distribution to its target. */
function deliver(
  distributions: SenderKeyDistribution[],
  alice: ScpBrowserClient,
  bob: ScpBrowserClient,
): void {
  for (const d of distributions) {
    (d.targetDid === ALICE ? alice : bob).receiveMessage(CTX, d.ciphertext);
  }
}

/** Every key and value in `storage`, for comparing it before and after. */
function contents(storage: JsStorage): Map<string, Uint8Array> {
  const out = new Map<string, Uint8Array>();
  for (const key of storage.listKeys("")) {
    const value = storage.get(key);
    if (value !== undefined) {
      out.set(key, value.slice());
    }
  }
  return out;
}

function messages(events: ReceivedEvent[]): Uint8Array[] {
  return events.flatMap((e) => (e.kind === "MessageReceived" ? [e.payload] : []));
}

/** Runs `step` and returns the `StorageError` code it threw. */
async function refusalCode(step: () => Promise<unknown>): Promise<string> {
  try {
    await step();
  } catch (e) {
    expect(e).toBeInstanceOf(StorageError);
    return (e as StorageError).code;
  }
  throw new Error("the second holder was admitted");
}

test("a second holder of an IndexedDB store sends nothing, and the next holder sends once the first closes", async () => {
  const relay = new TestRelay();
  const factory = new IDBFactory();
  const origin = new FakeLocks();
  const open = () =>
    IndexedDbStorage.open({ locks: origin.manager, indexedDB: factory, databaseName: "alice" });

  const aliceStore = await open();
  const alice = await connect(relay, ALICE, aliceStore);
  const bob = await connect(relay, BOB, new InMemoryStorage());
  alice.createContext(CTX);
  const add = alice.addMember(CTX, bob.generateKeyPackageForJoin(CTX));
  const bobDists = bob.joinContextEncrypted(CTX, add.welcome, add.eventLog, add.wrappingKeys);
  deliver(add.senderKeyDistributions, alice, bob);
  deliver(bobDists, alice, bob);
  relay.pump();
  alice.drainEvents(CTX);
  bob.drainEvents(CTX);
  await aliceStore.flushed();
  const before = contents(aliceStore);

  // Another tab, a worker, or a second open in this tab: refused at open.
  expect(await refusalCode(open)).toBe("SCP-STORAGE-8018");
  // A second client over the same object: refused when it is built.
  expect(await refusalCode(() => connect(relay, ALICE, aliceStore))).toBe("SCP-STORAGE-8018");
  expect(contents(aliceStore)).toEqual(before);

  const first = new TextEncoder().encode("from the one holder");
  alice.sendMessage(CTX, first);
  relay.pump();
  expect(messages(bob.drainEvents(CTX))).toEqual([first]);

  alice.close();
  await aliceStore.close();
  const nextStore = await open();
  const next = await connect(relay, ALICE, nextStore);
  expect(next.contextStatus(CTX)).toBe("live");
  const second = new TextEncoder().encode("from the next holder");
  next.sendMessage(CTX, second);
  relay.pump();
  expect(messages(bob.drainEvents(CTX))).toEqual([second]);
  next.close();
  await nextStore.close();
  bob.close();
});

test("a second client over one InMemoryStorage object is refused until the first closes", async () => {
  const relay = new TestRelay();
  const storage = new InMemoryStorage();
  const alice = await connect(relay, ALICE, storage);
  alice.createContext(CTX);
  const before = contents(storage);

  expect(await refusalCode(() => connect(relay, ALICE, storage))).toBe("SCP-STORAGE-8018");
  expect(contents(storage)).toEqual(before);

  alice.close();
  const next = await connect(relay, ALICE, storage);
  expect(next.contextStatus(CTX)).toBe("live");
  next.close();
});
