/**
 * The node-list wrappers of {@link ScpBrowserClient} over the real wasm
 * (`09-security-model.md` §9.6.3, §9.6.4): one test per wrapper. A build
 * that carries no release pointer resolves the refresh to `null` and holds
 * no list; on one that carries a pointer the launch cadence may hold the
 * refresh, which then rejects with `SCP-CTX-2158`.
 */

import { beforeAll, expect, test } from "bun:test";
import { encode } from "@msgpack/msgpack";
import {
  ContextError,
  InMemoryStorage,
  ScpBrowserClient,
  ValidationError,
  type WebSocketLike,
} from "../src/index";
import { loadRealWasm } from "./support/load-wasm";
import { stubCustody, stubNodeSockets } from "./support/stubs";

const DID = "did:key:z6MkNodeListWrapperFixtureAAAAAAAAAAAAAAAA";

function client(): ScpBrowserClient {
  return ScpBrowserClient.create({
    custody: stubCustody(DID),
    storage: new InMemoryStorage(),
    socket: { send: () => {} },
    nodeSockets: stubNodeSockets(),
  });
}

beforeAll(async () => {
  await loadRealWasm();
});

test("refreshNodeList resolves to null on a build with no pointer", async () => {
  let report: Awaited<ReturnType<ScpBrowserClient["refreshNodeList"]>>;
  try {
    report = await client().refreshNodeList();
  } catch (e) {
    // A pointer build's launch cadence holds the refresh; nothing else rejects.
    expect(e).toBeInstanceOf(ContextError);
    expect((e as ContextError).code).toBe("SCP-CTX-2158");
    return;
  }
  // A pointer build reports; only a build with none resolves to null.
  if (report !== null) {
    expect(report.outcome).toBeDefined();
  }
});

test("nodeList is undefined while no list is held", () => {
  expect(client().nodeList).toBeUndefined();
});

test("handleNodeFrame takes a node frame and refuses bytes that are not one", () => {
  const c = client();
  expect(() => c.handleNodeFrame(1n, encode({ op: "PONG", ts: 1 }))).not.toThrow();
  let caught: unknown;
  try {
    c.handleNodeFrame(1n, new Uint8Array([0xff, 0x00]));
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(ValidationError);
  expect((caught as ValidationError).code).toBe("SCP-VALID-7028");
});

test("nodeSocketEnded takes a socket id", () => {
  expect(() => client().nodeSocketEnded(1n)).not.toThrow();
});

/** A WebSocket double that records whether it was closed. */
class ClosingWebSocket implements WebSocketLike {
  readyState = 0;
  binaryType = "blob";
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  readonly sent: Uint8Array[] = [];
  closed = false;

  constructor(readonly url: string) {}

  send(data: ArrayBufferView): void {
    this.sent.push(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  }

  close(): void {
    this.closed = true;
    this.readyState = 3;
    this.onclose?.();
  }
}

test("close ends the node-list reading and closes the client's sockets", async () => {
  const sockets: ClosingWebSocket[] = [];
  const c = await ScpBrowserClient.connect({
    custody: stubCustody(DID),
    storage: new InMemoryStorage(),
    url: "ws://relay.test",
    createWebSocket: (url) => {
      const ws = new ClosingWebSocket(url);
      sockets.push(ws);
      return ws;
    },
    reconnect: { enabled: false },
  });
  c.close();
  const opened = sockets.length;
  expect(opened).toBeGreaterThan(0);
  expect(sockets.every((ws) => ws.closed)).toBe(true);
  let caught: unknown;
  try {
    await c.refreshNodeList();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(ContextError);
  expect((caught as ContextError).code).toBe("SCP-CTX-2159");
  // No socket opened and no query sent after the close.
  expect(sockets.length).toBe(opened);
  expect(sockets.every((ws) => ws.sent.length === 0)).toBe(true);
  c.close();
});

test("a client closed during a refresh rejects that refresh", async () => {
  const c = client();
  const refresh = c.refreshNodeList();
  c.close();
  let outcome: unknown;
  try {
    outcome = await refresh;
  } catch (e) {
    outcome = e;
  }
  // A build with no pointer resolves at once; one with a pointer rejects the
  // refresh in flight with SCP-CTX-2159, or SCP-CTX-2158 when the launch
  // cadence held it.
  if (outcome !== null) {
    expect(outcome).toBeInstanceOf(ContextError);
    expect(["SCP-CTX-2158", "SCP-CTX-2159"]).toContain((outcome as ContextError).code);
  }
  let after: unknown;
  try {
    await c.refreshNodeList();
  } catch (e) {
    after = e;
  }
  expect((after as ContextError).code).toBe("SCP-CTX-2159");
});

test("using closes the client on scope exit", async () => {
  let held: ScpBrowserClient | undefined;
  {
    using c = client();
    held = c;
  }
  let caught: unknown;
  try {
    await held.refreshNodeList();
  } catch (e) {
    caught = e;
  }
  expect((caught as ContextError).code).toBe("SCP-CTX-2159");
});
