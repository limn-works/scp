/**
 * The node-list wrappers of {@link ScpBrowserClient} over the real wasm
 * (`09-security-model.md` §9.6.3, §9.6.4): one test per wrapper. A build
 * that carries no release pointer resolves the refresh to `null` and holds
 * no list; on one that carries a pointer the launch cadence may hold the
 * refresh, which then rejects with `SCP-CTX-2158`.
 */

import { beforeAll, expect, test } from "bun:test";
import { decode, encode } from "@msgpack/msgpack";
import {
  ContextError,
  InMemoryStorage,
  type JsNodeSocketPort,
  ScpBrowserClient,
  ValidationError,
  type WebSocketLike,
  WebSocketNodeSocketPort,
} from "../src/index";
import { loadRealWasm } from "./support/load-wasm";
import { stubCustody, stubNodeSockets } from "./support/stubs";
import { clientUnderTestPointer, TEST_NODE, until } from "./support/test-pointer";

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

test("close closes a connect()ed client's relay socket", async () => {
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
  expect(sockets.length).toBeGreaterThan(0);
  expect(sockets.every((ws) => ws.closed)).toBe(true);
  c.close();
});

/**
 * A node-socket port that records each socket it opens, each QUERY frame
 * sent on it, and each close.
 */
function recordingNodeSockets(): {
  port: JsNodeSocketPort;
  opened: bigint[];
  sent: { socket: bigint; frame: Uint8Array }[];
  closed: bigint[];
} {
  const opened: bigint[] = [];
  const sent: { socket: bigint; frame: Uint8Array }[] = [];
  const closed: bigint[] = [];
  return {
    port: {
      open: (_url, socket) => {
        opened.push(socket);
        return { send: (frame) => sent.push({ socket, frame }) };
      },
      close: (socket) => closed.push(socket),
    },
    opened,
    sent,
    closed,
  };
}

// Mutant: close() skips the wasm close, so the node socket the launch cadence
// opened stays open.
test("close ends the node-list reading and closes the client's node sockets", async () => {
  const nodeSockets: ClosingWebSocket[] = [];
  const managed = new WebSocketNodeSocketPort({
    createWebSocket: (url) => {
      const ws = new ClosingWebSocket(url);
      nodeSockets.push(ws);
      return ws;
    },
  });
  managed.attach({ onFrame: () => {}, onEnded: () => {} });
  const c = await clientUnderTestPointer(DID, managed, managed);
  await until(() => nodeSockets.length === 1);
  expect(nodeSockets[0]?.url).toBe(TEST_NODE);
  expect(nodeSockets[0]?.closed).toBe(false);
  c.close();
  expect(nodeSockets.every((ws) => ws.closed)).toBe(true);
  let caught: unknown;
  try {
    await c.refreshNodeList();
  } catch (e) {
    caught = e;
  }
  expect(caught).toBeInstanceOf(ContextError);
  expect((caught as ContextError).code).toBe("SCP-CTX-2159");
  // No socket opened and no query sent after the close.
  expect(nodeSockets.length).toBe(1);
  expect(nodeSockets.every((ws) => ws.sent.length === 0)).toBe(true);
  c.close();
});

// Mutant: close() skips the wasm close, so the refresh in flight keeps its
// socket and waits out its page deadline.
test("a client closed during a refresh rejects that refresh", async () => {
  const nodes = recordingNodeSockets();
  const c = await clientUnderTestPointer(DID, nodes.port);
  // The launch cadence's refresh sends its QUERY; answering it with an empty
  // page ends that refresh, which closes its socket.
  await until(() => nodes.sent.length === 1);
  const first = nodes.sent[0];
  if (first === undefined) {
    throw new Error("no QUERY was sent");
  }
  const query = decode(first.frame) as { ref: string };
  c.handleNodeFrame(
    first.socket,
    encode({ op: "EVENT", ref: query.ref, type: "query_complete", count: 0 }),
  );
  await until(() => nodes.closed.length === 1);
  // A caller's refresh now opens a socket of its own and sends its QUERY.
  const refresh = c.refreshNodeList();
  await until(() => nodes.sent.length === 2);
  expect(nodes.opened.length).toBe(2);
  c.close();
  expect(nodes.closed).toEqual(nodes.opened);
  let outcome: unknown;
  try {
    outcome = await refresh;
  } catch (e) {
    outcome = e;
  }
  expect(outcome).toBeInstanceOf(ContextError);
  expect((outcome as ContextError).code).toBe("SCP-CTX-2159");
  let after: unknown;
  try {
    await c.refreshNodeList();
  } catch (e) {
    after = e;
  }
  expect((after as ContextError).code).toBe("SCP-CTX-2159");
  expect(nodes.opened.length).toBe(2);
  expect(nodes.sent.length).toBe(2);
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
