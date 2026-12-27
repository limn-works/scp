/**
 * Unit tests for {@link WebSocketNodeSocketPort} against a controllable
 * WebSocket double, with no wasm: `open` dials the URL, a socket's frames
 * and its end reach the handlers with the id it was opened under, the port
 * holds no timer, `close(id)` closes that socket alone and reports no end,
 * and `closeAll` closes every socket and delivers nothing after.
 */

import { expect, test } from "bun:test";
import { type WebSocketLike, WebSocketNodeSocketPort } from "../src/index";

const WS_CONNECTING = 0;
const WS_OPEN = 1;
const WS_CLOSED = 3;

class StubWebSocket implements WebSocketLike {
  readyState = WS_CONNECTING;
  binaryType = "blob";
  onopen: (() => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  readonly sent: Uint8Array[] = [];
  closed = false;

  constructor(readonly url: string) {}

  open(): void {
    this.readyState = WS_OPEN;
    this.onopen?.();
  }

  deliver(bytes: Uint8Array): void {
    this.onmessage?.({ data: bytes.slice().buffer });
  }

  send(data: ArrayBufferView): void {
    this.sent.push(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
  }

  close(): void {
    this.closed = true;
    this.readyState = WS_CLOSED;
    this.onclose?.();
  }
}

function harness() {
  const sockets: StubWebSocket[] = [];
  const frames: [bigint, Uint8Array][] = [];
  const ends: bigint[] = [];
  const port = new WebSocketNodeSocketPort({
    createWebSocket: (url) => {
      const ws = new StubWebSocket(url);
      sockets.push(ws);
      return ws;
    },
  });
  port.attach({
    onFrame: (id, frame) => frames.push([id, frame]),
    onEnded: (id) => ends.push(id),
  });
  return { port, sockets, frames, ends };
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

test("open dials the URL and flushes frames sent before the socket opened", () => {
  const { port, sockets } = harness();
  const sink = port.open("wss://n.example.com/scp/v1", 4n);
  expect(sockets[0]?.url).toBe("wss://n.example.com/scp/v1");
  expect(sockets[0]?.binaryType).toBe("arraybuffer");
  sink.send(new Uint8Array([1, 2]));
  expect(sockets[0]?.sent.length).toBe(0);
  sockets[0]?.open();
  expect(sockets[0]?.sent).toEqual([new Uint8Array([1, 2])]);
  sink.send(new Uint8Array([3]));
  expect(sockets[0]?.sent.length).toBe(2);
  port.close(4n);
});

test("a frame reaches onFrame with the id the socket was opened under", () => {
  const { port, sockets, frames } = harness();
  port.open("wss://a.example.com/scp/v1", 7n);
  port.open("wss://b.example.com/scp/v1", 8n);
  sockets[1]?.deliver(new Uint8Array([9]));
  expect(frames).toEqual([[8n, new Uint8Array([9])]]);
  port.close(7n);
  port.close(8n);
});

test("a close or an error reaches onEnded", () => {
  const { port, sockets, ends } = harness();
  port.open("wss://a.example.com/scp/v1", 1n);
  port.open("wss://b.example.com/scp/v1", 2n);
  sockets[0]?.close();
  sockets[1]?.onerror?.();
  expect(ends).toEqual([1n, 2n]);
});

test("a socket left waiting is never ended by the port", async () => {
  const { port, sockets, ends } = harness();
  const sink = port.open("wss://n.example.com/scp/v1", 3n);
  sockets[0]?.open();
  sink.send(new Uint8Array([1]));
  await sleep(30);
  expect(sockets[0]?.closed).toBe(false);
  expect(ends).toEqual([]);
  port.close(3n);
});

test("closeAll closes every socket, refuses open, and delivers nothing after", () => {
  const { port, sockets, frames, ends } = harness();
  port.open("wss://a.example.com/scp/v1", 1n);
  port.open("wss://b.example.com/scp/v1", 2n);
  port.closeAll();
  expect(sockets.every((ws) => ws.closed)).toBe(true);
  sockets[0]?.deliver(new Uint8Array([9]));
  sockets[1]?.onerror?.();
  expect(frames).toEqual([]);
  expect(ends).toEqual([]);
  expect(() => port.open("wss://c.example.com/scp/v1", 3n)).toThrow();
  expect(sockets.length).toBe(2);
});

test("close(id) closes that socket alone and reports no end", () => {
  const { port, sockets, ends } = harness();
  port.open("wss://a.example.com/scp/v1", 1n);
  port.open("wss://b.example.com/scp/v1", 2n);
  port.close(1n);
  expect(sockets[0]?.closed).toBe(true);
  expect(sockets[1]?.closed).toBe(false);
  expect(ends).toEqual([]);
  port.close(2n);
});
