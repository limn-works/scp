/**
 * {@link WebSocketNodeSocketPort} — the browser-default {@link JsNodeSocketPort}:
 * one `WebSocket` per socket the node-list refresh opens
 * (`09-security-model.md` §9.6.3, "The fetch").
 *
 * Each socket's inbound frames go to `onFrame` with the id it was opened
 * under, its close or error to `onEnded(id, "closed")`, and a page that waits
 * past the deadline to `onEnded(id, "timeout")` after the port closes the
 * socket. The deadline is the wasm export `nodePageDeadlineMs()`
 * (`RESOLUTION_SOURCE_DEADLINE_SECS`), so this module holds no protocol
 * constant. A socket the client closes through {@link close} reports no end.
 */

import type { JsNodeSocketPort, JsSocket, NodeSocketEnd } from "./types";
import type { WebSocketLike } from "./websocket-relay-socket";

/** WebSocket `readyState` for an OPEN connection. */
const WS_OPEN = 1;

/** Where the port delivers each socket's frames and its end. */
export interface NodeSocketHandlers {
  /** One binary frame the socket opened under `socket` received. */
  readonly onFrame: (socket: bigint, frame: Uint8Array) => void;
  /** The socket opened under `socket` ended. */
  readonly onEnded: (socket: bigint, end: NodeSocketEnd) => void;
}

/** Options for {@link WebSocketNodeSocketPort}. */
export interface WebSocketNodeSocketPortOptions {
  /** How long a page may wait for its node, in milliseconds (`nodePageDeadlineMs()`). */
  readonly deadlineMs: number;
  /** Creates a {@link WebSocketLike} for `url`. Defaults to the global `WebSocket`. */
  readonly createWebSocket?: (url: string) => WebSocketLike;
}

/** One open node socket. */
interface NodeSocketEntry {
  readonly ws: WebSocketLike;
  /** Frames sent before the socket opened, in order. */
  readonly queued: Uint8Array[];
  deadline: ReturnType<typeof setTimeout> | undefined;
}

function frameBytes(data: unknown): Uint8Array | undefined {
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return undefined;
}

function defaultWebSocketFactory(url: string): WebSocketLike {
  const Ctor = (globalThis as { WebSocket?: new (url: string) => WebSocketLike }).WebSocket;
  if (!Ctor) {
    throw new Error("no global WebSocket is available — pass options.createWebSocket");
  }
  return new Ctor(url);
}

export class WebSocketNodeSocketPort implements JsNodeSocketPort {
  readonly #deadlineMs: number;
  readonly #createWebSocket: (url: string) => WebSocketLike;
  readonly #sockets = new Map<bigint, NodeSocketEntry>();
  #handlers: NodeSocketHandlers | undefined;

  constructor(options: WebSocketNodeSocketPortOptions) {
    this.#deadlineMs = options.deadlineMs;
    this.#createWebSocket = options.createWebSocket ?? defaultWebSocketFactory;
  }

  /** Wires the client's handlers; call once, before the client's first refresh. */
  attach(handlers: NodeSocketHandlers): void {
    this.#handlers = handlers;
  }

  open(url: string, socket: bigint): JsSocket {
    const handlers = this.#handlers;
    if (!handlers) {
      throw new Error("WebSocketNodeSocketPort.open before attach");
    }
    const ws = this.#createWebSocket(url);
    ws.binaryType = "arraybuffer";
    const entry: NodeSocketEntry = { ws, queued: [], deadline: undefined };
    this.#sockets.set(socket, entry);
    ws.onopen = () => {
      for (const frame of entry.queued.splice(0)) {
        ws.send(frame);
      }
    };
    ws.onmessage = (event) => {
      const frame = frameBytes(event.data);
      if (frame && this.#sockets.get(socket) === entry) {
        this.#arm(socket, entry);
        handlers.onFrame(socket, frame);
      }
    };
    const ended = (): void => {
      if (this.#sockets.get(socket) === entry) {
        this.#forget(socket, entry);
        handlers.onEnded(socket, "closed");
      }
    };
    ws.onclose = ended;
    ws.onerror = ended;
    return {
      send: (frame: Uint8Array): void => {
        if (this.#sockets.get(socket) !== entry) {
          throw new Error("the node socket is closed");
        }
        this.#arm(socket, entry);
        if (ws.readyState === WS_OPEN) {
          ws.send(frame);
        } else {
          entry.queued.push(frame);
        }
      },
    };
  }

  close(socket: bigint): void {
    const entry = this.#sockets.get(socket);
    if (entry) {
      this.#forget(socket, entry);
      entry.ws.close();
    }
  }

  /** Restarts `entry`'s page deadline. */
  #arm(socket: bigint, entry: NodeSocketEntry): void {
    clearTimeout(entry.deadline);
    entry.deadline = setTimeout(() => {
      if (this.#sockets.get(socket) === entry) {
        this.#forget(socket, entry);
        entry.ws.close();
        this.#handlers?.onEnded(socket, "timeout");
      }
    }, this.#deadlineMs);
  }

  #forget(socket: bigint, entry: NodeSocketEntry): void {
    clearTimeout(entry.deadline);
    this.#sockets.delete(socket);
  }
}
