/**
 * {@link WebSocketNodeSocketPort} — the browser-default {@link JsNodeSocketPort}:
 * one `WebSocket` per socket the node-list refresh opens
 * (`09-security-model.md` §9.6.3, "The fetch").
 *
 * Each socket's inbound frames go to `onFrame` with the id it was opened
 * under, and its close or error to `onEnded(id)`. The port holds no timer:
 * the client owns each page's deadline and each source's walk bound
 * (`09-security-model.md` §9.18.17), and closes a socket through
 * {@link close} when it drops the source. A socket the client closes
 * reports no end. {@link closeAll} closes every socket and detaches the
 * handlers, so a closed port delivers nothing.
 */

import type { JsNodeSocketPort, JsSocket } from "./types";
import type { WebSocketLike } from "./websocket-relay-socket";

/** WebSocket `readyState` for an OPEN connection. */
const WS_OPEN = 1;

/** Where the port delivers each socket's frames and its end. */
export interface NodeSocketHandlers {
  /** One binary frame the socket opened under `socket` received. */
  readonly onFrame: (socket: bigint, frame: Uint8Array) => void;
  /** The socket opened under `socket` closed or failed. */
  readonly onEnded: (socket: bigint) => void;
}

/** Options for {@link WebSocketNodeSocketPort}. */
export interface WebSocketNodeSocketPortOptions {
  /** Creates a {@link WebSocketLike} for `url`. Defaults to the global `WebSocket`. */
  readonly createWebSocket?: (url: string) => WebSocketLike;
}

/** One open node socket. */
interface NodeSocketEntry {
  readonly ws: WebSocketLike;
  /** Frames sent before the socket opened, in order. */
  readonly queued: Uint8Array[];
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
  readonly #createWebSocket: (url: string) => WebSocketLike;
  readonly #sockets = new Map<bigint, NodeSocketEntry>();
  #handlers: NodeSocketHandlers | undefined;
  #closed = false;

  constructor(options: WebSocketNodeSocketPortOptions = {}) {
    this.#createWebSocket = options.createWebSocket ?? defaultWebSocketFactory;
  }

  /** Wires the client's handlers; call once, before the client's first refresh. */
  attach(handlers: NodeSocketHandlers): void {
    this.#handlers = handlers;
  }

  open(url: string, socket: bigint): JsSocket {
    if (this.#closed) {
      throw new Error("WebSocketNodeSocketPort is closed");
    }
    if (!this.#handlers) {
      throw new Error("WebSocketNodeSocketPort.open before attach");
    }
    const ws = this.#createWebSocket(url);
    ws.binaryType = "arraybuffer";
    const entry: NodeSocketEntry = { ws, queued: [] };
    this.#sockets.set(socket, entry);
    ws.onopen = () => {
      for (const frame of entry.queued.splice(0)) {
        ws.send(frame);
      }
    };
    ws.onmessage = (event) => {
      const frame = frameBytes(event.data);
      if (frame && this.#sockets.get(socket) === entry) {
        this.#handlers?.onFrame(socket, frame);
      }
    };
    const ended = (): void => {
      if (this.#sockets.get(socket) === entry) {
        this.#sockets.delete(socket);
        this.#handlers?.onEnded(socket);
      }
    };
    ws.onclose = ended;
    ws.onerror = ended;
    return {
      send: (frame: Uint8Array): void => {
        if (this.#sockets.get(socket) !== entry) {
          throw new Error("the node socket is closed");
        }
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
      this.#sockets.delete(socket);
      entry.ws.close();
    }
  }

  /**
   * Closes every open socket, detaches the handlers and refuses every later
   * {@link open}: the port then holds no reference to the client and
   * delivers no frame or end. Closing twice does nothing more.
   */
  closeAll(): void {
    this.#closed = true;
    this.#handlers = undefined;
    const entries = [...this.#sockets.values()];
    this.#sockets.clear();
    for (const entry of entries) {
      entry.ws.close();
    }
  }
}
