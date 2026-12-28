/**
 * {@link ScpBrowserClient} — the in-browser SCP participant façade over the
 * wasm-bindgen `WasmScpClient` (ADR-057 Slice 3).
 *
 * The full MLS protocol runs in-tab over `scp-client-wasm`; this façade marshals
 * every wasm export into idiomatic TS (flat result objects, `bigint` for the u64
 * observers, typed `ScpError`s) and owns the relay transport wiring. It is a
 * capability SUBSET — no governance / economy / saga coordination / media / DHT /
 * broadcast hosting (the `scp-runtime` scope fence). Those live in the
 * full-capability NAPI tier (`@limn-works/scp-ts`), never in-browser.
 */

import type { JsKeyCustody, JsNodeSocketPort, JsSocket, JsStorage } from "./adapters/types";
import { WebSocketNodeSocketPort } from "./adapters/websocket-node-socket-port";
import {
  WebSocketRelaySocket,
  type WebSocketRelaySocketOptions,
} from "./adapters/websocket-relay-socket";
import { InvalidGrant, mapBridgeError, type ScpError, ValidationError } from "./errors";
import type {
  AddMemberOutput,
  ContextStatus,
  NodeList,
  NodeListRefresh,
  ReceivedEvent,
  ReceiveOutput,
  SenderKeyDistribution,
} from "./types";
import wasmInit, {
  type InitInput,
  scp_init,
  scp_version,
  type WasmAddMemberOutput,
  type WasmNodeListRefresh,
  type WasmReceivedEvent,
  type WasmReceiveOutput,
  WasmScpClient,
  type WasmSenderKeyDistribution,
  outletStreamComputeCaveatsBinding as wasmComputeCaveatsBinding,
  outletStreamComputeCreditPreimage as wasmComputeCreditPreimage,
  mlkem1024p384Decapsulate as wasmMlkemDecapsulate,
  mlkem1024p384PublicKey as wasmMlkemPublicKey,
  outletStreamSignCredit as wasmSignCredit,
  outletStreamVerifyChunkSignature as wasmVerifyChunkSignature,
} from "./wasm/scp_client_wasm.js";

/**
 * The wasm source accepted by {@link initScp} and {@link ScpBrowserConnectOptions.wasmModule}:
 * a `WebAssembly.Module`, bytes, a URL, a `Request`, or a `Response`. Re-exported
 * so callers can name the type of the wasm source they supply.
 */
export type { InitInput } from "./wasm/scp_client_wasm.js";

// ---------------------------------------------------------------------------
// One-time wasm initialization
// ---------------------------------------------------------------------------

let initialized = false;
let initPromise: Promise<void> | undefined;

/**
 * Loads and initializes the wasm module, installing the redacting panic hook.
 *
 * Call once before constructing any client. {@link ScpBrowserClient.connect}
 * awaits it for you. Idempotent AND concurrency-safe: concurrent callers (e.g.
 * two `connect()`s racing at boot) share ONE in-flight initialization via a
 * promise latch — `wasmInit` is never double-invoked. Once complete it is a
 * no-op; the first call's `input` wins. If initialization fails the latch is
 * cleared so a later call can retry.
 *
 * @param input - Optional wasm source (a `WebAssembly.Module`, bytes, URL, or
 *   `Response`). Omit in the browser to load the `.wasm` sibling shipped
 *   alongside the bundle via `new URL(..., import.meta.url)`. An embedder that
 *   fetches the wasm itself (Workers, a custom loader) passes it here.
 */
export function initScp(input?: InitInput): Promise<void> {
  if (initialized) {
    return Promise.resolve();
  }
  if (!initPromise) {
    initPromise = (async () => {
      // Use the modern single-object init shape when an explicit source is given
      // (the raw-argument form is deprecated by wasm-bindgen); the no-arg default
      // path stays untouched so it resolves the shipped `.wasm` sibling.
      await wasmInit(input === undefined ? undefined : { module_or_path: input });
      // Redacting panic hook (never reads the panic payload — it may hold key
      // material or plaintext). Idempotent on the Rust side.
      scp_init();
      initialized = true;
    })().catch((error: unknown) => {
      // Clear the latch on failure so a subsequent call can re-attempt init
      // (e.g. after supplying a valid wasm source).
      initPromise = undefined;
      throw error;
    });
  }
  return initPromise;
}

/** Whether {@link initScp} has completed. */
export function isScpInitialized(): boolean {
  return initialized;
}

/** The wasm crate version string. Requires {@link initScp} to have completed. */
export function scpVersion(): string {
  assertInitialized();
  return scp_version();
}

function assertInitialized(): void {
  if (!initialized) {
    throw new ValidationError(
      "[SCP-VALID-7025] scp-ts-wasm is not initialized — await initScp() (or use ScpBrowserClient.connect, which awaits it) before constructing or using a client.",
      "SCP-VALID-7025",
    );
  }
}

// ---------------------------------------------------------------------------
// Wasm → flat-object marshalling
// ---------------------------------------------------------------------------

function marshalDistribution(d: WasmSenderKeyDistribution): SenderKeyDistribution {
  // Does NOT free — marshalDistributions owns freeing every child handle exactly
  // once, including on the error path (see its try/finally).
  return { targetDid: d.targetDid, ciphertext: d.ciphertext };
}

function marshalDistributions(ds: WasmSenderKeyDistribution[]): SenderKeyDistribution[] {
  try {
    return ds.map(marshalDistribution);
  } finally {
    // Free every child handle exactly once — including when a getter threw
    // mid-marshal, where later handles would otherwise leak (a bounded
    // linear-memory leak, not a UAF). Each handle is freed only here, so there is
    // no double-free.
    for (const d of ds) {
      d.free();
    }
  }
}

function marshalAddMemberOutput(o: WasmAddMemberOutput): AddMemberOutput {
  try {
    return {
      commit: o.commit,
      welcome: o.welcome,
      eventLog: o.eventLog,
      wrappingKeys: o.wrappingKeys,
      senderKeyDistributions: marshalDistributions(o.senderKeyDistributions),
    };
  } finally {
    o.free(); // free the parent handle on both the success and error paths
  }
}

function marshalReceiveOutput(o: WasmReceiveOutput): ReceiveOutput {
  try {
    return {
      application: o.application,
      senderKeyDistributions: marshalDistributions(o.senderKeyDistributions),
    };
  } finally {
    o.free();
  }
}

function marshalEvent(e: WasmReceivedEvent): ReceivedEvent {
  try {
    return { kind: e.kind, senderDid: e.senderDid, payload: e.payload };
  } finally {
    e.free();
  }
}

function marshalNodeListRefresh(report: WasmNodeListRefresh): NodeListRefresh {
  try {
    const { sequence, dropped } = report;
    return {
      outcome: report.outcome as NodeListRefresh["outcome"],
      ...(sequence === undefined ? {} : { sequence }),
      ...(dropped === undefined ? {} : { dropped }),
      rejected: report.rejected,
      unexhausted: report.unexhausted,
      unresolved: report.unresolved,
    };
  } finally {
    report.free();
  }
}

/** Runs a wasm call, re-throwing any thrown exception as a typed {@link ScpError}. */
function call<T>(fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    throw mapBridgeError(e);
  }
}

// ---------------------------------------------------------------------------
// Construction options
// ---------------------------------------------------------------------------

/** Ports and options shared by every construction path. */
interface ScpBrowserClientCommonOptions {
  /** On-device key custody (its bound DID becomes this participant's identity). */
  readonly custody: JsKeyCustody;
  /** Durable or ephemeral key/value storage (see the adapters). */
  readonly storage: JsStorage;
}

/** Options for {@link ScpBrowserClient.create} (an embedder-supplied socket). */
export interface ScpBrowserClientCreateOptions extends ScpBrowserClientCommonOptions {
  /**
   * The outbound relay socket. The embedder is responsible for pumping inbound
   * relay frames into {@link ScpBrowserClient.handleRelayFrame} and calling
   * {@link ScpBrowserClient.resubscribeAll} on every socket (re)open.
   */
  readonly socket: JsSocket;
  /**
   * The node-socket port the node-list refresh opens (`09-security-model.md`
   * §9.6.3). The embedder hands each node socket's frames to
   * {@link ScpBrowserClient.handleNodeFrame} and its end to
   * {@link ScpBrowserClient.nodeSocketEnded}. {@link WebSocketNodeSocketPort}
   * is the browser default; {@link ScpBrowserClient.connect} builds one itself.
   */
  readonly nodeSockets: JsNodeSocketPort;
}

/** Options for {@link ScpBrowserClient.connect} (managed WebSocket transport). */
export interface ScpBrowserConnectOptions
  extends ScpBrowserClientCommonOptions,
    WebSocketRelaySocketOptions {
  /**
   * Optional wasm source forwarded to {@link initScp} on first init. Omit in the
   * browser to load the shipped `.wasm` sibling.
   */
  readonly wasmModule?: InitInput;
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/**
 * The in-browser SCP participant client.
 *
 * Construct via {@link ScpBrowserClient.connect} (batteries-included WebSocket
 * transport) or {@link ScpBrowserClient.create} (bring-your-own `JsSocket`, e.g.
 * a Deno / Workers / `ws` embedder). Every method throws a typed
 * {@link ScpError} subclass on failure.
 */
export class ScpBrowserClient implements Disposable {
  readonly #inner: WasmScpClient;
  readonly #managedSocket: WebSocketRelaySocket | undefined;
  readonly #managedNodeSockets: WebSocketNodeSocketPort | undefined;

  private constructor(
    inner: WasmScpClient,
    managedSocket?: WebSocketRelaySocket,
    managedNodeSockets?: WebSocketNodeSocketPort,
  ) {
    this.#inner = inner;
    this.#managedSocket = managedSocket;
    this.#managedNodeSockets = managedNodeSockets;
  }

  /**
   * Constructs a client over an embedder-supplied outbound {@link JsSocket}.
   *
   * The embedder OWNS the inbound pump: on each relay `onmessage` it must call
   * {@link handleRelayFrame}, and on every socket (re)open it must call
   * {@link resubscribeAll} (else a reconnected/restored tab goes deaf — ADR-057
   * §Offline residual). For the batteries-included WebSocket path that wires this
   * automatically, use {@link connect} instead.
   *
   * Requires {@link initScp} to have completed.
   *
   * @throws {StorageError} `SCP-STORAGE-8018` when another client holds
   * `options.storage`; close that client first.
   */
  static create(options: ScpBrowserClientCreateOptions): ScpBrowserClient {
    assertInitialized();
    // Loud guard against a silent footgun: WebSocketRelaySocket is the MANAGED
    // transport for connect(), which performs the two-phase attach (wires the
    // inbound pump + reconnect). Passing it to create() leaves it unattached —
    // send() would throw "not open" forever and no inbound frame ever arrives.
    // Fail closed with a clear pointer rather than a silently-dead client.
    if (options.socket instanceof WebSocketRelaySocket) {
      throw new ValidationError(
        "[SCP-VALID-7026] WebSocketRelaySocket is the managed transport for " +
          "ScpBrowserClient.connect() (it wires the inbound pump + reconnect). Passing it " +
          "to create() leaves it unattached — send() would throw forever with no inbound " +
          "flow. Use ScpBrowserClient.connect({ custody, storage, url }) for the managed " +
          "transport, or pass your OWN JsSocket to create() and pump handleRelayFrame / " +
          "resubscribeAll from its onmessage / onopen yourself.",
        "SCP-VALID-7026",
      );
    }
    // A store another client holds refuses the build with `SCP-STORAGE-8018`.
    const inner = call(
      () =>
        new WasmScpClient(options.custody, options.storage, options.socket, options.nodeSockets),
    );
    return new ScpBrowserClient(inner);
  }

  /**
   * Constructs a client over a managed WebSocket relay transport and wires the
   * inbound pump (two-phase attach — resolves the circular construction: the
   * socket's `send` needs only the WebSocket, so it is built first; the pump
   * needs the client, so it is attached after).
   *
   * The pump wires `onopen → resubscribeAll` (fires on initial open AND every
   * reconnect — idempotent, best-effort), `onmessage → handleRelayFrame` (benign
   * drops return internally; a genuine error routes to `onError` and never kills
   * the pump), and `onclose → reconnect-with-backoff → re-fires onopen`.
   *
   * Awaits {@link initScp} for you.
   */
  static async connect(options: ScpBrowserConnectOptions): Promise<ScpBrowserClient> {
    await initScp(options.wasmModule);
    // Phase 1: the socket (its `send` needs only the WebSocket, not the client).
    const socket = new WebSocketRelaySocket(options);
    // The node-socket port, attached to the client before the client exists
    // would call it: the client's first refresh runs on the task queue, after
    // this function returns.
    const nodeSockets = new WebSocketNodeSocketPort(
      options.createWebSocket ? { createWebSocket: options.createWebSocket } : {},
    );
    // Phase 2: the wasm client over the socket-as-JsSocket.
    let inner: WasmScpClient;
    try {
      inner = new WasmScpClient(options.custody, options.storage, socket, nodeSockets);
    } catch (e) {
      // A store another client holds refuses the build with `SCP-STORAGE-8018`;
      // the transport built for it closes.
      socket.close();
      throw mapBridgeError(e);
    }
    const client = new ScpBrowserClient(inner, socket, nodeSockets);
    // The handlers hold the client weakly: an open node socket keeps its
    // handlers alive, and they must not keep a dropped client alive.
    const held = new WeakRef(client);
    nodeSockets.attach({
      onFrame: (id, frame) => {
        try {
          held.deref()?.handleNodeFrame(id, frame);
        } catch (e) {
          options.onError?.(mapBridgeError(e));
        }
      },
      onEnded: (id) => {
        try {
          held.deref()?.nodeSocketEnded(id);
        } catch (e) {
          options.onError?.(mapBridgeError(e));
        }
      },
    });
    // Phase 3: attach the pump now that the client exists. `onError` is spread
    // conditionally so an absent handler stays absent (exactOptionalPropertyTypes).
    socket.attach({
      onOpen: () => client.resubscribeAll(),
      onFrame: (frame) => client.handleRelayFrame(frame),
      ...(options.onError ? { onError: options.onError } : {}),
    });
    return client;
  }

  /** This participant's DID. */
  get did(): string {
    return this.#inner.did;
  }

  /**
   * Creates a new encrypted context with this participant as sole member.
   *
   * @throws {ContextError} `SCP-CTX-2083` if the id is already held.
   * @throws {CryptoError} on group-creation / leaf failure.
   * @throws {StorageError} `SCP-STORAGE-8010` if the snapshot write fails (poisons the context).
   */
  createContext(contextId: string): void {
    call(() => this.#inner.createContext(contextId));
  }

  /**
   * Generates a single-use `KeyPackage` so this participant can be added to
   * `contextId` by an existing member. Returns the public key-package bytes to
   * hand to the adder.
   */
  generateKeyPackageForJoin(contextId: string): Uint8Array {
    return call(() => this.#inner.generateKeyPackageForJoin(contextId));
  }

  /** Adds a member to `contextId` from their serialized `KeyPackage`. */
  addMember(contextId: string, keyPackageBytes: Uint8Array): AddMemberOutput {
    return call(() => marshalAddMemberOutput(this.#inner.addMember(contextId, keyPackageBytes)));
  }

  /**
   * Joins `contextId` from a Welcome, replaying the adder's event-log stream and
   * adopting its membership snapshot. Returns the sender-key distributions to
   * deliver to existing members.
   */
  joinContextEncrypted(
    contextId: string,
    welcomeBytes: Uint8Array,
    eventLogBytes: Uint8Array,
    wrappingKeysBytes: Uint8Array,
  ): SenderKeyDistribution[] {
    return call(() =>
      marshalDistributions(
        this.#inner.joinContextEncrypted(contextId, welcomeBytes, eventLogBytes, wrappingKeysBytes),
      ),
    );
  }

  /**
   * Encrypts an application message in `contextId` and fans it out over the
   * injected socket to every announced peer pseudonym (§9.10.4). No return value
   * — the ciphertext leaves via the socket, not the caller.
   *
   * @throws {ContextError} `SCP-CTX-2095` if no peer has announced a pseudonym yet (retryable).
   * @throws {TransportError} `SCP-TRANS-5005` if the socket rejects a frame.
   */
  sendMessage(contextId: string, plaintext: Uint8Array): void {
    call(() => this.#inner.sendMessage(contextId, plaintext));
  }

  /**
   * Feeds one inbound relay frame (the binary payload of a relay WebSocket
   * `onmessage`) into the driver. A frame for a routing id this client does not
   * track, or a self-echo, is dropped internally (not an error). The managed
   * {@link connect} transport calls this for you.
   */
  handleRelayFrame(frame: Uint8Array): void {
    call(() => this.#inner.handleRelayFrame(frame));
  }

  /**
   * Runs one node-list refresh now (`09-security-model.md` §9.6.3, "The
   * fetch"), beside the refresh the client runs at launch and once per
   * `SELF_OBSERVATION_INTERVAL`. Resolves to `null` in a build that carries no
   * release pointer, which fetches nothing (§9.6.4).
   *
   * @throws {ContextError} `SCP-CTX-2158` while another refresh runs.
   * @throws {ContextError} `SCP-CTX-2159` once the client is closed.
   * @throws {StorageError} `SCP-STORAGE-8010` when the list cannot be persisted.
   * @throws {StorageError} `SCP-STORAGE-8017` when the stored node list is not
   *   the one this client last read or wrote, which only a store that admits a
   *   second holder lets happen; the client then holds the stored list, and its
   *   next refresh starts from it.
   */
  async refreshNodeList(): Promise<NodeListRefresh | null> {
    let report: WasmNodeListRefresh | null;
    try {
      report = (await this.#inner.refreshNodeList()) as WasmNodeListRefresh | null;
    } catch (e) {
      throw mapBridgeError(e);
    }
    return report === null ? null : marshalNodeListRefresh(report);
  }

  /**
   * The node list this client holds, or `undefined` where it holds none or the
   * build carries no pointer.
   */
  get nodeList(): NodeList | undefined {
    const list = this.#inner.nodeList;
    if (list === undefined) {
      return undefined;
    }
    try {
      return { sequence: list.sequence, urls: list.urls };
    } finally {
      list.free();
    }
  }

  /**
   * Feeds one frame the node socket opened under `socket` received into the
   * client. Only the node-list page in flight on that socket takes it; it never
   * reaches the participant path. {@link connect} calls this for you.
   *
   * @throws {ValidationError} `SCP-VALID-7028` when the frame is not a node frame.
   */
  handleNodeFrame(socket: bigint, frame: Uint8Array): void {
    call(() => this.#inner.handleNodeFrame(socket, frame));
  }

  /**
   * Reports that the node socket opened under `socket` closed or failed. The
   * client owns every page deadline, so an embedder reports no timeout.
   * {@link connect} calls this for you.
   */
  nodeSocketEnded(socket: bigint): void {
    call(() => this.#inner.nodeSocketEnded(socket));
  }

  /**
   * Re-drives a `SUBSCRIBE` for every routing id this client tracks. Idempotent
   * and best-effort — it never throws. The managed {@link connect} transport
   * calls this from the WebSocket `onopen` on every (re)connect; an embedder
   * using {@link create} MUST call it from its own `onopen`.
   */
  resubscribeAll(): void {
    // The wasm surface is infallible here (returns `()`); the try/catch is
    // defense-in-depth so a best-effort re-subscribe never escapes to kill a pump.
    try {
      this.#inner.resubscribeAll();
    } catch {
      // Swallowed by contract: a failed re-subscribe is retried on the next onopen.
    }
  }

  /** Receives an inbound MLS message in `contextId` (out-of-band delivery path). */
  receiveMessage(contextId: string, ciphertext: Uint8Array): ReceiveOutput {
    return call(() => marshalReceiveOutput(this.#inner.receiveMessage(contextId, ciphertext)));
  }

  /** Drains all buffered receive events for `contextId` in FIFO order. */
  drainEvents(contextId: string): ReceivedEvent[] {
    return call(() => this.#inner.drainEvents(contextId).map(marshalEvent));
  }

  /** Closes and removes `contextId`, destroying its crypto state (forward secrecy). */
  closeContext(contextId: string): void {
    call(() => this.#inner.closeContext(contextId));
  }

  /**
   * Rotates this participant's §9.16 sender key and re-distributes it to every
   * member (§9.16.5). Returns the distributions to deliver.
   */
  rotateSenderKey(contextId: string): SenderKeyDistribution[] {
    return call(() => marshalDistributions(this.#inner.rotateSenderKey(contextId)));
  }

  /** The ids of every context this client holds (live and poisoned alike), sorted. */
  get contextIds(): string[] {
    return this.#inner.contextIds;
  }

  /** Whether `contextId` is `"live"`, `"poisoned"`, or `"absent"` (non-throwing). */
  contextStatus(contextId: string): ContextStatus {
    return this.#inner.contextStatus(contextId) as ContextStatus;
  }

  /** The member DIDs of `contextId`, or `undefined` if not held (or poisoned). */
  memberDids(contextId: string): string[] | undefined {
    return this.#inner.memberDids(contextId);
  }

  /** The event-log Merkle root (32 bytes) for `contextId`, or `undefined` if not held. */
  eventLogRoot(contextId: string): Uint8Array | undefined {
    return this.#inner.eventLogRoot(contextId);
  }

  /**
   * The event-log leaf count for `contextId` as a `bigint` (a u64 — never a lossy
   * `Number`), or `undefined` if not held.
   */
  eventLogLeafCount(contextId: string): bigint | undefined {
    return this.#inner.eventLogLeafCount(contextId);
  }

  /** The concatenated event-log leaf hashes (32 bytes each) for `contextId`, or `undefined`. */
  eventLogLeafHashes(contextId: string): Uint8Array | undefined {
    return this.#inner.eventLogLeafHashes(contextId);
  }

  /**
   * The MLS group epoch for `contextId` as a `bigint` (a u64 — never a lossy `Number`), or
   * `undefined` if the context is not held (or poisoned).
   *
   * Returns `undefined` for an absent/poisoned context — symmetric with the
   * sibling observers ({@link memberDids}, {@link eventLogRoot},
   * {@link eventLogLeafCount}, {@link eventLogLeafHashes}), which collapse
   * not-held/poisoned into `undefined` rather than throwing.
   */
  mlsEpoch(contextId: string): bigint | undefined {
    // Gate on the non-throwing status predicate so a not-held/poisoned context
    // yields `undefined` like the siblings, instead of the wasm surface's
    // `[SCP-CTX-2082]` / `[SCP-STORAGE-8013]` throw. Single-threaded driver, so
    // there is no status→epoch race.
    if (this.#inner.contextStatus(contextId) !== "live") {
      return undefined;
    }
    return call(() => this.#inner.mlsEpoch(contextId));
  }

  /**
   * Closes the managed transport (if this client was built via {@link connect}).
   * A no-op for a {@link create}d client with an embedder-owned socket. Does not
   * destroy context state — use {@link closeContext} for that.
   */
  disconnect(): void {
    this.#managedSocket?.close();
  }

  /**
   * Closes the client (`09-security-model.md` §9.6.3, "The fetch"): the
   * node-list cadence ends, a refresh in flight rejects with `SCP-CTX-2159`,
   * every node socket is closed through the port, and every later refresh
   * rejects with `SCP-CTX-2159`. A client built by {@link connect} also
   * detaches its node-socket port's handlers and closes its managed relay
   * transport. The close gives the client's storage back, so another client
   * can be built over it (`17-persistence-and-storage.md` §17.6), and every
   * later call that reads or writes the store throws `SCP-CTX-2159`. Does not
   * destroy context state — use {@link closeContext} for that. Closing twice
   * does nothing more; `using` calls it on scope exit.
   */
  close(): void {
    this.#inner.close();
    this.#managedNodeSockets?.closeAll();
    this.#managedSocket?.close();
  }

  /** {@link close}, for `using`. */
  [Symbol.dispose](): void {
    this.close();
  }
}

// ---------------------------------------------------------------------------
// §5.4.5 outlet-streaming pure wrappers (the operations a browser invoker can
// host — stateless scp-protocol predicates). There is NO native FFI counterpart
// to sign/compute these: on the native (PyO3/UniFFI/NAPI) tiers, credit/cancel
// signing is runtime-internal (the runtime signs under the registry-held invoker
// key via KeyCustody, gated by the §5.4.5 FFI caller-auth). These wasm predicates
// are the browser-invoker's ON-DEVICE equivalent — the invoker authors its own
// §5.4.5 control-plane wire in-tab (keys on-device, ADR-057) because there is no
// always-on runtime in the tab. They produce the SAME §5.4.5 `scp-protocol` wire
// the node's saga validates. The `u64` fields marshal as `bigint`.
// ---------------------------------------------------------------------------

/**
 * Computes the §5.4.5 `caveatsBinding` (32 bytes) a browser invoker binds into
 * its outlet-stream open request. Deterministic SHA-256 over
 * `(ucanCid, requestId, invokerDid, estimatedChunkCount, effectiveCaveatsJcs)`.
 *
 * `effectiveCaveatsJcs` MUST be the RFC 8785 JCS encoding of the post-narrowing
 * caveats (this consumes those bytes as produced; it does not canonicalize).
 *
 * @throws {ValidationError} `SCP-VALID-7028` if `requestId` is not exactly 16 bytes.
 */
export function outletStreamComputeCaveatsBinding(
  ucanCid: Uint8Array,
  requestId: Uint8Array,
  invokerDid: string,
  estimatedChunkCount: number,
  effectiveCaveatsJcs: Uint8Array,
): Uint8Array {
  assertInitialized();
  return call(() =>
    wasmComputeCaveatsBinding(
      ucanCid,
      requestId,
      invokerDid,
      estimatedChunkCount,
      effectiveCaveatsJcs,
    ),
  );
}

/**
 * Verifies an outlet-stream chunk's operator signature (§5.4.5). Returns `true`
 * iff the signature is valid; a valid chunk that fails verification returns
 * `false` (a verification RESULT, not an error). `chunk` is the JSON-serialized
 * `OutletStreamChunk`; `operatorPk` and `caveatsBinding` are 32-byte values.
 *
 * @throws {ValidationError} `SCP-VALID-7028` on malformed input (unparseable
 *   chunk, a non-32-byte or non-Ed25519 `operatorPk`, a non-32-byte `caveatsBinding`).
 */
export function outletStreamVerifyChunkSignature(
  chunk: Uint8Array,
  operatorPk: Uint8Array,
  contextId: string,
  outletId: string,
  caveatsBinding: Uint8Array,
): boolean {
  assertInitialized();
  return call(() =>
    wasmVerifyChunkSignature(chunk, operatorPk, contextId, outletId, caveatsBinding),
  );
}

// ---------------------------------------------------------------------------
// MLKEM1024-P384 custody helpers (ADR-073 decision 7).
//
// No browser key store runs ML-KEM, so a custody holds an HPKE key as its
// 32-byte seed and runs the KEM in wasm through these two functions, the
// browser tier's counterparts of the native tier's helpers of the same names.
// ---------------------------------------------------------------------------

/**
 * Returns the 1,665-byte MLKEM1024-P384 public key of a 32-byte HPKE key
 * `seed`. The caller owns `seed` and wipes it.
 *
 * @throws {ValidationError} `SCP-VALID-7028` when `seed` is not 32 bytes.
 */
export function mlkem1024p384PublicKey(seed: Uint8Array): Uint8Array {
  assertInitialized();
  return call(() => wasmMlkemPublicKey(seed));
}

/**
 * Returns the 32-byte KEM shared secret of `enc` under a 32-byte HPKE key
 * `seed`. The caller owns `seed` and the returned secret, and wipes both.
 *
 * @throws {CryptoError} `SCP-CRYPTO-4076` when `enc` is not 1,665 bytes or
 *   its P-384 part is not a point, checked before `seed` is read.
 * @throws {ValidationError} `SCP-VALID-7028` when `seed` is not 32 bytes.
 */
export function mlkem1024p384Decapsulate(seed: Uint8Array, enc: Uint8Array): Uint8Array {
  assertInitialized();
  return call(() => wasmMlkemDecapsulate(seed, enc));
}

// ---------------------------------------------------------------------------
// §5.4.5 outlet-streaming invoker CREDIT signing predicate (SCP-OUT-048).
//
// A browser INVOKER authors its own §5.4.5 credit grants IN-TAB (keys on-device,
// ADR-057). It does NOT coordinate the streaming saga — the FSM, off-mailbox
// pump, durable capture, escrow settlement, and receipt signing are
// NODE-DELEGATED (SCP-OUT-046/047), outside the ADR-057 scope fence. These are
// pure `scp-protocol` predicates over caller-supplied bytes: they marshal the
// unit-A wasm exports. There is no native sign_credit FFI to mirror (native
// credit signing is runtime-internal via KeyCustody) — these are the
// browser-invoker's on-device equivalent, producing the same §5.4.5
// `scp-protocol` wire the node's saga validates. The `u64` fields marshal as
// `bigint`.
//
// Browser-initiated CANCEL is deliberately NOT part of this surface: §5.4.5
// (Cancel signature) binds `next_seq` to the runtime's live emission cursor
// ("never a value supplied by the caller"), which a remote browser invoker
// cannot read — so cancel stays node-delegated (ADR-057; outlet.json CRITICAL
// #3), deferred to a future cross-context-cancel slice. A browser drain that
// detects a gap surfaces `StreamGap`; node-side credit-stall / timeout reclaims
// the stream (see {@link import("./outlet-stream-session").BrowserInvokerStreamSession}).
//
// Each predicate takes a single flat named-options object rather than positional
// arguments: the adjacent same-typed parameters (`contextId`/`outletId` two
// strings; `monotonicSeq`/`streamEpoch` two `bigint`s) are a silent swap footgun
// for a direct caller, and named fields make a swap a `tsc` error instead
// (agent-first API design).
// ---------------------------------------------------------------------------

/** Flat named options for {@link outletStreamSignCredit}. */
export interface OutletStreamSignCreditParams {
  /** The invoker's 32-byte outlet-signing seed, held on-device. */
  readonly signingKeySeed: Uint8Array;
  /** Hosting context id. */
  readonly contextId: string;
  /** Target outlet id. */
  readonly outletId: string;
  /** Stream identifier (16 bytes). */
  readonly requestId: Uint8Array;
  /** Additional billable chunks the executor may send (`u32`). */
  readonly grant: number;
  /** Per-stream monotonic grant counter (`u64`). */
  readonly monotonicSeq: bigint;
  /** The hosting context's MLS epoch pinned at open (`u64`). */
  readonly streamEpoch: bigint;
  /** The §5.4.5 32-byte caveats binding. */
  readonly caveatsBinding: Uint8Array;
}

/** Flat named options for {@link outletStreamComputeCreditPreimage}. */
export interface OutletStreamCreditPreimageParams {
  /** Hosting context id. */
  readonly contextId: string;
  /** Target outlet id. */
  readonly outletId: string;
  /** Stream identifier (16 bytes). */
  readonly requestId: Uint8Array;
  /** Additional billable chunks the executor may send (`u32`). */
  readonly grant: number;
  /** Per-stream monotonic grant counter (`u64`). */
  readonly monotonicSeq: bigint;
  /** The hosting context's MLS epoch pinned at open (`u64`). */
  readonly streamEpoch: bigint;
  /** The §5.4.5 32-byte caveats binding. */
  readonly caveatsBinding: Uint8Array;
}

/**
 * Fail-fast guard for the raw `grant` predicate parameter: a non-zero `u32`,
 * i.e. an integer in `[1, 2**32)`. wasm-bindgen would otherwise SILENTLY coerce
 * an out-of-range / non-integer JS number into a `u32` (truncating or wrapping),
 * so this rejects it up front with the uniform {@link InvalidGrant} — giving the
 * lower-level `scp-protocol` seam parity with the branded `Credit` surface the
 * session's `grantCredit` enforces.
 */
function assertGrantU32(grant: number): void {
  if (typeof grant !== "number" || !Number.isInteger(grant) || grant < 1 || grant >= 2 ** 32) {
    throw new InvalidGrant(`grant must be a non-zero u32 in [1, 2**32), got ${String(grant)}`);
  }
}

/**
 * Signs an outlet-stream **credit grant** with the invoker's Ed25519 signing key
 * IN-TAB (§5.4.5, `SCP-OUTLET-CREDIT-V1`). Returns the JSON-serialized
 * `OutletStreamCredit` (`request_id` ‖ `grant` ‖ `monotonic_seq` ‖ `sig`) — the
 * §5.4.5 `scp-protocol` wire the node's saga validates — to route to the node
 * coordinator.
 *
 * `signingKeySeed` is the invoker's 32-byte outlet-signing seed, held on-device.
 * `grant` is a `u32`; `monotonicSeq` and `streamEpoch` are `u64` → `bigint`.
 *
 * @throws {InvalidGrant} if `grant` is not a non-zero `u32` (integer in
 *   `[1, 2**32)`) — parity with the session's branded `Credit` surface.
 * @throws {ValidationError} `SCP-VALID-7010` if `signingKeySeed` is not 32 bytes,
 *   `requestId` is not 16 bytes, or `caveatsBinding` is not 32 bytes.
 */
export function outletStreamSignCredit(params: OutletStreamSignCreditParams): Uint8Array {
  assertInitialized();
  const {
    signingKeySeed,
    contextId,
    outletId,
    requestId,
    grant,
    monotonicSeq,
    streamEpoch,
    caveatsBinding,
  } = params;
  assertGrantU32(grant);
  return call(() =>
    wasmSignCredit(
      signingKeySeed,
      contextId,
      outletId,
      requestId,
      grant,
      monotonicSeq,
      streamEpoch,
      caveatsBinding,
    ),
  );
}

/**
 * Computes the §5.4.5 credit-grant signature preimage (32 bytes) WITHOUT touching
 * any private key — the WebCrypto SEAM the MLS-signing-key → WebCrypto move uses. An off-wasm signer
 * (WebCrypto, hardware custody) signs this preimage; a verifier recomputes it to
 * check a credit's `sig` under the invoker's public key. `grant` is a `u32`;
 * `monotonicSeq` and `streamEpoch` are `u64` → `bigint`.
 *
 * @throws {InvalidGrant} if `grant` is not a non-zero `u32` (integer in
 *   `[1, 2**32)`) — parity with the session's branded `Credit` surface.
 * @throws {ValidationError} `SCP-VALID-7010` if `requestId` is not 16 bytes or
 *   `caveatsBinding` is not 32 bytes.
 */
export function outletStreamComputeCreditPreimage(
  params: OutletStreamCreditPreimageParams,
): Uint8Array {
  assertInitialized();
  const { contextId, outletId, requestId, grant, monotonicSeq, streamEpoch, caveatsBinding } =
    params;
  assertGrantU32(grant);
  return call(() =>
    wasmComputeCreditPreimage(
      contextId,
      outletId,
      requestId,
      grant,
      monotonicSeq,
      streamEpoch,
      caveatsBinding,
    ),
  );
}
