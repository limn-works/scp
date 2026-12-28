/**
 * Outlets module for the SCP TypeScript SDK.
 *
 * Provides {@link defineOutletDefinition}, a pure helper that builds a
 * validated {@link OutletDefinition}, and {@link OutletNamespace}, the
 * `ctx.outlets` namespace whose verbs register, invoke, update, get, list,
 * verify and deregister an outlet, invoke one in another context through the
 * §6.2.4 sagas, and reach `ctx.outlets.sessions` ({@link SessionsNamespace}) and `ctx.outlets.offers`
 * ({@link OffersNamespace}). Each verb makes one call to the native addon and
 * rejects with the typed SDK error that carries the bridge's code.
 *
 * See ADR-010 (Outlet Registry), ADR-022 in `.docs/adrs/phase-4.md`, and
 * spec sections 6.2 / 6.2.1 for cross-context invocation and stateful sessions.
 */

import type { Context } from "./context";
import {
  InvalidGrant,
  mapBridgeError,
  mapSagaError,
  OutletError,
  OutletProtocolError,
  StreamAlreadyClosed,
  StreamGap,
  ValidationError,
} from "./errors";
import type {
  OutletCost,
  OutletDefinition,
  OutletKind,
  OutletMessageTemplate,
  OutletReadArea,
  OutletVerificationResult,
  SagaResult,
  TestVector,
} from "./types";

/**
 * The Protocol-class `SCP-OUTLET-6100` `protocol.violation` error (spec 05
 * §5.4.4) the SDK raises for a bridge reply or a stream drain that breaks the
 * outlet protocol.
 */
function protocolViolation(message: string): OutletProtocolError {
  return new OutletProtocolError({
    message,
    code: "SCP-OUTLET-6100",
    slug: "protocol.violation",
    retry: { policy: "Never" },
  });
}

// ---------------------------------------------------------------------------
// Outlet definition builder
// ---------------------------------------------------------------------------

/**
 * Creates a validated `OutletDefinition` object.
 *
 * Validates required fields and returns an immutable outlet definition suitable
 * for registration via `ctx.outlets.register()`.
 *
 * @param params - Outlet definition parameters.
 * @returns A validated `OutletDefinition`.
 * @throws {ValidationError} If required fields are missing or invalid.
 */
export function defineOutletDefinition(params: {
  readonly name: string;
  readonly description: string;
  readonly kind: OutletKind;
  readonly readsContext: ReadonlySet<OutletReadArea>;
  readonly declaredCapabilities: readonly string[];
  readonly messageCatalog: readonly OutletMessageTemplate[];
  readonly inputSchema: Readonly<Record<string, unknown>>;
  readonly outputSchema: Readonly<Record<string, unknown>>;
  readonly aggregateSchema?: Readonly<Record<string, unknown>>;
  readonly operator: string;
  readonly testVectors?: readonly TestVector[];
  readonly implementationHash: Uint8Array;
  readonly cost?: OutletCost;
}): OutletDefinition {
  if (params.name.length === 0) {
    throw new ValidationError("Outlet name must not be empty", "SCP-VALID-7010");
  }

  if (params.description.length === 0) {
    throw new ValidationError("Outlet description must not be empty", "SCP-VALID-7011");
  }

  if (params.operator.length === 0) {
    throw new ValidationError("Outlet operator DID must not be empty", "SCP-VALID-7012");
  }

  const result: OutletDefinition = {
    name: params.name,
    description: params.description,
    kind: params.kind,
    readsContext: params.readsContext,
    declaredCapabilities: params.declaredCapabilities,
    messageCatalog: params.messageCatalog,
    inputSchema: params.inputSchema,
    outputSchema: params.outputSchema,
    operator: params.operator,
    implementationHash: params.implementationHash,
  };

  if (params.aggregateSchema !== undefined) {
    (result as { aggregateSchema: Readonly<Record<string, unknown>> }).aggregateSchema =
      params.aggregateSchema;
  }

  if (params.testVectors !== undefined) {
    (result as { testVectors: readonly TestVector[] }).testVectors = params.testVectors;
  }

  if (params.cost !== undefined) {
    (result as { cost: OutletCost }).cost = params.cost;
  }

  return result;
}

// ---------------------------------------------------------------------------
// Progressive output (streaming) — the single public invoke() verb (§5.4.5)
// ---------------------------------------------------------------------------
//
// SCP-OUT-006 / SCP-OUT-038: the public SDK surface exposes EXACTLY ONE verb —
// `ctx.outlets.invoke(...)` — returning an {@link InvocationHandle} that is
// simultaneously `PromiseLike<Aggregate>` (`await handle` drains to the
// aggregated `End` result) and `AsyncIterable<OutletStreamChunk>` (`for await`
// yields each chunk). There is no public `invokeStream` / `pollNext` /
// `grantCredit` free function: the streaming NAPI ops (`outletStreamOpen` /
// `outletStreamPollNext` / `outletStreamGrantCredit` / `outletStreamCancel`)
// are wrapped BEHIND the handle. A non-streaming outlet is the degenerate
// two-chunk case (`Data` then `End`); the wire contract is always the
// streaming form (§5.4.5 "Non-streaming invocation").

/** Exclusive upper bound of the `u32` credit-grant range: `1 <= grant < 2**32`. */
const U32_CEIL = 2 ** 32;

/**
 * The minimal native streaming surface the handle dispatches through — the
 * `outletStream*` methods on the NAPI `SCP` addon (see
 * `crates/scp-ffi/napi/src/scp.rs`). `outletStreamOpen` takes the raw context
 * handle object; the poll / grant / cancel ops take the bridge-minted
 * `handleId` string plus the pinned caller DID.
 *
 * @internal
 */
export interface OutletStreamNative {
  outletStreamOpen(
    handle: unknown,
    outletId: string,
    inputJson: string,
    callerDid: string,
    ucanToken: string,
    proofTokens?: readonly string[],
    spendingUcan?: string,
    timeoutMs?: number,
    estimatedChunkCount?: number,
  ): Promise<string>;
  outletStreamPollNext(handleId: string): Promise<Uint8Array | number[] | null>;
  outletStreamGrantCredit(handleId: string, callerDid: string, grant: number): Promise<void>;
  outletStreamCancel(handleId: string, callerDid: string): Promise<void>;
}

/**
 * A validated, non-zero `u32` stream-credit grant (§5.4.5).
 *
 * Construct with `new Credit(n)`. `n` MUST be an integer in the half-open
 * interval `[1, 2**32)`. Any other value — `0`, a negative, `>= 2**32`, or a
 * non-integer / non-number — throws {@link InvalidGrant} at construction (the
 * SCP-OUT-031 round-6 uniform rule; never a bare `RangeError` / `TypeError`).
 *
 * {@link InvocationHandle.grantCredit} consumes a `Credit`, never a raw
 * `number` — the private brand makes `handle.grantCredit(10)` a `tsc` type
 * error (there is no implicit `number` → `Credit` coercion), forcing the
 * caller through the validating constructor. The canonical accessor field is
 * `.value` in every SDK.
 *
 * @example
 * ```ts
 * await handle.grantCredit(new Credit(4));
 * ```
 */
export class Credit {
  /**
   * Nominal brand: a `private` member makes `Credit` structurally unforgeable,
   * so neither a raw `number` nor a bare `{ value: n }` object satisfies the
   * type — only an instance minted by this validating constructor.
   */
  private readonly __creditBrand = true;

  /** The validated grant magnitude (a non-zero `u32`). */
  readonly value: number;

  constructor(value: number) {
    if (typeof value !== "number" || !Number.isInteger(value)) {
      throw new InvalidGrant(`Credit must be an integer in [1, 2**32), got ${String(value)}`);
    }
    if (value < 1 || value >= U32_CEIL) {
      throw new InvalidGrant(`Credit must be a non-zero u32 in [1, 2**32), got ${value}`);
    }
    // Touch the brand so it is not reported as an unused private member.
    void this.__creditBrand;
    this.value = value;
  }
}

/**
 * The aggregated terminal result of an outlet invocation (§5.4.5 `End`).
 *
 * Returned by `await handle` / {@link InvocationHandle.aggregate}. Carries the
 * full `End` chunk payload: the aggregate output value (matching the outlet's
 * `aggregate_schema`, validated executor-side per §5.4.5), the provenance
 * record for the stream output, and the summed wall-clock execution time.
 */
export interface Aggregate {
  /**
   * Aggregate output value — the `End.aggregate` field (matches the outlet's
   * `aggregate_schema`, or the last `Data` value when the outlet declares
   * none, per §5.4.5).
   */
  readonly value: unknown;
  /** Provenance metadata for the full stream output (§5.4.5 `End.provenance`). */
  readonly provenance: Readonly<Record<string, unknown>>;
  /**
   * Total wall-clock execution time in milliseconds, summed across the
   * stream's lifetime.
   */
  readonly executionTimeMs: number;
}

/** Renders a bridge byte field (a `number[]`, a `Uint8Array`, or a hex string) as lowercase hex. */
function bytesToHex(raw: unknown): string {
  if (typeof raw === "string") {
    return raw;
  }
  if (raw instanceof Uint8Array) {
    return Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  if (Array.isArray(raw)) {
    return raw.map((b) => (Number(b) & 0xff).toString(16).padStart(2, "0")).join("");
  }
  return String(raw);
}

/** Coerce a bridge-supplied provenance field to a record (empty when absent). */
function asRecord(value: unknown): Readonly<Record<string, unknown>> {
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

/** Normalize a `outletStreamPollNext` result to raw bytes for decoding. */
function toBytes(raw: Uint8Array | number[]): Uint8Array {
  return raw instanceof Uint8Array ? raw : Uint8Array.from(raw);
}

/**
 * One chunk in an outlet stream (§5.4.5).
 *
 * Yielded by iterating an {@link InvocationHandle}. `Progress` chunks are
 * surfaced (not filtered), so a consumer sees the full `Data` / `Progress` /
 * `End` / `Error` sequence in order.
 */
export class OutletStreamChunk {
  /** Strictly monotonic per-stream sequence number, starting at `0`. */
  readonly sequence: number;

  /** Payload variant tag: `"data"`, `"progress"`, `"end"`, or `"error"` (the wire `@type`). */
  readonly kind: string;

  /**
   * The variant's fields, minus the `@type` tag. For `data`: `{ value }`;
   * `progress`: `{ pct, note }`; `end`: `{ aggregate, provenance,
   * execution_time_ms }`; `error`: `{ code, message, terminal }`.
   */
  readonly payload: Readonly<Record<string, unknown>>;

  /** Stream identifier as a lowercase hex string (opaque to the SDK). */
  readonly requestId: string;

  /**
   * Operator's per-chunk Ed25519 signature as a lowercase hex string (opaque
   * to the SDK; verified runtime-side per §5.4.5).
   */
  readonly signature: string;

  constructor(
    sequence: number,
    kind: string,
    payload: Readonly<Record<string, unknown>>,
    requestId: string,
    signature: string,
  ) {
    this.sequence = sequence;
    this.kind = kind;
    this.payload = payload;
    this.requestId = requestId;
    this.signature = signature;
  }

  /** `true` for the chunk that closes the stream (`End`, or an `Error` with `terminal: true`). */
  get isTerminal(): boolean {
    if (this.kind === "end") {
      return true;
    }
    if (this.kind === "error") {
      return this.payload.terminal === true;
    }
    return false;
  }

  /**
   * Parse the JSON-serialized `OutletStreamChunk` returned by
   * `outletStreamPollNext`. Throws {@link OutletError} if the bytes are not a
   * well-formed chunk (a bridge / transport invariant violation).
   *
   * @internal
   */
  static _fromBridgeBytes(raw: Uint8Array): OutletStreamChunk {
    let obj: unknown;
    try {
      obj = JSON.parse(new TextDecoder().decode(raw));
    } catch (cause) {
      throw protocolViolation(
        `malformed outlet stream chunk from bridge: ${(cause as Error)?.message ?? String(cause)}`,
      );
    }
    if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
      throw protocolViolation("malformed outlet stream chunk from bridge: expected an object");
    }
    const record = obj as Record<string, unknown>;
    const payload = record.payload;
    if (
      typeof payload !== "object" ||
      payload === null ||
      Array.isArray(payload) ||
      !("@type" in payload)
    ) {
      throw protocolViolation("malformed outlet stream chunk from bridge: missing payload/@type");
    }
    const payloadRecord = payload as Record<string, unknown>;
    const variant: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(payloadRecord)) {
      if (key !== "@type") {
        variant[key] = val;
      }
    }
    return new OutletStreamChunk(
      Number(record.sequence ?? 0),
      String(payloadRecord["@type"]),
      variant,
      bytesToHex(record.request_id ?? ""),
      bytesToHex(record.sig ?? ""),
    );
  }
}

/**
 * The immutable `outletStreamOpen` argument set, captured at
 * {@link OutletNamespace.invoke} and replayed on the (lazy) first open.
 *
 * @internal
 */
interface StreamOpenParams {
  readonly contextHandle: unknown;
  readonly outletId: OutletId;
  readonly inputJson: string;
  readonly callerDid: string;
  readonly ucanToken: string;
  readonly proofTokens: readonly string[] | undefined;
  readonly spendingUcan: string | undefined;
  readonly timeoutMs: number | undefined;
  readonly estimatedChunkCount: number | undefined;
}

/**
 * The single object returned by `ctx.outlets.invoke(...)` (SCP-OUT-038).
 *
 * An `InvocationHandle` is simultaneously:
 *
 * - **`PromiseLike<Aggregate>`** — `await handle` (equivalently
 *   `await handle.aggregate()`) drains the stream to its terminal and resolves
 *   the {@link Aggregate} built from the `End` chunk. A terminal `Error` chunk
 *   rejects with a typed {@link OutletError} carrying the chunk's
 *   `SCP-OUTLET-NNNN` code.
 * - **`AsyncIterable<OutletStreamChunk>`** — `for await (const chunk of handle)`
 *   yields each {@link OutletStreamChunk} (`Data` and `Progress` included) up
 *   to and including the terminal chunk.
 *
 * `aggregate()` is the DOCUMENTED PRIMARY drain verb; `await handle` is sugar
 * over it. Because the handle is a thenable, returning it from an `async`
 * function or passing it to `Promise.resolve(...)` will ALSO drain it via
 * `aggregate()` — treat `await` / `Promise.resolve` on a handle as an
 * aggregate, and prefer the explicit `.aggregate()` where intent matters.
 *
 * **One shared drain, three directions.** Both surfaces consume the SAME
 * underlying stream and share one terminal-capture; the executor's chunk
 * sequence is drained exactly once. So:
 *
 * 1. **iterate then aggregate** — after `for await` runs to the terminal,
 *    `await handle` / {@link aggregate} returns the CACHED `Aggregate` (no
 *    re-drain).
 * 2. **aggregate then iterate** — after `await handle`, a subsequent
 *    `for await` yields NOTHING (the stream is already fully drained).
 * 3. **partial-iterate then aggregate** — `aggregate` drains the REMAINING
 *    chunks to the terminal and returns the executor's `End.aggregate`.
 *
 * A stream has a single consumer: driving it from two async contexts
 * concurrently (two `for await` loops, or `await` racing iteration) rejects
 * with {@link OutletProtocolError} on the second driver rather than silently
 * splitting the chunk sequence between them.
 *
 * Two control-plane methods extend the handle: {@link grantCredit} and
 * {@link cancel}. Both reject with {@link StreamAlreadyClosed} once the stream
 * has reached a terminal chunk (the §5.4.5 lifecycle guard).
 *
 * The stream is opened lazily — `invoke` returns immediately without blocking,
 * and the `outletStreamOpen` NAPI call happens on the first iteration,
 * `await`, or `grantCredit` (a grant needs a live stream). `cancel` on a
 * never-opened handle is a local no-op close — it does NOT open the stream (no
 * escrow reservation / admission slot) just to cancel it. Any bridge rejection
 * is translated to the matching SDK error type ({@link
 * import("./errors").UcanPermissionError} / {@link ValidationError} / {@link
 * import("./errors").ContextError} / …) on every surface — data plane and
 * control plane alike.
 */
export class InvocationHandle implements PromiseLike<Aggregate>, AsyncIterable<OutletStreamChunk> {
  readonly #native: OutletStreamNative;
  readonly #params: StreamOpenParams;
  #handleId: string | null = null;
  /** Memoized open, so concurrent first-touches open only one stream. */
  #openPromise: Promise<string> | null = null;
  /** Set once a terminal chunk is observed, or the sender drops without one. */
  #closed = false;
  /** In-flight re-entrancy guard: `true` while a `next()` poll is outstanding. */
  #draining = false;
  /** Captured terminal state, read back by `aggregate()`. */
  #aggregate: Aggregate | null = null;
  #error: OutletError | null = null;
  /**
   * §5.4.5 receiver-side monotonicity cursor: the sequence the NEXT chunk must
   * carry. Strictly monotonic per request_id, starting at 0; a chunk whose
   * sequence differs is a {@link StreamGap} (defense-in-depth — same-context
   * streams never gap over their lossless ordered channel).
   */
  #expectedSequence = 0;

  /** @internal Construct via {@link OutletNamespace.invoke}, never directly. */
  constructor(native: OutletStreamNative, params: StreamOpenParams) {
    this.#native = native;
    this.#params = params;
  }

  /** Open the stream exactly once (idempotent), returning the bridge handle id. */
  async #ensureOpen(): Promise<string> {
    if (this.#handleId !== null) {
      return this.#handleId;
    }
    if (this.#openPromise === null) {
      this.#openPromise = this.#open();
    }
    return await this.#openPromise;
  }

  async #open(): Promise<string> {
    const p = this.#params;
    try {
      const handleId = await this.#native.outletStreamOpen(
        p.contextHandle,
        p.outletId,
        p.inputJson,
        p.callerDid,
        p.ucanToken,
        p.proofTokens,
        p.spendingUcan,
        p.timeoutMs,
        p.estimatedChunkCount,
      );
      this.#handleId = handleId;
      return handleId;
    } catch (cause) {
      // Reset so a subsequent await / iteration / grant can retry the open
      // rather than re-awaiting a memoized rejection.
      this.#openPromise = null;
      // Open rejections (UCAN denial, input-schema violation, escrow
      // InsufficientFunds/overflow) surface on the first await / iteration /
      // control call as the matching SDK type.
      throw mapBridgeError(cause);
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<OutletStreamChunk, undefined> {
    return this;
  }

  async next(): Promise<IteratorResult<OutletStreamChunk, undefined>> {
    if (this.#closed) {
      return { done: true, value: undefined };
    }
    if (this.#draining) {
      throw protocolViolation(
        "InvocationHandle is already being drained by another consumer; an outlet " +
          "stream has a single shared drain — do not iterate or await it from two " +
          "async contexts concurrently",
      );
    }
    this.#draining = true;
    try {
      const handleId = await this.#ensureOpen();
      let raw: Uint8Array | number[] | null;
      try {
        raw = await this.#native.outletStreamPollNext(handleId);
      } catch (cause) {
        // A mid-drain bridge rejection (unknown handle, transport fault)
        // surfaces on `for await` / `aggregate` as the matching SDK type.
        throw mapBridgeError(cause);
      }
      if (raw === null) {
        // Abnormal terminal: sender dropped without a terminal chunk.
        this.#closed = true;
        return { done: true, value: undefined };
      }
      const chunk = OutletStreamChunk._fromBridgeBytes(toBytes(raw));
      if (chunk.sequence !== this.#expectedSequence) {
        // §5.4.5 "Ordering and gaps": a non-contiguous sequence (a hole, or a
        // regression) is a receiver-detected StreamGap. Mark the drain terminal,
        // cancel the stream through the SAME bridge path public cancel() uses,
        // and throw — WITHOUT yielding the offending chunk. The check spans all
        // chunk kinds (Data/Progress/End/Error) since sequences are strictly
        // monotonic across them.
        this.#closed = true;
        const gap = new StreamGap(
          `outlet stream sequence gap: expected ${this.#expectedSequence}, ` +
            `got ${chunk.sequence} (§5.4.5)`,
        );
        this.#error = gap;
        // Best-effort receiver cancel: the StreamGap is the reported terminal,
        // so a cancel-path failure must not mask it.
        try {
          await this.#sendCancel(handleId);
        } catch {
          // best-effort teardown
        }
        throw gap;
      }
      this.#expectedSequence += 1;
      if (chunk.isTerminal) {
        // Terminal chunk closes the stream. Capture the terminal state for
        // aggregate(), mark closed, then still YIELD the terminal chunk so an
        // iterating consumer observes it (End counts toward the visible
        // chunk sequence).
        this.#closed = true;
        if (chunk.kind === "end") {
          this.#aggregate = {
            value: chunk.payload.aggregate,
            provenance: asRecord(chunk.payload.provenance),
            executionTimeMs: Number(chunk.payload.execution_time_ms ?? 0),
          };
        } else if (chunk.kind === "error") {
          this.#error = new OutletError(
            String(chunk.payload.message ?? "outlet stream error"),
            String(chunk.payload.code ?? "SCP-OUTLET-6000"),
          );
        }
      }
      return { done: false, value: chunk };
    } finally {
      this.#draining = false;
    }
  }

  // biome-ignore lint/suspicious/noThenProperty: InvocationHandle is deliberately PromiseLike<Aggregate> — the SCP-OUT-038 canonical contract makes `await handle` sugar over the primary `handle.aggregate()` verb.
  then<TResult1 = Aggregate, TResult2 = never>(
    onfulfilled?: ((value: Aggregate) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    return this.aggregate().then(onfulfilled, onrejected);
  }

  /**
   * Drain the stream to its terminal and resolve the {@link Aggregate}. This
   * is the PRIMARY drain verb; `await handle` is sugar over it.
   *
   * Idempotent: if the stream has already been drained (by `await` or by full
   * iteration), the captured `Aggregate` is returned without re-draining. A
   * terminal `Error` chunk rejects with the typed {@link OutletError} it
   * carried; a stream that ends without an `End` chunk rejects with
   * {@link OutletProtocolError}.
   *
   * The resolved `value` matches the outlet's `aggregate_schema`: conformance
   * is enforced executor-side at `End` emission (§5.4.5), so the SDK surfaces
   * the validated aggregate faithfully rather than re-running JSON-Schema
   * validation the executor already performed.
   */
  async aggregate(): Promise<Aggregate> {
    while (!this.#closed) {
      const result = await this.next();
      if (result.done === true) {
        break;
      }
    }
    if (this.#error !== null) {
      throw this.#error;
    }
    if (this.#aggregate === null) {
      throw protocolViolation("outlet stream closed without an End chunk");
    }
    return this.#aggregate;
  }

  /**
   * Grant `grant` additional billable chunks of credit to the live stream
   * (§5.4.5 credit-based backpressure).
   *
   * `grant` is a validated {@link Credit}, never a raw `number`. The NAPI
   * bridge signs the `OutletStreamCredit` internally under the pinned
   * invoker's custody key and auto-assigns the strictly-monotonic
   * `monotonic_seq` — the SDK never touches the invoker key or a replay
   * counter (ADR-006).
   *
   * Opens the stream first if it is not yet open. Rejects with
   * {@link StreamAlreadyClosed} if the stream has already reached a terminal
   * chunk; otherwise propagates any bridge rejection (e.g. `SCP-PERM-3001`
   * for a non-invoker caller, or an escrow `InsufficientFunds` /
   * `EscrowOverflow`).
   */
  async grantCredit(grant: Credit): Promise<void> {
    if (!(grant instanceof Credit)) {
      // Defense in depth: tsc already rejects a raw number, but a
      // dynamically-typed (JS / `any`) caller must still fail loud and uniform.
      throw new InvalidGrant(`grantCredit requires a Credit, got ${typeof grant}`);
    }
    if (this.#closed) {
      throw new StreamAlreadyClosed("cannot grant credit: the outlet stream has already closed");
    }
    const handleId = await this.#ensureOpen();
    try {
      await this.#native.outletStreamGrantCredit(handleId, this.#params.callerDid, grant.value);
    } catch (cause) {
      throw mapBridgeError(cause);
    }
  }

  /**
   * Request cancellation of the live stream (§5.4.5 cancellation).
   *
   * The NAPI bridge signs the `OutletCancel` internally under the pinned
   * invoker's custody key at the runtime-derived cursor (the SDK never
   * supplies a `next_seq`). The executor emits exactly one terminal
   * cancel-ack chunk within `stream_cancel_ack_secs`; billing reflects the
   * `cancel_ack_seq`.
   *
   * Cancelling a handle whose stream was never opened is a local no-op close:
   * it marks the handle closed WITHOUT opening the stream, so a cancel never
   * reserves escrow / an admission slot (and never surfaces an open-time
   * rejection) just to tear the stream down.
   *
   * Rejects with {@link StreamAlreadyClosed} if the stream has already reached
   * a terminal chunk; otherwise propagates any bridge rejection (e.g.
   * `SCP-PERM-3001` for a non-invoker caller).
   */
  async cancel(): Promise<void> {
    if (this.#closed) {
      throw new StreamAlreadyClosed("cannot cancel: the outlet stream has already closed");
    }
    const handleId = this.#handleId;
    if (handleId === null) {
      // Never opened — cancel is a local close, not a bridge round-trip.
      this.#closed = true;
      return;
    }
    await this.#sendCancel(handleId);
  }

  /**
   * Sign and send an `OutletCancel` through the bridge (§5.4.5). The single
   * bridge cancel round-trip shared by the public {@link cancel} and the
   * drain's {@link StreamGap} teardown, so both cancel through the identical
   * signed path.
   */
  async #sendCancel(handleId: string): Promise<void> {
    try {
      await this.#native.outletStreamCancel(handleId, this.#params.callerDid);
    } catch (cause) {
      throw mapBridgeError(cause);
    }
  }
}

/**
 * Options for {@link OutletNamespace.invoke}. Every field beyond the outlet id and
 * input is a named, optional member of a single flat config object (agent-first
 * API: no positional soup, no builder).
 */
export interface InvokeOptions {
  /**
   * The invoker's authorizing UCAN (required). The SDK never prints it, but
   * this object is the caller's own, so it holds the token in clear.
   */
  readonly ucanToken: string;
  /**
   * The invoking DID. Defaults to the context's `identityDid` when omitted;
   * must equal the DID pinned as the stream invoker for the control-plane
   * methods to authorize.
   */
  readonly callerDid?: string;
  /**
   * Optional UCAN delegation-chain proof tokens. This object is the caller's
   * own, so it holds them in clear.
   */
  readonly proofTokens?: readonly string[];
  /**
   * Optional spending-authorization UCAN for a paid (Action) outlet. This
   * object is the caller's own, so it holds the token in clear.
   */
  readonly spendingUcan?: string;
  /** Optional per-stream timeout in milliseconds, an integer in `0..2^32-1`. */
  readonly timeoutMs?: number;
  /**
   * Optional invoker-declared upper bound on billable chunks (feeds the
   * §5.4.5 `caveats_binding`), an integer in `0..2^32-1`.
   */
  readonly estimatedChunkCount?: number;
}

// ---------------------------------------------------------------------------
// Identifiers (spec 06 §6.2, §6.2.1)
// ---------------------------------------------------------------------------

/**
 * A context identifier (spec 06 §6.2 names the target `target_context:
 * ContextId`). A branded `string`: the compiler refuses a raw string, an
 * {@link OutletId} or a {@link SessionId} where a `ContextId` belongs. The SDK
 * checks no format; build one with {@link contextId}.
 */
export type ContextId = string & { readonly __brand: "ContextId" };

/**
 * An outlet identifier within a context. A branded `string`: the compiler
 * refuses a raw string, a {@link ContextId} or a {@link SessionId} where an
 * `OutletId` belongs. Build one with {@link outletId}.
 */
export type OutletId = string & { readonly __brand: "OutletId" };

/**
 * An outlet session identifier (spec 06 §6.2.1: "an opaque session
 * identifier"). A branded `string`: the compiler refuses a raw string, a
 * {@link ContextId} or an {@link OutletId} where a `SessionId` belongs. The
 * SDK checks no format. Build one with {@link sessionId}.
 */
export type SessionId = string & { readonly __brand: "SessionId" };

/** Refuses a non-string or empty identifier with `SCP-VALID-7001`. */
function requireIdText(kind: string, raw: unknown): string {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new ValidationError(`${kind} must be a non-empty string`, "SCP-VALID-7001");
  }
  return raw;
}

/**
 * Wraps `raw` as a {@link ContextId}. Accepts any non-empty string and checks
 * no format.
 *
 * @throws {ValidationError} `SCP-VALID-7001` for `""` or a non-string.
 */
export function contextId(raw: string): ContextId {
  return requireIdText("ContextId", raw) as ContextId;
}

/**
 * Wraps `raw` as an {@link OutletId}. Accepts any non-empty string and checks
 * no format.
 *
 * @throws {ValidationError} `SCP-VALID-7001` for `""` or a non-string.
 */
export function outletId(raw: string): OutletId {
  return requireIdText("OutletId", raw) as OutletId;
}

/**
 * Wraps `raw` as a {@link SessionId}. Accepts any non-empty string and checks
 * no format (spec 06 §6.2.1; the spec's example id is `sched:abc123`).
 *
 * @throws {ValidationError} `SCP-VALID-7001` for `""` or a non-string.
 */
export function sessionId(raw: string): SessionId {
  return requireIdText("SessionId", raw) as SessionId;
}

/**
 * A message-catalog key (spec 05 §5.4.4; Rust `CatalogKey`). A branded
 * `string`: the compiler refuses a raw string where a `CatalogKey` belongs.
 * Build one with {@link catalogKey}.
 */
export type CatalogKey = string & { readonly __brand: "CatalogKey" };

/** The catalog-key regex of Rust `CatalogKey::try_new`. */
const CATALOG_KEY_PATTERN = /^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$/;

/** Rust `CATALOG_KEY_MAX_BYTES`: the byte cap on a catalog key of any segment count. */
const CATALOG_KEY_MAX_BYTES = 256;

/**
 * Wraps `raw` as a {@link CatalogKey}, accepting exactly what Rust
 * `CatalogKey::try_new` accepts: the regex
 * `^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$` and at most 256 bytes.
 * The regex admits only ASCII, so the string length is the byte length.
 *
 * @throws {ValidationError} `SCP-VALID-7001` for any other value.
 */
export function catalogKey(raw: string): CatalogKey {
  if (
    typeof raw !== "string" ||
    raw.length > CATALOG_KEY_MAX_BYTES ||
    !CATALOG_KEY_PATTERN.test(raw)
  ) {
    throw new ValidationError(
      `CatalogKey must match ^[a-z][a-z0-9-]{0,63}(\\.[a-z][a-z0-9-]{0,63})*$ and be at most ${CATALOG_KEY_MAX_BYTES} bytes, got ${JSON.stringify(String(raw)).slice(0, 80)}`,
      "SCP-VALID-7001",
    );
  }
  return raw as CatalogKey;
}

/** Refuses a bridge-returned id that is not a non-empty string with `SCP-OUTLET-6100`. */
function bridgeIdText(kind: string, raw: unknown): string {
  if (typeof raw !== "string" || raw.length === 0) {
    throw protocolViolation(`malformed ${kind} from bridge: expected a non-empty string`);
  }
  return raw;
}

// ---------------------------------------------------------------------------
// Numeric options (bridge integer ranges)
// ---------------------------------------------------------------------------

/** The largest `u8`, the bridge type of `chainDepth`. */
const U8_MAX = 255;

/** The largest `u32`, the bridge type of `timeoutMs` and `estimatedChunkCount`. */
const U32_MAX = U32_CEIL - 1;

/** The largest `u64`, the type of `ttlSeconds`, `timestampMs` and `registered_at`. */
const U64_MAX = 2n ** 64n - 1n;

/**
 * Refuses `value` with {@link ValidationError} `SCP-VALID-7002` unless it is
 * an integer in `0..2^64-1`: a `bigint` in range, or a `number` that is a safe
 * integer in range. A fraction, `NaN`, an infinity, a negative, an unsafe or
 * over-range value and any other type refuse. Returns the value as a `bigint`,
 * the type napi `BigInt` takes. Runs before the bridge call.
 */
function requireBridgeU64(field: string, value: unknown): bigint {
  const asBigint =
    typeof value === "bigint"
      ? value
      : typeof value === "number" && Number.isSafeInteger(value)
        ? BigInt(value)
        : null;
  if (asBigint === null || asBigint < 0n || asBigint > U64_MAX) {
    throw new ValidationError(
      `${field} must be an integer in 0..2^64-1, got ${String(value)}`,
      "SCP-VALID-7002",
    );
  }
  return asBigint;
}

/**
 * Refuses `value` with {@link ValidationError} `SCP-VALID-7002` unless it is
 * an integer in `0..max`: a fraction, `NaN`, an infinity, a negative, an
 * over-range value and a non-number all refuse. Runs before the bridge call.
 */
function requireBridgeUint(field: string, value: unknown, max: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > max) {
    throw new ValidationError(
      `${field} must be an integer in 0..${max}, got ${String(value)}`,
      "SCP-VALID-7002",
    );
  }
  return value;
}

/** {@link requireBridgeUint} for an optional option; `undefined` passes through. */
function optionalBridgeUint(field: string, value: unknown, max: number): number | undefined {
  return value === undefined ? undefined : requireBridgeUint(field, value, max);
}

// ---------------------------------------------------------------------------
// The outlet namespace (SCP-OUT-006, SCP-OUT-017)
// ---------------------------------------------------------------------------

/**
 * The napi `SCP` addon methods the outlet namespace dispatches to (see
 * `crates/scp-ffi/napi/src/scp.rs`). Each takes the raw context handle first.
 *
 * @internal
 */
export interface OutletNative extends OutletStreamNative, StreamingSagaNative {
  outletRegister(handle: unknown, definition: NapiOutletDefinition): Promise<string>;
  outletUpdate(handle: unknown, definition: NapiOutletDefinition): Promise<string>;
  outletDeregister(handle: unknown, outletId: string): Promise<void>;
  outletGet(handle: unknown, outletId: string): Promise<string>;
  outletList(handle: unknown): Promise<string[]>;
  outletVerify(handle: unknown, outletId: string): Promise<OutletVerificationResult>;
  /**
   * The §6.2.4 unary saga. The source is a context handle; the target is a
   * context id the bridge resolves on the instance holding the source.
   */
  outletInvokeCrossContextSaga(
    sourceHandle: unknown,
    targetContextId: string,
    callerDid: string,
    outletRegistrationId: string,
    inputJson: string,
    assertedNonceHex: string,
    timestampMs: bigint,
    chainDepth: number,
    ucanProofId: string | undefined,
  ): Promise<{ sagaId: string; receipt?: Uint8Array; output?: Uint8Array }>;
  /** `ttlSeconds` crosses as a `BigInt` (napi `Option<BigInt>`); `null` means no TTL. */
  outletSessionCreate(
    handle: unknown,
    outletId: string,
    sourceContextId: string,
    ttlSeconds: bigint | null,
  ): Promise<string>;
  outletSessionInvoke(
    handle: unknown,
    sessionId: string,
    inputJson: string,
    invokerDid: string,
    ucanToken: string,
    proofTokens: readonly string[] | undefined,
  ): Promise<string>;
  outletSessionClose(handle: unknown, sessionId: string): Promise<void>;
  outletInterfaceExpose(
    handle: unknown,
    outletId: string,
    targetContextId: string,
    rateLimitJson: string | undefined,
  ): Promise<string>;
  outletInterfaceAccept(handle: unknown, offerJson: string): Promise<string>;
  outletInterfaceRevoke(handle: unknown, interfaceIdHex: string): Promise<string>;
  outletInterfaceList(handle: unknown): Promise<string[]>;
}

/**
 * The `NapiOutletDefinition` object the addon's `outletRegister` and
 * `outletUpdate` take for `definition`.
 *
 * @internal
 */
export type NapiOutletDefinition = ReturnType<typeof toNapiOutletDefinition>;

/**
 * Converts `definition` to the `NapiOutletDefinition` the addon takes:
 * JSON-text schemas, `operatorDid`, the read areas as a sorted list of names,
 * and the implementation hash as a byte array.
 *
 * @internal
 */
export function toNapiOutletDefinition(definition: OutletDefinition) {
  return {
    name: definition.name,
    description: definition.description,
    kind: definition.kind,
    readsContext: [...definition.readsContext].sort(),
    declaredCapabilities: [...definition.declaredCapabilities],
    messageCatalog: definition.messageCatalog.map((entry) => ({
      key: entry.key,
      template: entry.template,
    })),
    inputSchemaJson: JSON.stringify(definition.inputSchema),
    outputSchemaJson: JSON.stringify(definition.outputSchema),
    aggregateSchemaJson:
      definition.aggregateSchema === undefined
        ? undefined
        : JSON.stringify(definition.aggregateSchema),
    operatorDid: definition.operator,
    // A test vector crosses in the spec 05 §5.4.1 field names; the protocol
    // type refuses any other field, so `expectedOutput` must not reach it.
    testVectorsJson: definition.testVectors
      ? JSON.stringify(
          definition.testVectors.map((vector) => ({
            input: vector.input,
            expected_output: vector.expectedOutput,
            description: vector.description,
          })),
        )
      : undefined,
    implementationHash: Array.from(definition.implementationHash),
    cost: definition.cost
      ? {
          amount: definition.cost.amount,
          currency: definition.cost.currency,
          payee: definition.cost.payee,
          costFormula: definition.cost.costFormula,
        }
      : undefined,
  };
}

/**
 * Awaits one native call and rejects with the typed SDK error that carries
 * the bridge's code ({@link mapBridgeError}).
 */
async function bridgeCall<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (err) {
    throw mapBridgeError(err);
  }
}

/**
 * An outlet the context holds, decoded from the bridge's
 * `OutletRegistrationTerms` JSON (spec 05 §5.4.1).
 */
export interface RegisteredOutlet {
  /** The outlet's id within the context. */
  readonly outletId: OutletId;
  /** Query or Action (spec 05 §5.4.2). */
  readonly kind: OutletKind;
  /** Human-readable name. */
  readonly name: string;
  /** Operator-authored description. */
  readonly description: string;
  /** The identity accountable for the outlet. */
  readonly operatorDid: string;
  /** Unix seconds of registration, operator-declared; a `u64`. */
  readonly registeredAt: bigint;
  /**
   * The whole decoded terms object, so no term is dropped. Its
   * `registered_at` is the same parsed `bigint` as {@link registeredAt}, not
   * the bridge's decimal string.
   */
  readonly terms: Readonly<Record<string, unknown>> & { readonly registered_at: bigint };
}

/** Builds the error a malformed terms object from the bridge raises. */
function malformedTerms(detail: string): OutletError {
  return protocolViolation(`malformed outlet registration terms from bridge: ${detail}`);
}

/** Reads a string field of `terms`, refusing a missing or mistyped one. */
function termsString(terms: Record<string, unknown>, field: string): string {
  const value = terms[field];
  if (typeof value !== "string") {
    throw malformedTerms(`'${field}' must be a string`);
  }
  return value;
}

/**
 * Parses `registered_at`, which the bridge carries as a decimal string: ASCII
 * digits only, no sign, no leading zero except `"0"`, at most `2^64 - 1`.
 * Parsed with `BigInt`, never through `number`, so no value rounds.
 */
function parseRegisteredAt(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value)) {
    throw malformedTerms("'registered_at' must be a decimal string of a u64");
  }
  const parsed = BigInt(value);
  if (parsed > U64_MAX) {
    throw malformedTerms("'registered_at' exceeds 2^64 - 1");
  }
  return parsed;
}

/**
 * Parses one `OutletRegistrationTerms` JSON object into a
 * {@link RegisteredOutlet}. Throws {@link OutletError} (`SCP-OUTLET-6100`)
 * when the text is not JSON, is not an object, or lacks or mistypes a field.
 *
 * @internal Exported for tests.
 */
export function _parseRegisteredOutlet(json: string): RegisteredOutlet {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch (cause) {
    throw malformedTerms((cause as Error)?.message ?? String(cause));
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw malformedTerms("expected an object");
  }
  const terms = parsed as Record<string, unknown>;
  const kind = terms.kind;
  if (kind !== "Query" && kind !== "Action") {
    throw malformedTerms('\'kind\' must be "Query" or "Action"');
  }
  const registeredAt = parseRegisteredAt(terms.registered_at);
  return {
    outletId: bridgeIdText("outlet_id", termsString(terms, "outlet_id")) as OutletId,
    kind,
    name: termsString(terms, "name"),
    description: termsString(terms, "description"),
    operatorDid: termsString(terms, "operator_did"),
    registeredAt,
    terms: { ...terms, registered_at: registeredAt },
  };
}

/**
 * Options for {@link OutletNamespace.invokeCrossContextSaga}, the §6.2.4
 * cross-context outlet-invocation saga (ADR-049 §3a): one flat named-field
 * object (ADR-052, `.docs/standards/construction.md`). The target is a
 * {@link ContextId} and the outlet an {@link OutletId}, so the compiler
 * refuses one in the other's place. No member names the source or the caller:
 * the source is the namespace's own context, and the caller is the identity it
 * is bound to.
 */
export interface InvokeCrossContextSagaOptions {
  /** The context that hosts the outlet (spec 06 §6.2 `target_context`). */
  readonly target: ContextId;
  /** The outlet's id in the target context. */
  readonly outletId: OutletId;
  /** The outlet input, a JSON text (schema-checked by the target). */
  readonly inputJson: string;
  /** The 16-byte §6.2.4 envelope nonce as 32 lowercase hex characters. */
  readonly assertedNonceHex: string;
  /** Caller-asserted send time in Unix milliseconds, a `bigint` in `0..2^64-1`. */
  readonly timestampMs: bigint;
  /** The caller-asserted inbound provenance depth, an integer in `0..255`. */
  readonly chainDepth: number;
  /** Optional id of the spending UCAN proof, resolved target-side at Prepare-B. */
  readonly ucanProofId?: string;
}

/**
 * Options for {@link OutletNamespace.invokeCrossContextStreamingSaga}, the
 * §6.2.5 streaming cross-context saga (SCP-OUT-047): every
 * {@link InvokeCrossContextSagaOptions} member plus the stream's token,
 * proofs and limits.
 */
export interface InvokeCrossContextStreamingSagaOptions extends InvokeCrossContextSagaOptions {
  /**
   * The invocation UCAN authorizing the outlet call (required). The SDK never
   * prints it, but this object is the caller's own, so it holds the token in
   * clear and prints it under `console.log` or `JSON.stringify`.
   */
  readonly ucanToken: string;
  /**
   * Optional UCAN delegation-chain proof tokens. This object is the caller's
   * own, so it holds them in clear.
   */
  readonly proofTokens?: readonly string[];
  /** Optional per-stream timeout in milliseconds, an integer in `0..2^32-1`. */
  readonly timeoutMs?: number;
  /**
   * Optional invoker-declared upper bound on billable chunks, the fixed credit
   * window (§6.2.5 has no live grant plane for a cross-context stream), an
   * integer in `0..2^32-1`.
   */
  readonly estimatedChunkCount?: number;
}

/** Options for {@link SessionsNamespace.invoke}, the same form {@link InvokeOptions} takes. */
export interface SessionInvokeOptions {
  /**
   * The invoker's authorizing UCAN (required). The SDK never prints it, but
   * this object is the caller's own, so it holds the token in clear.
   */
  readonly ucanToken: string;
  /**
   * Optional UCAN delegation-chain proof tokens. This object is the caller's
   * own, so it holds them in clear.
   */
  readonly proofTokens?: readonly string[];
}

/**
 * Stateful outlet sessions (spec 06 §6.2.1), reached as
 * `ctx.outlets.sessions`. `ctx.outlets.sessions.invoke` routes a call through
 * a session `open` returned; `ctx.outlets.invoke` opens a stream with no
 * session.
 */
export class SessionsNamespace {
  readonly #native: OutletNative;
  readonly #context: Context;

  /** @internal Obtain via `ctx.outlets.sessions`, never directly. */
  constructor(native: OutletNative, context: Context) {
    this.#native = native;
    this.#context = context;
  }

  /**
   * Opens a session on `outletId` for `sourceContextId` (bridge
   * `outlet_session_create`). Omit `ttlSeconds` and the session persists for
   * the lifetime of the context; set it and the outlet's context
   * garbage-collects the session once it expires (spec 06 §6.2.1, which sets
   * no bound; the bridge takes a `u64` of seconds).
   *
   * @param ttlSeconds A `bigint` in `0..2^64-1`, or a `number` that is a safe
   *   integer in that range; it crosses to the bridge as a `bigint`.
   * @throws {ValidationError} `SCP-VALID-7002` when `ttlSeconds` is not an
   *   integer in `0..2^64-1`, before any bridge call.
   */
  async open(
    outletId: OutletId,
    sourceContextId: ContextId,
    ttlSeconds?: bigint | number,
  ): Promise<SessionId> {
    const ttl = ttlSeconds === undefined ? null : requireBridgeU64("ttlSeconds", ttlSeconds);
    const raw = await bridgeCall(() =>
      this.#native.outletSessionCreate(this.#context._rawHandle, outletId, sourceContextId, ttl),
    );
    return bridgeIdText("session id", raw) as SessionId;
  }

  /**
   * Invokes the session's outlet as the identity this context is bound to
   * (bridge `outlet_session_invoke`), returning the bridge's result JSON.
   */
  async invoke(
    sessionId: SessionId,
    inputJson: string,
    options: SessionInvokeOptions,
  ): Promise<string> {
    return await bridgeCall(() =>
      this.#native.outletSessionInvoke(
        this.#context._rawHandle,
        sessionId,
        inputJson,
        this.#context.identityDid,
        options.ucanToken,
        options.proofTokens,
      ),
    );
  }

  /** Closes the session (bridge `outlet_session_close`). */
  async close(sessionId: SessionId): Promise<void> {
    await bridgeCall(() => this.#native.outletSessionClose(this.#context._rawHandle, sessionId));
  }
}

/**
 * The bidirectional consent protocol for cross-context interfaces (spec 06
 * §6.2.0.1), reached as `ctx.outlets.offers`.
 */
export class OffersNamespace {
  readonly #native: OutletNative;
  readonly #context: Context;

  /** @internal Obtain via `ctx.outlets.offers`, never directly. */
  constructor(native: OutletNative, context: Context) {
    this.#native = native;
    this.#context = context;
  }

  /**
   * Offers `outletId` to `targetContextId` (bridge `outlet_interface_expose`),
   * returning the offer JSON the target accepts.
   */
  async propose(
    outletId: OutletId,
    targetContextId: ContextId,
    rateLimitJson?: string,
  ): Promise<string> {
    return await bridgeCall(() =>
      this.#native.outletInterfaceExpose(
        this.#context._rawHandle,
        outletId,
        targetContextId,
        rateLimitJson,
      ),
    );
  }

  /** Accepts an offer (bridge `outlet_interface_accept`), returning the interface JSON. */
  async accept(offerJson: string): Promise<string> {
    return await bridgeCall(() =>
      this.#native.outletInterfaceAccept(this.#context._rawHandle, offerJson),
    );
  }

  /** Revokes an established interface (bridge `outlet_interface_revoke`). */
  async revoke(interfaceIdHex: string): Promise<string> {
    return await bridgeCall(() =>
      this.#native.outletInterfaceRevoke(this.#context._rawHandle, interfaceIdHex),
    );
  }

  /**
   * Lists the context's established interfaces (bridge
   * `outlet_interface_list`), one `OutletInterface` JSON object each.
   */
  async list(): Promise<readonly string[]> {
    return await bridgeCall(() => this.#native.outletInterfaceList(this.#context._rawHandle));
  }
}

/**
 * The `ctx.outlets` namespace: register, invoke, update, get, list, verify
 * and deregister an outlet, invoke one in another context through the §6.2.4
 * request-response saga or the §6.2.5 streaming saga, and reach the
 * {@link SessionsNamespace} and {@link OffersNamespace}.
 *
 * Bound to one {@link Context}: every verb acts on that context, and a verb
 * that needs the invoker uses the identity the context is bound to. Every
 * verb rejects with the typed SDK error carrying the bridge's code. Obtain it
 * via `ctx.outlets`, never construct it directly.
 */
export class OutletNamespace {
  readonly #native: OutletNative;
  readonly #context: Context;

  /** Stateful outlet sessions (spec 06 §6.2.1). */
  readonly sessions: SessionsNamespace;

  /** Cross-context interface offers (spec 06 §6.2.0.1). */
  readonly offers: OffersNamespace;

  /** @internal Obtain via `ctx.outlets`, never directly. */
  constructor(native: OutletNative, context: Context) {
    this.#native = native;
    this.#context = context;
    this.sessions = new SessionsNamespace(native, context);
    this.offers = new OffersNamespace(native, context);
  }

  /**
   * Registers `definition` (bridge `outlet_register`). The bridge validates
   * the definition and then refuses with {@link OutletError}
   * `SCP-OUTLET-6036`, because no outlet Commit can be built yet (SCP-342).
   */
  async register(definition: OutletDefinition): Promise<OutletId> {
    const napiDef = toNapiOutletDefinition(definition);
    const raw = await bridgeCall(() =>
      this.#native.outletRegister(this.#context._rawHandle, napiDef),
    );
    return bridgeIdText("outlet id", raw) as OutletId;
  }

  /**
   * Updates a registered outlet (bridge `outlet_update`). Spec 05 §5.4
   * "Registration and its policy": one Commit kind registers a new outlet and
   * updates a registered one. The bridge validates `definition` as
   * {@link register} does and then refuses with {@link OutletError}
   * `SCP-OUTLET-6036` before any name lookup, because no outlet Commit can be
   * built yet (SCP-342).
   */
  async update(definition: OutletDefinition): Promise<OutletId> {
    const napiDef = toNapiOutletDefinition(definition);
    const raw = await bridgeCall(() =>
      this.#native.outletUpdate(this.#context._rawHandle, napiDef),
    );
    return bridgeIdText("outlet id", raw) as OutletId;
  }

  /**
   * Returns the outlet `outletId` (bridge `outlet_get`). Rejects with
   * {@link OutletError} `SCP-OUTLET-6002` for an outlet the context does not
   * hold, and `SCP-OUTLET-6100` for malformed terms.
   */
  async get(outletId: OutletId): Promise<RegisteredOutlet> {
    const raw = await bridgeCall(() => this.#native.outletGet(this.#context._rawHandle, outletId));
    return _parseRegisteredOutlet(raw);
  }

  /**
   * Returns every outlet the context holds (bridge `outlet_list`). Rejects
   * with {@link OutletError} `SCP-OUTLET-6100` for malformed terms.
   */
  async list(): Promise<readonly RegisteredOutlet[]> {
    const raw = await bridgeCall(() => this.#native.outletList(this.#context._rawHandle));
    return raw.map(_parseRegisteredOutlet);
  }

  /**
   * Verifies `outletId` against its test vectors (bridge `outlet_verify`).
   * Rejects with {@link OutletError} `SCP-OUTLET-6002` for an outlet the
   * context does not hold, and `SCP-OUTLET-6037` for a registered one: no
   * executor runs an outlet's test vectors until SCP-026, so no result is
   * returned today.
   */
  async verify(outletId: OutletId): Promise<OutletVerificationResult> {
    return await bridgeCall(() => this.#native.outletVerify(this.#context._rawHandle, outletId));
  }

  /**
   * Removes a registered outlet (bridge `outlet_deregister`). The bridge
   * validates `outletId` and then refuses with {@link OutletError}
   * `SCP-OUTLET-6036` before any lookup: removal is an outlet Commit carrying
   * `OutletRemoved`, and no outlet Commit can be built yet (SCP-342).
   */
  async deregister(outletId: OutletId): Promise<void> {
    await bridgeCall(() => this.#native.outletDeregister(this.#context._rawHandle, outletId));
  }

  /**
   * Runs the §6.2.4 atomic cross-context outlet-invocation saga (ADR-049 §3a,
   * bridge `outlet_invoke_cross_context_saga`) from this context, as the
   * identity this context is bound to, on the outlet `options.outletId` of the
   * context `options.target`. The bridge resolves the target id on the SCP
   * instance holding this context.
   *
   * Resolves to a {@link SagaResult} (the supervisor-minted `sagaId`, the
   * target's signed receipt and the captured output bytes) when the saga
   * commits. A typed terminal rejects as {@link SagaAbortedError} (with
   * `retryAfterMs`, `null` when no precise back-off exists),
   * {@link SagaNeedsRepairError} (with the durable `sagaId`) or
   * {@link SagaBusyError} (with `contendedContext`); any other bridge refusal,
   * such as a target the instance does not hold, rejects as the typed SDK
   * error carrying the bridge's code.
   *
   * @throws {ValidationError} `SCP-VALID-7002` when `timestampMs` is not an
   *   integer in `0..2^64-1` or `chainDepth` not one in `0..255`, before any
   *   bridge call.
   */
  async invokeCrossContextSaga(options: InvokeCrossContextSagaOptions): Promise<SagaResult> {
    const timestampMs = requireBridgeU64("timestampMs", options.timestampMs);
    const chainDepth = requireBridgeUint("chainDepth", options.chainDepth, U8_MAX);
    let raw: { sagaId: string; receipt?: Uint8Array; output?: Uint8Array };
    try {
      raw = await this.#native.outletInvokeCrossContextSaga(
        this.#context._rawHandle,
        options.target,
        this.#context.identityDid,
        options.outletId,
        options.inputJson,
        options.assertedNonceHex,
        timestampMs,
        chainDepth,
        options.ucanProofId,
      );
    } catch (err) {
      throw mapSagaError(err);
    }
    return {
      sagaId: raw.sagaId,
      receipt: raw.receipt ?? null,
      output: raw.output ?? null,
    };
  }

  /**
   * Opens the §5.4.5 / §6.2.4 cross-context STREAMING outlet-invocation saga
   * (SCP-OUT-047, bridge `outlet_streaming_saga_open`) from this context, as
   * the identity this context is bound to, and returns its
   * {@link StreamingSagaHandle}.
   *
   * This method makes no bridge call: the saga opens on the handle's first
   * `await` or iteration, where an open rejection (the §6.2.4 caller-principal
   * binding, a Prepare or Commit saga terminal, an input or UCAN refusal, a
   * target the instance does not hold) rejects as the matching typed SDK
   * error. The saga reaches `Committed` at seal-close, not at open (the
   * ADR-049 §3a streaming wait-model amendment).
   *
   * @throws {ValidationError} `SCP-VALID-7002`, synchronously, when
   *   `timestampMs` is not an integer in `0..2^64-1`, `chainDepth` not one in
   *   `0..255`, or `timeoutMs` or `estimatedChunkCount` not one in
   *   `0..2^32-1`.
   */
  invokeCrossContextStreamingSaga(
    options: InvokeCrossContextStreamingSagaOptions,
  ): StreamingSagaHandle {
    const params: StreamingSagaOpenParams = {
      sourceHandle: this.#context._rawHandle,
      targetContextId: options.target,
      callerDid: this.#context.identityDid,
      outletRegistrationId: options.outletId,
      inputJson: options.inputJson,
      assertedNonceHex: options.assertedNonceHex,
      timestampMs: requireBridgeU64("timestampMs", options.timestampMs),
      chainDepth: requireBridgeUint("chainDepth", options.chainDepth, U8_MAX),
      ucanToken: options.ucanToken,
      proofTokens: options.proofTokens,
      ucanProofId: options.ucanProofId,
      timeoutMs: optionalBridgeUint("timeoutMs", options.timeoutMs, U32_MAX),
      estimatedChunkCount: optionalBridgeUint(
        "estimatedChunkCount",
        options.estimatedChunkCount,
        U32_MAX,
      ),
    };
    return new StreamingSagaHandle(this.#native, params);
  }

  /**
   * Invoke `outletId` and return its {@link InvocationHandle}.
   *
   * This is the ONLY public invocation verb (SCP-OUT-006). The returned handle
   * is both `PromiseLike<Aggregate>` (`await handle`) and
   * `AsyncIterable<OutletStreamChunk>` (`for await (const chunk of handle)`);
   * the streaming NAPI ops are wrapped behind it. `invoke` itself performs no
   * I/O and does not block — the stream opens lazily on the first `await` /
   * iteration / control-plane call, where open-time rejections surface as the
   * matching typed SDK error.
   *
   * @param outletId Registration id of the target outlet.
   * @param inputJson The outlet input, a JSON text (validated against the
   *   outlet's `input_schema` at open).
   * @param options Named invocation options; `ucanToken` is required.
   * @throws {ValidationError} `SCP-VALID-7002`, synchronously, when
   *   `timeoutMs` or `estimatedChunkCount` is not an integer in `0..2^32-1`.
   */
  invoke(outletId: OutletId, inputJson: string, options: InvokeOptions): InvocationHandle {
    const params: StreamOpenParams = {
      contextHandle: this.#context._rawHandle,
      outletId,
      inputJson,
      callerDid: options.callerDid ?? this.#context.identityDid,
      ucanToken: options.ucanToken,
      proofTokens: options.proofTokens,
      spendingUcan: options.spendingUcan,
      timeoutMs: optionalBridgeUint("timeoutMs", options.timeoutMs, U32_MAX),
      estimatedChunkCount: optionalBridgeUint(
        "estimatedChunkCount",
        options.estimatedChunkCount,
        U32_MAX,
      ),
    };
    return new InvocationHandle(this.#native, params);
  }
}

// ---------------------------------------------------------------------------
// Cross-context STREAMING saga (§5.4.5 / §6.2.4, SCP-OUT-047)
// ---------------------------------------------------------------------------
//
// The STREAMING sibling of the unary block-until-terminal
// `ctx.outlets.invokeCrossContextSaga`. Per the ADR-049 §3a streaming wait-model
// amendment, the streaming saga returns its chunk receiver PROMPTLY at the
// Commit-transition (the caller consumes chunks as produced) and reaches
// `Committed` ASYNCHRONOUSLY at seal-close — it MUST NOT block until the stream
// terminates (an LLM stream can exceed the unary saga's ~95s bound; the credit
// ceiling bounds chunk COUNT, not wall-clock). The NAPI open
// (`outletStreamingSagaOpen`) returns a durable `sagaId` promptly, and the SDK
// drives the stream by polling `outletStreamingSagaPollNext(sagaId)` behind
// {@link StreamingSagaHandle} — modelled on the same-context
// {@link InvocationHandle}.
//
// There is NO live control plane (grantCredit / cancel) for the cross-context
// saga stream: per §6.2.5 / SCP-OUT-046 the cross-context stream runs with
// `cancel_ack_ceiling = u64::MAX` (no live mid-stream OutletCancel channel). The
// handle is therefore async-iterable + awaitable ONLY — the credit window is
// fixed at open via `estimatedChunkCount`.

/**
 * The minimal native cross-context streaming-saga surface the
 * {@link StreamingSagaHandle} dispatches through — the `outletStreamingSaga*`
 * methods on the NAPI `SCP` addon (see `crates/scp-ffi/napi/src/scp.rs`).
 * `outletStreamingSagaOpen` takes the source context handle, the target
 * context id (the bridge resolves it on the instance holding the source) and
 * the §6.2.4 saga argument set; `outletStreamingSagaPollNext` /
 * `…RecoverTruncatedClose` take the durable bridge-minted `sagaId` string.
 *
 * @internal
 */
export interface StreamingSagaNative {
  outletStreamingSagaOpen(
    sourceHandle: unknown,
    targetContextId: string,
    callerDid: string,
    outletRegistrationId: string,
    inputJson: string,
    assertedNonceHex: string,
    timestampMs: bigint,
    chainDepth: number,
    ucanToken: string,
    proofTokens?: readonly string[],
    ucanProofId?: string,
    timeoutMs?: number,
    estimatedChunkCount?: number,
  ): Promise<string>;
  outletStreamingSagaPollNext(sagaId: string): Promise<Uint8Array | number[] | null>;
  outletStreamingSagaRecoverTruncatedClose(sagaId: string, callerDid: string): Promise<void>;
}

/**
 * The immutable `outletStreamingSagaOpen` argument set, captured at
 * {@link OutletNamespace.invokeCrossContextStreamingSaga} and replayed on the
 * (lazy) first open. Mirrors the NAPI open param order exactly.
 *
 * @internal
 */
interface StreamingSagaOpenParams {
  readonly sourceHandle: unknown;
  readonly targetContextId: ContextId;
  readonly callerDid: string;
  readonly outletRegistrationId: OutletId;
  readonly inputJson: string;
  readonly assertedNonceHex: string;
  readonly timestampMs: bigint;
  readonly chainDepth: number;
  readonly ucanToken: string;
  readonly proofTokens: readonly string[] | undefined;
  readonly ucanProofId: string | undefined;
  readonly timeoutMs: number | undefined;
  readonly estimatedChunkCount: number | undefined;
}

/**
 * The async-iterable + awaitable handle for a §6.2.4 cross-context STREAMING
 * saga (SCP-OUT-047), returned by
 * {@link OutletNamespace.invokeCrossContextStreamingSaga}.
 *
 * Modelled on the same-context {@link InvocationHandle}, minus the live control
 * plane (there is no cross-context grantCredit / cancel — §6.2.5 / SCP-OUT-046).
 * It is simultaneously:
 *
 * - **`AsyncIterable<OutletStreamChunk>`** — `for await (const chunk of handle)`
 *   opens the saga on the first pull (`outletStreamingSagaOpen` returns the
 *   durable `sagaId` PROMPTLY at the Commit-transition, NOT block-until-terminal),
 *   then yields each {@link OutletStreamChunk} polled from
 *   `outletStreamingSagaPollNext(sagaId)` up to and including the terminal.
 *   Iteration stops on a terminal-flagged chunk (`End` / terminal `Error`) OR on
 *   `null` (an abnormal sender-drop terminal).
 * - **`PromiseLike<Aggregate>`** — `await handle` (equivalently
 *   {@link StreamingSagaHandle.aggregate}) drains to the terminal and resolves the
 *   {@link Aggregate} from the `End` chunk; a terminal `Error` chunk rejects with
 *   the typed {@link OutletError} it carried.
 *
 * The saga is opened LAZILY — `invokeCrossContextStreamingSaga` returns
 * immediately without starting the saga; the open (which drives the saga to the
 * Commit-transition and reserves escrow) happens on first iteration / `await`.
 * An open rejection — the §6.2.4 caller-principal binding, a Prepare/Commit saga
 * terminal, or an input/UCAN rejection — surfaces there as the matching typed SDK
 * error ({@link SagaAbortedError} / {@link SagaBusyError} /
 * {@link SagaNeedsRepairError} / {@link ValidationError} /
 * {@link UcanPermissionError}), and the receiver is never handed out.
 *
 * The handle is single-consumer: a concurrent second drive is DETECTED and
 * rejected on the common path (the `#draining` guard is held across the poll)
 * with {@link OutletProtocolError}. Callers MUST NOT share a handle across async
 * contexts — the guard is released between chunks, so this reliably catches the
 * common concurrent-drive footgun but is not a hard concurrency barrier.
 *
 * SDK-layer semantics are proven at this wrapper; the runtime-level
 * billed-count / execute-exactly-once guarantees are proven Rust-side
 * (SCP-OUT-047 runtime slice), not re-asserted here.
 */
export class StreamingSagaHandle
  implements PromiseLike<Aggregate>, AsyncIterable<OutletStreamChunk>
{
  readonly #native: StreamingSagaNative;
  readonly #params: StreamingSagaOpenParams;
  /** The durable supervisor-minted saga id (doubles as the poll key); `null` until the lazy first open. */
  #sagaId: string | null = null;
  /** Memoized open, so concurrent first-touches open only one saga. */
  #openPromise: Promise<string> | null = null;
  /** Set once a terminal chunk is observed, or the sender drops without one. */
  #closed = false;
  /** In-flight re-entrancy guard: `true` while a `next()` poll is outstanding. */
  #draining = false;
  /** Captured terminal state, read back by `aggregate()`. */
  #aggregate: Aggregate | null = null;
  #error: OutletError | null = null;
  /**
   * §5.4.5 receiver-side monotonicity cursor: the sequence the NEXT chunk must
   * carry. The bridge forwards A's operator-signed chunks VERBATIM over a
   * lossless ordered channel (no re-sequencing), so a non-contiguous sequence is
   * a {@link StreamGap} (defense-in-depth). There is NO live cancel plane, so the
   * gap is a purely local terminal — the SDK does NOT sign a receiver cancel
   * (unlike the same-context handle).
   */
  #expectedSequence = 0;

  /** @internal Construct via {@link OutletNamespace.invokeCrossContextStreamingSaga}, never directly. */
  constructor(native: StreamingSagaNative, params: StreamingSagaOpenParams) {
    this.#native = native;
    this.#params = params;
  }

  /** The durable saga id, available once the saga has been opened (after the first iteration / `await`); `null` before. */
  get sagaId(): string | null {
    return this.#sagaId;
  }

  /** Open the saga exactly once (idempotent), returning the durable saga id. */
  async #ensureOpen(): Promise<string> {
    if (this.#sagaId !== null) {
      return this.#sagaId;
    }
    if (this.#openPromise === null) {
      this.#openPromise = this.#open();
    }
    return await this.#openPromise;
  }

  async #open(): Promise<string> {
    const p = this.#params;
    try {
      const sagaId = await this.#native.outletStreamingSagaOpen(
        p.sourceHandle,
        p.targetContextId,
        p.callerDid,
        p.outletRegistrationId,
        p.inputJson,
        p.assertedNonceHex,
        p.timestampMs,
        p.chainDepth,
        p.ucanToken,
        p.proofTokens,
        p.ucanProofId,
        p.timeoutMs,
        p.estimatedChunkCount,
      );
      this.#sagaId = sagaId;
      return sagaId;
    } catch (cause) {
      // Reset so a later await / iteration can retry the open rather than
      // re-awaiting a memoized rejection. Open rejections — the §6.2.4
      // caller-principal binding, a Prepare/Commit saga terminal, or an
      // input/UCAN rejection — surface as the matching typed SDK error (saga
      // terminals via mapSagaError, everything else via mapBridgeError). The
      // receiver is NEVER handed out (#sagaId stays null).
      this.#openPromise = null;
      throw mapSagaError(cause);
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<OutletStreamChunk, undefined> {
    return this;
  }

  async next(): Promise<IteratorResult<OutletStreamChunk, undefined>> {
    if (this.#closed) {
      return { done: true, value: undefined };
    }
    if (this.#draining) {
      throw protocolViolation(
        "StreamingSagaHandle is already being drained by another consumer; a " +
          "cross-context streaming saga has a single shared drain — do not iterate " +
          "or await it from two async contexts concurrently",
      );
    }
    this.#draining = true;
    try {
      const sagaId = await this.#ensureOpen();
      let raw: Uint8Array | number[] | null;
      try {
        raw = await this.#native.outletStreamingSagaPollNext(sagaId);
      } catch (cause) {
        // A mid-drain bridge rejection (unknown / evicted saga_id, serialization
        // fault) surfaces as the matching SDK type.
        throw mapBridgeError(cause);
      }
      if (raw === null) {
        // Abnormal terminal: the sender dropped without a terminal chunk.
        this.#closed = true;
        return { done: true, value: undefined };
      }
      const chunk = OutletStreamChunk._fromBridgeBytes(toBytes(raw));
      if (chunk.sequence !== this.#expectedSequence) {
        // §5.4.5 "Ordering and gaps": a non-contiguous sequence is a
        // receiver-detected StreamGap. There is NO live cross-context cancel
        // plane (§6.2.5 / SCP-OUT-046), so the gap is a purely local terminal —
        // mark closed and throw WITHOUT yielding the offending chunk and WITHOUT
        // a bridge cancel round-trip.
        this.#closed = true;
        const gap = new StreamGap(
          `cross-context streaming-saga sequence gap: expected ${this.#expectedSequence}, ` +
            `got ${chunk.sequence} (§5.4.5)`,
        );
        this.#error = gap;
        throw gap;
      }
      this.#expectedSequence += 1;
      if (chunk.isTerminal) {
        // Terminal chunk closes the stream. Capture the terminal state for
        // aggregate(), mark closed, then still YIELD the terminal chunk so an
        // iterating consumer observes it.
        this.#closed = true;
        if (chunk.kind === "end") {
          this.#aggregate = {
            value: chunk.payload.aggregate,
            provenance: asRecord(chunk.payload.provenance),
            executionTimeMs: Number(chunk.payload.execution_time_ms ?? 0),
          };
        } else if (chunk.kind === "error") {
          this.#error = new OutletError(
            String(chunk.payload.message ?? "outlet stream error"),
            String(chunk.payload.code ?? "SCP-OUTLET-6000"),
          );
        }
      }
      return { done: false, value: chunk };
    } finally {
      this.#draining = false;
    }
  }

  // biome-ignore lint/suspicious/noThenProperty: StreamingSagaHandle is deliberately PromiseLike<Aggregate> — mirroring InvocationHandle, `await handle` is sugar over the primary `handle.aggregate()` verb.
  then<TResult1 = Aggregate, TResult2 = never>(
    onfulfilled?: ((value: Aggregate) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
  ): Promise<TResult1 | TResult2> {
    return this.aggregate().then(onfulfilled, onrejected);
  }

  /**
   * Drain the saga stream to its terminal and resolve the {@link Aggregate}.
   *
   * Idempotent: if the stream has already been drained (by `await` or by full
   * iteration), the captured `Aggregate` is returned without re-draining. A
   * terminal `Error` chunk rejects with the typed {@link OutletError} it carried;
   * a stream that ends without an `End` chunk rejects with {@link OutletProtocolError}.
   */
  async aggregate(): Promise<Aggregate> {
    while (!this.#closed) {
      const result = await this.next();
      if (result.done === true) {
        break;
      }
    }
    if (this.#error !== null) {
      throw this.#error;
    }
    if (this.#aggregate === null) {
      throw protocolViolation("cross-context streaming saga closed without an End chunk");
    }
    return this.#aggregate;
  }
}
