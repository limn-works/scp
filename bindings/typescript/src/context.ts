/**
 * Context module for the SCP TypeScript SDK.
 *
 * After Phase 4 PR 4 (#1549, ADR-048) Agent B1, `Context` collapses
 * to a pure handle type: no `#scp` backing, no instance methods that
 * touch the bridge, no static factories other than `_fromHandle`. All
 * context lifecycle and content operations (create, join, send,
 * receive, leave, close, outlet registration, governance, broadcast,
 * economic policy, TTL, export/import, event drain, etc.) live as
 * methods on the {@link SCP} class.
 *
 * Value interfaces defined in this module describe wire payloads the
 * SDK exchanges with the bridge (e.g. capability declaration results,
 * invitation decisions, metadata records). They remain exported as
 * types so callers can strongly type the JSON they pass to and
 * receive from `SCP` methods.
 *
 * See ADR-022 in `.docs/adrs/phase-4.md`, ADR-048, and
 * `.docs/scaffold/typescript.md`.
 */

import { ContextError, ValidationError } from "./errors";
import type { BridgeContextHandle } from "./internal/bridge";
import type { ContextId, OutletNative } from "./outlets";
import { contextId, OutletNamespace } from "./outlets";
import { __getNativeScp, type SCP } from "./scp";
import type { PublicGovernanceModel } from "./types";

// ---------------------------------------------------------------------------
// EconomicPolicy schema validation (§19.3, ADR-034)
// ---------------------------------------------------------------------------

/**
 * Validates that a JSON string conforms to the `EconomicPolicy` schema.
 *
 * Defense-in-depth at the SDK layer: this function checks required fields
 * and basic types so schema violations are caught before crossing the FFI
 * boundary.
 *
 * @throws {ValidationError} if the JSON is malformed or missing required fields.
 * @internal Exported as `_validateEconomicPolicyJson` for testing.
 */
export function _validateEconomicPolicyJson(json: string): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new ValidationError("invalid economic policy JSON: syntax error", "SCP-VALID-7001");
  }

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ValidationError("invalid economic policy JSON: expected an object", "SCP-VALID-7001");
  }

  const obj = parsed as Record<string, unknown>;

  if (typeof obj.locked !== "boolean") {
    throw new ValidationError(
      "invalid economic policy JSON: 'locked' must be a boolean",
      "SCP-VALID-7001",
    );
  }

  if (typeof obj.cost_schedule !== "object" || obj.cost_schedule === null) {
    throw new ValidationError(
      "invalid economic policy JSON: 'cost_schedule' must be an object",
      "SCP-VALID-7001",
    );
  }

  if (!Array.isArray(obj.payment_adapters)) {
    throw new ValidationError(
      "invalid economic policy JSON: 'payment_adapters' must be an array",
      "SCP-VALID-7001",
    );
  }

  if (typeof obj.payee !== "string") {
    throw new ValidationError(
      "invalid economic policy JSON: 'payee' must be a string",
      "SCP-VALID-7001",
    );
  }
}

// ---------------------------------------------------------------------------
// Client-side validation (SCP-297, spec §18.11.9)
//
// Each validator applies the rule spec §18.11.9 gives the node's
// `ContentPath::new`, `MimeType::new` and `validate_deploy_id`. The cases in
// `tests/conformance/vectors/broadcast_content_inputs.json` pin the verdicts.
// ---------------------------------------------------------------------------

/** The code a refused content path throws (`.docs/standards/sdk-common.md`). */
export const CONTENT_PATH_ERROR_CODE = "SCP-VALID-7500";

/** The code a refused MIME type throws (`.docs/standards/sdk-common.md`). */
export const MIME_TYPE_ERROR_CODE = "SCP-VALID-7501";

/** The code a refused deploy ID throws (`.docs/standards/sdk-common.md`). */
export const DEPLOY_ID_ERROR_CODE = "SCP-VALID-7502";

/**
 * Throws when `value` is not a string, or holds a UTF-16 surrogate with no
 * partner: such a string has no UTF-8 form, so the bridge would receive a
 * replacement character in its place.
 */
function _requireWellFormed(value: unknown, field: string, code: string): asserts value is string {
  if (typeof value !== "string") {
    throw new ValidationError(`${field} must be a string, got ${typeof value}`, "SCP-VALID-7005");
  }
  for (let i = 0; i < value.length; i++) {
    const unit = value.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
    }
    if (unit >= 0xd800 && unit <= 0xdfff) {
      throw new ValidationError(
        `${field} must be valid UTF-8, but it holds the unpaired surrogate U+${_cpHex(unit)}`,
        code,
      );
    }
  }
}

/** Maximum content path length in bytes. */
const MAX_CONTENT_PATH_BYTES = 1024;

/** Maximum deploy ID length in bytes. */
const MAX_DEPLOY_ID_BYTES = 128;

/**
 * Returns true for Unicode formatting/invisible characters.
 * Mirrors the Rust `is_unicode_formatting` helper.
 */
function _isUnicodeFormatting(cp: number): boolean {
  return (
    cp === 0x00a0 || // NBSP
    cp === 0x1680 || // Ogham space mark
    (cp >= 0x2000 && cp <= 0x200f) || // Typographic spaces (2000-200A) + ZWSP..RLM (200B-200F)
    cp === 0x2028 ||
    cp === 0x2029 ||
    (cp >= 0x202a && cp <= 0x202f) || // Bidi embedding controls + narrow no-break space
    cp === 0x205f ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    cp === 0x3000 ||
    cp === 0xfeff ||
    cp === 0xfffe ||
    cp === 0xffff
  );
}

/** RFC 7230 §3.2.6 tchar test (minus '%'). */
const TCHAR_RE = /^[a-zA-Z0-9!#$&'*+\-.^_`|~]+$/;

/** Forbidden substrings in content paths, paired with error messages. */
const _CONTENT_PATH_FORBIDDEN: [string, string][] = [
  ["\\", "ContentPath must not contain backslashes"],
  ["%", "ContentPath must not contain percent-encoded bytes"],
  ["?", "ContentPath must not contain query strings ('?')"],
  ["#", "ContentPath must not contain fragments ('#')"],
  ["\0", "ContentPath must not contain null bytes"],
  ["//", "ContentPath must not contain '//'"],
];

/** Formats a code point as a zero-padded uppercase hex string. */
function _cpHex(cp: number): string {
  return cp.toString(16).toUpperCase().padStart(4, "0");
}

/** Checks for forbidden substrings, control characters, and formatting chars. */
function _contentPathCharError(path: string): string | null {
  for (const [sub, msg] of _CONTENT_PATH_FORBIDDEN) {
    if (path.includes(sub)) return msg;
  }
  for (const ch of path) {
    const cp = ch.codePointAt(0) ?? 0;
    // C0 controls (U+0000-U+001F), DEL (U+007F), and C1 controls (U+0080-U+009F)
    if (cp <= 0x1f || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) {
      return `ContentPath must not contain control character U+${_cpHex(cp)}`;
    }
  }
  for (const ch of path) {
    const cp = ch.codePointAt(0) ?? 0;
    if (cp > 0x7f && _isUnicodeFormatting(cp)) {
      return `ContentPath must not contain non-ASCII whitespace/formatting U+${_cpHex(cp)}`;
    }
  }
  return null;
}

/** Checks structural rules (prefix, length, trailing slash, segments). */
function _contentPathStructureError(path: string): string | null {
  if (!path.startsWith("/")) return "ContentPath must start with '/'";
  if (new TextEncoder().encode(path).length > MAX_CONTENT_PATH_BYTES) {
    return `ContentPath exceeds ${MAX_CONTENT_PATH_BYTES} bytes`;
  }
  if (path.length > 1 && path.endsWith("/")) {
    return "ContentPath must not have trailing slash (except root '/')";
  }
  for (const segment of path.split("/").slice(1)) {
    if (segment === ".") return "ContentPath must not contain '.' segments";
    if (segment === "..") return "ContentPath must not contain '..' segments (directory traversal)";
  }
  return null;
}

/**
 * Validates a content path before any bridge call (SCP-297).
 *
 * Applies the rule spec §18.11.9 gives the node's `ContentPath::new`, after
 * the same NFC normalization.
 *
 * @throws {ValidationError} With `SCP-VALID-7500` if the path is invalid,
 *   naming the rule it breaks.
 * @internal
 */
export function _validateContentPath(path: string): void {
  _requireWellFormed(path, "ContentPath", CONTENT_PATH_ERROR_CODE);
  const normalized = path.normalize("NFC");
  const error = _contentPathStructureError(normalized) ?? _contentPathCharError(normalized);
  if (error) throw new ValidationError(error, CONTENT_PATH_ERROR_CODE);
}

/**
 * Validates a MIME type before any bridge call (SCP-297).
 *
 * Applies the rule spec §18.11.9 gives the node's `MimeType::new`: exactly
 * `type/subtype`, each part RFC 7230 token characters, no parameters, no
 * control characters.
 *
 * @throws {ValidationError} With `SCP-VALID-7501` if the MIME type is
 *   invalid, naming the rule it breaks.
 * @internal
 */
export function _validateMimeType(contentType: string): void {
  _requireWellFormed(contentType, "MimeType", MIME_TYPE_ERROR_CODE);
  if (!contentType) {
    throw new ValidationError("MimeType must not be empty", MIME_TYPE_ERROR_CODE);
  }
  for (const ch of contentType) {
    const cp = ch.codePointAt(0) ?? 0;
    // C0 controls (U+0000-U+001F), DEL (U+007F), and C1 controls (U+0080-U+009F)
    if (cp <= 0x1f || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) {
      throw new ValidationError(
        `MimeType must not contain control character U+${cp.toString(16).toUpperCase().padStart(4, "0")}`,
        MIME_TYPE_ERROR_CODE,
      );
    }
  }
  if (contentType.includes(";")) {
    throw new ValidationError(
      "MimeType must not contain parameters (';' not allowed)",
      MIME_TYPE_ERROR_CODE,
    );
  }
  const slashCount = [...contentType].filter((c) => c === "/").length;
  if (slashCount !== 1) {
    throw new ValidationError(
      "MimeType must be 'type/subtype' (exactly one '/')",
      MIME_TYPE_ERROR_CODE,
    );
  }
  const [typePart, subtypePart] = contentType.split("/", 2);
  if (!typePart || !subtypePart) {
    throw new ValidationError(
      "MimeType type and subtype must both be non-empty",
      MIME_TYPE_ERROR_CODE,
    );
  }
  // RFC 7230 §3.2.6 tchar validation
  if (!TCHAR_RE.test(typePart)) {
    throw new ValidationError(
      "MimeType type part contains invalid characters",
      MIME_TYPE_ERROR_CODE,
    );
  }
  if (!TCHAR_RE.test(subtypePart)) {
    throw new ValidationError(
      "MimeType subtype part contains invalid characters",
      MIME_TYPE_ERROR_CODE,
    );
  }
}

/**
 * Validates a deploy ID before any bridge call (SCP-297).
 *
 * Applies the rule spec §18.11.9 gives the node's `validate_deploy_id`: 1 to
 * 128 bytes of ASCII letters, digits, `-` and `_`.
 *
 * @throws {ValidationError} With `SCP-VALID-7502` if the deploy ID is
 *   invalid, naming the rule it breaks.
 * @internal
 */
export function _validateDeployId(deployId: string): void {
  _requireWellFormed(deployId, "deploy_id", DEPLOY_ID_ERROR_CODE);
  if (!deployId) {
    throw new ValidationError("deploy_id must not be empty", DEPLOY_ID_ERROR_CODE);
  }
  if (new TextEncoder().encode(deployId).length > MAX_DEPLOY_ID_BYTES) {
    throw new ValidationError(
      `deploy_id exceeds ${MAX_DEPLOY_ID_BYTES} bytes`,
      DEPLOY_ID_ERROR_CODE,
    );
  }
  if (!/^[a-zA-Z0-9\-_]+$/.test(deployId)) {
    throw new ValidationError(
      "deploy_id must be ASCII alphanumeric, '-', or '_'",
      DEPLOY_ID_ERROR_CODE,
    );
  }
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

/**
 * An opaque handle to an SCP context — a bounded, encrypted interaction
 * space.
 *
 * After Phase 4 PR 4 Agent B1, `Context` is a pure handle type: it
 * carries the context ID, the raw bridge handle, and the joined
 * identity DID. All lifecycle operations (`create`, `import`,
 * `leave`, `close`, `send`, `receive`, outlet registration, governance,
 * broadcast, economic policy, TTL, event drain, etc.) live as methods
 * on the {@link SCP} class. Pass a `Context` wherever the underlying
 * bridge call needs the context handle.
 *
 * Callers invoke lifecycle directly:
 *
 * ```typescript
 * const ctx = await scp.contextCreate(identity, params);
 * try {
 *   await scp.contextSend(ctx, identity.did, payload);
 * } finally {
 *   await scp.contextLeave(ctx, identity.did);
 * }
 * ```
 *
 * There is no `AsyncDisposable` integration: a pure handle cannot
 * self-leave because it no longer carries an `SCP` reference.
 */
export class Context {
  /** The unique identifier for this context. */
  readonly contextId: string;

  /** The opaque bridge handle; private, so callers pass the `Context` itself. */
  readonly #rawHandle: BridgeContextHandle;

  /** The DID of the identity that created/joined this context. */
  readonly identityDid: string;

  /**
   * @internal The owning `SCP` instance, or `null` for a bare handle. Backs
   *   the {@link outlets} accessor, whose streaming ops dispatch to the SCP
   *   native bridge (SCP-OUT-038, mirroring the Python `Context._scp`).
   */
  readonly #scp: SCP | null;

  private constructor(
    contextId: string,
    rawHandle: BridgeContextHandle,
    identityDid: string,
    scp: SCP | null,
  ) {
    this.contextId = contextId;
    this.#rawHandle = rawHandle;
    this.identityDid = identityDid;
    this.#scp = scp;
  }

  /**
   * This context's id as a {@link ContextId}, the type the outlet verbs take
   * (for example the `target` of `ctx.outlets.invokeCrossContextSaga`), so a
   * caller never wraps the id string by hand.
   */
  get id(): ContextId {
    return contextId(this.contextId);
  }

  /** @internal Opaque bridge handle — not part of the public API. */
  get _rawHandle(): BridgeContextHandle {
    return this.#rawHandle;
  }

  /**
   * Constructs a `Context` from an existing bridge handle.
   *
   * The `scp` parameter is retained so the {@link outlets} accessor can
   * dispatch the §5.4.5 streaming ops to the owning SCP native bridge
   * (SCP-OUT-038); it is otherwise unused (all other lifecycle operations
   * live as `SCP` methods that take the `Context`).
   *
   * @internal Phase 4 PR 4 (#1549, ADR-048) — used by `SCP.contextCreate`
   *   and related forwarders.
   */
  static _fromHandle(scp: SCP, raw: BridgeContextHandle, identityDid: string): Context {
    return new Context(raw.contextId, raw, identityDid, scp);
  }

  /**
   * Reports whether `value` is a `Context` this SDK constructed. The check
   * reads a private field, so an object that copies a `Context`'s public
   * fields, or one built from `Context.prototype`, does not pass.
   *
   * @internal Used by the `SCP` methods to reject a wrong argument with
   *   `SCP-VALID-7005` before any bridge call.
   */
  static _isContext(value: unknown): value is Context {
    return typeof value === "object" && value !== null && #scp in value;
  }

  /**
   * The outlet namespace for this context (SCP-OUT-006): register, invoke,
   * update, get, list, verify, deregister, `invokeCrossContextSaga` and
   * `invokeCrossContextStreamingSaga`, plus `sessions` and `offers`. `ctx.outlets.invoke(outletId, inputJson, { ucanToken })`
   * returns an {@link InvocationHandle} that is both `PromiseLike<Aggregate>`
   * (the aggregated result) and `AsyncIterable<OutletStreamChunk>` (per-chunk
   * streaming).
   *
   * @throws {ContextError} If this `Context` was created without an owning
   *   `SCP` instance (a bare handle used only for inspection).
   */
  get outlets(): OutletNamespace {
    if (this.#scp === null) {
      throw new ContextError(
        "Context has no bound SCP instance; obtain the context from an SCP " +
          "factory method (e.g. scp.contextCreate) to use ctx.outlets",
        "SCP-CTX-2000",
      );
    }
    const native = __getNativeScp(this.#scp) as unknown as OutletNative;
    return new OutletNamespace(native, this);
  }
}

// ---------------------------------------------------------------------------
// App Sandboxing (spec §8.4.1, §8.4.2, issue #595)
// ---------------------------------------------------------------------------

/** Result of validating a capability declaration. */
export interface DeclarationValidationResult {
  valid: boolean;
  grantedCapabilities: readonly string[];
  error: string | null;
  appDid: string;
}

// ---------------------------------------------------------------------------
// Invitation evaluation (#614)
// ---------------------------------------------------------------------------

/**
 * Result of evaluating a context invitation.
 */
export interface InvitationEvaluationResult {
  /** The pipeline decision: `"auto_accept"` or `"prompt_agent"`. */
  readonly decision: "auto_accept" | "prompt_agent";
}

// ---------------------------------------------------------------------------
// MetadataRecord inspection (§5.7.2, #615)
// ---------------------------------------------------------------------------

/** Structural metadata fields -- always visible before joining. */
export interface ActorStructuralMetadata {
  template_id: string | null;
  ceiling: string[];
  ceiling_policy: string;
  roles: unknown[];
  governance: PublicGovernanceModel;
  ttl: number | null;
  promotion_policy: string;
  memory_scope: string;
  mode: string;
  visibility_policy: Record<string, string>;
}

/** Operational metadata fields -- visibility governed by policy. */
export interface OperationalMetadata {
  member_count: number | null;
  context_age_secs: number | null;
  creator_did: string | null;
  name: string | null;
  description: string | null;
  economic_policy: string | null;
  outlet_count: number | null;
  child_contexts: string[] | null;
}

/** A signed context metadata record published for pre-join inspection (§5.7.2). */
export interface MetadataRecord {
  context_id: string;
  sequence: number;
  signer_did: string;
  timestamp: number;
  structural: ActorStructuralMetadata;
  operational: OperationalMetadata;
  signature: number[];
}
