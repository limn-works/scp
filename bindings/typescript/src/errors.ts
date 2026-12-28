/**
 * SCP error hierarchy for the TypeScript SDK.
 *
 * All errors thrown by the SDK are instances of `ScpError`. Each subclass maps
 * to one category in the cross-SDK error hierarchy defined in
 * `.docs/standards/sdk-common.md`.
 *
 * Error codes follow the `SCP-{CATEGORY}-{NUMBER}` format:
 *
 * | Category prefix | Range       | Category            |
 * |-----------------|-------------|---------------------|
 * | `SCP-IDENT-`    | 1000-1999   | Identity errors     |
 * | `SCP-CTX-`      | 2000-2999   | Context errors      |
 * | `SCP-PERM-`     | 3000-3999   | Permission errors   |
 * | `SCP-CRYPTO-`   | 4000-4999   | Crypto errors       |
 * | `SCP-TRANS-`    | 5000-5999   | Transport errors    |
 * | `SCP-OUTLET-`     | 6000-6999   | Outlet errors         |
 * | `SCP-VALID-`    | 7000-7999   | Validation errors   |
 * | `SCP-STORAGE-`  | 8000-8999   | Storage errors      |
 * | `SCP-ATTEST-`   | 9000-9999   | Attestation errors  |
 * | `SCP-MCP-`      | 10000-10999 | MCP errors          |
 * | `SCP-GOV-`      | 11000-11999 | Governance errors   |
 * | `SCP-ECON-`     | 12000-12999 | Economy errors      |
 *
 * See ADR-022 in `.docs/adrs/phase-4.md`.
 */

// ---------------------------------------------------------------------------
// ScpError — root of the error hierarchy
// ---------------------------------------------------------------------------

/**
 * Base error class for all SCP SDK errors.
 *
 * Every error thrown by the SDK is an instance of `ScpError`. Use `instanceof`
 * checks against subclasses for programmatic error handling. The `code` field
 * provides a stable, machine-readable identifier that does not change across
 * SDK versions.
 */
export class ScpError extends Error {
  readonly code: string;

  constructor(
    message: string,
    /** Stable error code, e.g. `"SCP-CTX-2001"`. */
    code: string,
  ) {
    super(message);
    this.name = "ScpError";
    this.code = code;
  }
}

// ---------------------------------------------------------------------------
// Subclasses — one per error category
// ---------------------------------------------------------------------------

/** DID creation, resolution, key rotation failures. */
export class IdentityError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "IdentityError";
  }
}

/** Context lifecycle (create, join, leave, close) failures. */
export class ContextError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "ContextError";
  }
}

/**
 * UCAN capability validation failures.
 *
 * Named `UcanPermissionError` to avoid shadowing the global `PermissionError`
 * in environments that define it (consistent with Python SDK naming convention
 * per `.docs/standards/sdk-common.md`).
 */
export class UcanPermissionError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "UcanPermissionError";
  }
}

/**
 * @deprecated Use `UcanPermissionError` instead. This alias exists for
 * backward compatibility during the rename transition.
 */
export const PermissionError = UcanPermissionError;

/** Encryption, decryption, signature failures. */
export class CryptoError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "CryptoError";
  }
}

/**
 * Thrown by a `KeyCustodyProvider` callback that holds no key for the
 * key id it was given. The native bridge reads the thrown error's `code`
 * (`"SCP-CRYPTO-4006"`) and reports a typed key-not-found; any other throw is
 * a custody error (`SCP-CRYPTO-4060`). A provider may equally throw any error
 * with that `code`. A custody sign the provider does not answer within the
 * runtime's signing budget fails with the custody timeout `SCP-CRYPTO-4062`.
 */
export class KeyNotFoundError extends CryptoError {
  constructor(message = "key not found") {
    super(message, "SCP-CRYPTO-4006");
    this.name = "KeyNotFoundError";
  }
}

/** Network, relay, connection failures. */
export class TransportError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "TransportError";
  }
}

// ---------------------------------------------------------------------------
// Outlet errors — the spec 05 §5.4.4 outlet error taxonomy
// ---------------------------------------------------------------------------

/**
 * The eight root classes of an outlet error (spec 05 §5.4.4, "Error
 * classes"). Each member's name and string value are the spec's own
 * spelling (`.docs/standards/typescript.md`, "Enum members of a name-bound
 * enumeration"); {@link OutletError.fromDescriptor} translates from the
 * lowercase wire spelling (`"protocol"`, `"authorization"`, ...).
 */
export enum OutletErrorClass {
  Protocol = "Protocol",
  Authorization = "Authorization",
  Input = "Input",
  Execution = "Execution",
  Output = "Output",
  Economic = "Economic",
  Transport = "Transport",
  Governance = "Governance",
}

/**
 * The relay URL category a Transport-class relay detail carries in place of a
 * raw URL (spec 05 §5.4.4). Wire spellings: `"wss"`, `"ws-loopback"`,
 * `"unknown"`.
 */
export enum RelayUrlKind {
  Wss = "Wss",
  WsLoopback = "WsLoopback",
  Unknown = "Unknown",
}

/** A `std::time::Duration` as the §5.4.4 retry policy carries it. */
export interface OutletRetryDuration {
  /** Whole seconds, a `u64`. */
  readonly secs: bigint;
  /** Sub-second nanoseconds, an integer in `[0, 1e9)`. */
  readonly nanos: number;
}

/**
 * Retry guidance an outlet error carries (spec 05 §5.4.4, "Retry guidance").
 */
export type RetryPolicy =
  | { readonly policy: "Never" }
  | { readonly policy: "Immediate" }
  | { readonly policy: "After"; readonly delay: OutletRetryDuration }
  | {
      readonly policy: "WithBackoff";
      readonly min: OutletRetryDuration;
      readonly max: OutletRetryDuration;
    };

/**
 * The typed per-class detail of an outlet error (spec 05 §5.4.4; Rust
 * `DetailBody`). `shape` names the variant. `OutletError` admits only the
 * shapes its class declares: Protocol takes `Protocol`, Authorization takes
 * `Authorization`, Input and Output take `FieldViolation`, Execution takes
 * `ExecutionTimeout` or `ExecutionPanic`, Economic takes `EconomicInsufficient`
 * or `EconomicAdapter`, Transport takes `TransportRateLimit` or
 * `TransportRelay`, and Governance takes `Governance`.
 */
export type OutletErrorDetail =
  | { readonly shape: "Protocol"; readonly rule: string }
  | { readonly shape: "Authorization"; readonly capability: string }
  | { readonly shape: "FieldViolation"; readonly fieldPath: string; readonly violation: string }
  | { readonly shape: "ExecutionTimeout"; readonly elapsedMs: bigint }
  | { readonly shape: "ExecutionPanic"; readonly panicLocationHash: Uint8Array }
  | { readonly shape: "EconomicInsufficient"; readonly needed: bigint; readonly currency: string }
  | { readonly shape: "EconomicAdapter"; readonly adapterId: string }
  | { readonly shape: "TransportRateLimit"; readonly retryAfterSecs: number }
  | { readonly shape: "TransportRelay"; readonly relayUrlKind: RelayUrlKind }
  | { readonly shape: "Governance"; readonly action: string };

/**
 * One entry of an outlet error's cross-context source chain (spec 05 §5.4.4,
 * "Cross-context wrapping"). `hopIndex` is the entry's slot in the chain:
 * slot `0` is the outermost caller's own context. `contextId` is 64 lowercase
 * hex characters, and `wrappedCode` has the form `SCP-OUTLET-6100..6199`.
 */
export interface ContextHop {
  readonly contextId: string;
  readonly hopIndex: number;
  readonly wrappedCode: string;
}

/** A `u64` in a descriptor: a `number` when it is a safe integer, else a `bigint`. */
export type DescriptorU64 = number | bigint;

/** A retry duration in descriptor form, as Rust serde writes `Duration`. */
export interface OutletRetryDurationDescriptor {
  readonly secs: DescriptorU64;
  readonly nanos: number;
}

/**
 * The descriptor form of an outlet error: the JSON object shape of one entry
 * of `tests/conformance/vectors/outlet_error_fixtures.json`, which is the
 * serde form of the Rust `class`, `retry`, `detail` and `ContextHop` types.
 * `message` is the developer-facing message, not the on-wire HMAC (spec 05
 * §5.4.4, "Envelope wire form"). `detail`, `source_chain`, `pad_nonce` and
 * `registration_event_id` are omitted when the error carries none.
 */
export interface OutletErrorDescriptor {
  readonly code: string;
  readonly slug: string;
  readonly class: string;
  readonly message: string;
  readonly retry: Readonly<Record<string, unknown>>;
  readonly detail?: Readonly<Record<string, unknown>>;
  readonly source_chain?: ReadonlyArray<Readonly<Record<string, unknown>>>;
  readonly pad_nonce?: string;
  readonly registration_event_id?: string;
}

/**
 * The fields every classified outlet error carries. The constructor of each
 * of the eight class types takes this object and refuses, with a
 * {@link ValidationError} `SCP-VALID-7005`, a `code` its class does not own
 * (spec 05 §5.4.4 code ranges), a `slug` the §5.4.4 slug regex rejects, a
 * `message` over 1024 UTF-8 bytes, a malformed retry policy or a backoff
 * whose `min` exceeds its `max`, a `detail` whose shape the class does not
 * declare or whose string exceeds 1024 UTF-8 bytes, a source chain of more
 * than 16 hops or with a hop whose `hopIndex` is not its slot, whose
 * `wrappedCode` is not `SCP-OUTLET-6100..6199` or whose `contextId` is not 64
 * lowercase hex characters, and a `padNonce` or `registrationEventId` of the
 * wrong length (`.docs/standards/sdk-common.md`, outlet error contract).
 */
export interface OutletErrorInit {
  /** The developer-facing message. The error's `message` is its PII-redacted form. */
  readonly message: string;
  readonly code: string;
  readonly slug: string;
  readonly retry: RetryPolicy;
  readonly detail?: OutletErrorDetail;
  readonly sourceChain?: readonly ContextHop[];
  /** The 16-byte per-envelope nonce (spec 05 §5.4.4 tag 11). */
  readonly padNonce?: Uint8Array;
  /** The 32-byte registration event id (spec 05 §5.4.4 tag 12). */
  readonly registrationEventId?: Uint8Array;
}

/**
 * Every DID, `did:<method>:<id>`. Linear in the text: a match can start only
 * at a `did:` literal, the method run holds no `:` so it ends before the next
 * `did:` begins, and a match consumes its id run.
 */
const DID_PATTERN = /did:[a-z0-9]+:[A-Za-z0-9._:%-]+/g;
/** The replacement for each redacted span. */
const REDACTED = "[redacted]";

/** `[A-Za-z]`. */
function isAsciiLetter(c: number): boolean {
  return (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

/** `[A-Za-z0-9.-]`, a character of an email's domain. */
function isEmailDomainChar(c: number): boolean {
  return isAsciiLetter(c) || (c >= 0x30 && c <= 0x39) || c === 0x2e || c === 0x2d;
}

/** `[A-Za-z0-9._%+-]`, a character of an email's local part. */
function isEmailLocalChar(c: number): boolean {
  return isEmailDomainChar(c) || c === 0x5f || c === 0x25 || c === 0x2b;
}

/**
 * The end of the email whose domain starts at `start` (just after its `@`),
 * or `-1`. The domain is the longest `[A-Za-z0-9.-]+\.[A-Za-z]{2,}` prefix of
 * the run of domain characters at `start`: the run's last `.` that has a
 * character before it in the run and two letters after it, then every letter
 * that follows. One backward pass over the run.
 */
function emailDomainEnd(text: string, start: number): number {
  let run = start;
  while (run < text.length && isEmailDomainChar(text.charCodeAt(run))) {
    run += 1;
  }
  for (let dot = run - 3; dot > start; dot -= 1) {
    if (
      text.charCodeAt(dot) === 0x2e &&
      isAsciiLetter(text.charCodeAt(dot + 1)) &&
      isAsciiLetter(text.charCodeAt(dot + 2))
    ) {
      let end = dot + 1;
      while (end < run && isAsciiLetter(text.charCodeAt(end))) {
        end += 1;
      }
      return end;
    }
  }
  return -1;
}

/**
 * `text` with every match of the SCP-OUT-031 email pattern
 * `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` replaced by `[redacted]`,
 * leftmost first, as the regular expression replaces them. One forward pass,
 * so the time is linear in the length of `text`: the regular expression
 * itself backtracks over every start in a long run of local-part characters.
 */
function redactEmails(text: string): string {
  let out = "";
  let kept = 0;
  let i = 0;
  while (i < text.length) {
    if (!isEmailLocalChar(text.charCodeAt(i))) {
      i += 1;
      continue;
    }
    const localStart = i;
    while (i < text.length && isEmailLocalChar(text.charCodeAt(i))) {
      i += 1;
    }
    if (text.charCodeAt(i) === 0x40) {
      const end = emailDomainEnd(text, i + 1);
      if (end >= 0) {
        out += text.slice(kept, localStart) + REDACTED;
        kept = end;
        i = end;
      }
    }
  }
  return out + text.slice(kept);
}

/**
 * Replaces every email address and every DID in `text` with `[redacted]`.
 *
 * Every {@link OutletError} runs its message through this function, so the
 * error's `message`, and its string form that a log line prints, carry no
 * address and no identifier (SCP-OUT-031, the PII redaction criterion).
 */
export function redactPii(text: string): string {
  return redactEmails(text).replace(DID_PATTERN, REDACTED);
}

/** The §5.4.4 slug regex, which is also the catalog-key regex. */
const SLUG_PATTERN = /^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$/;
/** The byte cap Rust `CATALOG_KEY_MAX_BYTES` sets on a slug or catalog key. */
const SLUG_MAX_BYTES = 256;
/** The §5.4.4 sub-block code form. */
const OUTLET_CODE_PATTERN = /^SCP-OUTLET-(61\d\d)$/;
/** The byte cap Rust `MESSAGE_MAX_BYTES` sets on a developer-facing message. */
const MESSAGE_MAX_BYTES = 1024;
/** The byte cap on each detail string (`.docs/standards/sdk-common.md`, outlet error contract). */
const DETAIL_STRING_MAX_BYTES = 1024;
/** The most hops a source chain holds (Rust `MAX_TRAIL_PAD_DEPTH`). */
const SOURCE_CHAIN_MAX_HOPS = 16;
/** A hop's `context_id`: a 32-byte context id in lowercase hex. */
const CONTEXT_ID_PATTERN = /^[0-9a-f]{64}$/;
/** The validation code every outlet error descriptor refusal carries. */
const DESCRIPTOR_REFUSAL_CODE = "SCP-VALID-7005";
const PAD_NONCE_LEN = 16;
const REGISTRATION_EVENT_ID_LEN = 32;
const PANIC_LOCATION_HASH_LEN = 32;
const U16_MAX = 0xffff;
const U32_MAX = 0xffffffff;
const U64_MAX = (1n << 64n) - 1n;
const NANOS_PER_SEC = 1_000_000_000;

/** The class order of the §5.4.4 code ranges: class `i` owns `6100 + 10i ..= 6109 + 10i`. */
const CLASS_BY_RANGE: readonly OutletErrorClass[] = [
  OutletErrorClass.Protocol,
  OutletErrorClass.Authorization,
  OutletErrorClass.Input,
  OutletErrorClass.Execution,
  OutletErrorClass.Output,
  OutletErrorClass.Economic,
  OutletErrorClass.Transport,
  OutletErrorClass.Governance,
];

const CLASS_TO_WIRE: Readonly<Record<OutletErrorClass, string>> = {
  [OutletErrorClass.Protocol]: "protocol",
  [OutletErrorClass.Authorization]: "authorization",
  [OutletErrorClass.Input]: "input",
  [OutletErrorClass.Execution]: "execution",
  [OutletErrorClass.Output]: "output",
  [OutletErrorClass.Economic]: "economic",
  [OutletErrorClass.Transport]: "transport",
  [OutletErrorClass.Governance]: "governance",
};

/** The detail shapes each class declares (Rust `OutletErrorClass::expected_detail`). */
const SHAPES_BY_CLASS: Readonly<Record<OutletErrorClass, readonly OutletErrorDetail["shape"][]>> = {
  [OutletErrorClass.Protocol]: ["Protocol"],
  [OutletErrorClass.Authorization]: ["Authorization"],
  [OutletErrorClass.Input]: ["FieldViolation"],
  [OutletErrorClass.Execution]: ["ExecutionTimeout", "ExecutionPanic"],
  [OutletErrorClass.Output]: ["FieldViolation"],
  [OutletErrorClass.Economic]: ["EconomicInsufficient", "EconomicAdapter"],
  [OutletErrorClass.Transport]: ["TransportRateLimit", "TransportRelay"],
  [OutletErrorClass.Governance]: ["Governance"],
};

// Frozen, because every error built with one of these policies shares the object.
const RETRY_NEVER: RetryPolicy = Object.freeze({ policy: "Never" });
const RETRY_IMMEDIATE: RetryPolicy = Object.freeze({ policy: "Immediate" });

/**
 * Every code the Rust registry allocates
 * (`crates/scp-protocol/src/context/outlets/error_codes.rs` `ALL_CODES`).
 */
const ALLOCATED_CODES: ReadonlySet<string> = new Set([
  "SCP-OUTLET-6100",
  "SCP-OUTLET-6101",
  "SCP-OUTLET-6110",
  "SCP-OUTLET-6114",
  "SCP-OUTLET-6115",
  "SCP-OUTLET-6120",
  "SCP-OUTLET-6130",
  "SCP-OUTLET-6131",
  "SCP-OUTLET-6132",
  "SCP-OUTLET-6133",
  "SCP-OUTLET-6135",
  "SCP-OUTLET-6140",
  "SCP-OUTLET-6150",
  "SCP-OUTLET-6160",
  "SCP-OUTLET-6170",
]);

/** Returns the class whose §5.4.4 range holds `code`, or `null` outside `6100..=6179`. */
function classOwningCode(code: string): OutletErrorClass | null {
  const m = OUTLET_CODE_PATTERN.exec(code);
  if (m?.[1] === undefined) {
    return null;
  }
  return CLASS_BY_RANGE[Math.floor((Number(m[1]) - 6100) / 10)] ?? null;
}

function refuse(reason: string): ValidationError {
  return new ValidationError(`malformed outlet error: ${reason}`, DESCRIPTOR_REFUSAL_CODE);
}

function isSlug(slug: string): boolean {
  return slug.length <= SLUG_MAX_BYTES && SLUG_PATTERN.test(slug);
}

function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * The validated fields an outlet error stores. A field the producer did not
 * send is `undefined`: a bridge error carries no retry, detail, chain, pad
 * nonce or registration event id.
 */
interface OutletEnvelope {
  readonly message: string;
  readonly code: string;
  readonly class: OutletErrorClass;
  readonly slug: string;
  readonly retry: RetryPolicy | undefined;
  readonly detail: OutletErrorDetail | undefined;
  readonly sourceChain: readonly ContextHop[] | undefined;
  readonly padNonce: Uint8Array | undefined;
  readonly registrationEventId: Uint8Array | undefined;
}

/**
 * Brands an {@link OutletEnvelope} so only this module can hand one to the
 * {@link OutletError} constructor: the symbol is not exported, so a caller
 * outside this module cannot attach a class to a generic `OutletError`.
 */
const ENVELOPE: unique symbol = Symbol("OutletEnvelope");
interface EnvelopeToken {
  readonly [ENVELOPE]: OutletEnvelope;
}

/** Returns `arg` when it is an envelope this module built for `cls`, else builds one from it. */
function envelopeFor(cls: OutletErrorClass, arg: OutletErrorInit | EnvelopeToken): EnvelopeToken {
  if (ENVELOPE in arg) {
    if (arg[ENVELOPE].class !== cls) {
      throw refuse(
        `an envelope of class ${CLASS_TO_WIRE[arg[ENVELOPE].class]} reached class ${CLASS_TO_WIRE[cls]}`,
      );
    }
    return arg;
  }
  return buildEnvelope(cls, arg);
}

/**
 * The key of the method that writes an error back as a descriptor, and the
 * second key that method requires. Neither symbol is exported, and the second
 * is no property key anywhere, so no code outside this module can call the
 * method, even by reflection: the method writes the unredacted message.
 */
const DESCRIBE: unique symbol = Symbol("OutletErrorDescribe");
const DESCRIBE_KEY: unique symbol = Symbol("OutletErrorDescribeKey");

function checkDuration(d: OutletRetryDuration, what: string): void {
  if (typeof d.secs !== "bigint" || d.secs < 0n || d.secs > U64_MAX) {
    throw refuse(`${what}.secs must be a u64`);
  }
  if (!Number.isInteger(d.nanos) || d.nanos < 0 || d.nanos >= NANOS_PER_SEC) {
    throw refuse(`${what}.nanos must be an integer in [0, 1e9)`);
  }
}

function checkRetry(retry: RetryPolicy): void {
  switch (retry.policy) {
    case "Never":
    case "Immediate":
      return;
    case "After":
      checkDuration(retry.delay, "retry.delay");
      return;
    case "WithBackoff":
      checkDuration(retry.min, "retry.min");
      checkDuration(retry.max, "retry.max");
      if (
        retry.min.secs > retry.max.secs ||
        (retry.min.secs === retry.max.secs && retry.min.nanos > retry.max.nanos)
      ) {
        throw refuse("retry.min exceeds retry.max");
      }
      return;
    default:
      throw refuse("retry.policy is not a RetryPolicy variant");
  }
}

function isU64(v: unknown): boolean {
  return typeof v === "bigint" && v >= 0n && v <= U64_MAX;
}

/** A detail string: a string of at most {@link DETAIL_STRING_MAX_BYTES} UTF-8 bytes. */
function isDetailString(v: unknown): boolean {
  return typeof v === "string" && utf8Length(v) <= DETAIL_STRING_MAX_BYTES;
}

/** Checks a detail's field types and caps; the shape-to-class rule is checked by the caller. */
function checkDetailFields(detail: OutletErrorDetail): void {
  const ok = ((): boolean => {
    switch (detail.shape) {
      case "Protocol":
        return isDetailString(detail.rule);
      case "Authorization":
        return isDetailString(detail.capability);
      case "FieldViolation":
        return isDetailString(detail.fieldPath) && isDetailString(detail.violation);
      case "ExecutionTimeout":
        return isU64(detail.elapsedMs);
      case "ExecutionPanic":
        return (
          detail.panicLocationHash instanceof Uint8Array &&
          detail.panicLocationHash.length === PANIC_LOCATION_HASH_LEN
        );
      case "EconomicInsufficient":
        return isU64(detail.needed) && isDetailString(detail.currency);
      case "EconomicAdapter":
        return isDetailString(detail.adapterId);
      case "TransportRateLimit":
        return (
          Number.isInteger(detail.retryAfterSecs) &&
          detail.retryAfterSecs >= 0 &&
          detail.retryAfterSecs <= U32_MAX
        );
      case "TransportRelay":
        return Object.values(RelayUrlKind).includes(detail.relayUrlKind);
      case "Governance":
        return isDetailString(detail.action);
      default:
        return false;
    }
  })();
  if (!ok) {
    throw refuse(`detail of shape ${String((detail as { shape: unknown }).shape)} is malformed`);
  }
}

function checkSourceChain(chain: readonly ContextHop[]): void {
  if (chain.length > SOURCE_CHAIN_MAX_HOPS) {
    throw refuse(`source_chain holds ${chain.length} hops, more than ${SOURCE_CHAIN_MAX_HOPS}`);
  }
  chain.forEach((hop, slot) => {
    if (typeof hop.contextId !== "string" || !CONTEXT_ID_PATTERN.test(hop.contextId)) {
      throw refuse(`source_chain[${slot}].context_id must be 64 lowercase hex characters`);
    }
    if (hop.hopIndex !== slot) {
      throw refuse(`source_chain[${slot}].hop_index must be its slot ${slot}`);
    }
    if (typeof hop.wrappedCode !== "string" || !OUTLET_CODE_PATTERN.test(hop.wrappedCode)) {
      throw refuse(`source_chain[${slot}].wrapped_code must have the form SCP-OUTLET-6100..6199`);
    }
  });
}

function checkBytes(
  bytes: Uint8Array | undefined,
  len: number,
  what: string,
): Uint8Array | undefined {
  if (bytes === undefined) {
    return undefined;
  }
  if (!(bytes instanceof Uint8Array) || bytes.length !== len) {
    throw refuse(`${what} must be ${len} bytes`);
  }
  return Uint8Array.from(bytes);
}

/** Validates `init` against `cls` and returns the stored envelope. */
function buildEnvelope(cls: OutletErrorClass, init: OutletErrorInit): EnvelopeToken {
  if (classOwningCode(init.code) !== cls) {
    throw refuse(`class ${CLASS_TO_WIRE[cls]} does not own code ${init.code}`);
  }
  if (typeof init.slug !== "string" || !isSlug(init.slug)) {
    throw refuse(`slug ${String(init.slug)} does not match the §5.4.4 slug regex`);
  }
  if (typeof init.message !== "string") {
    throw refuse("message must be a string");
  }
  if (utf8Length(init.message) > MESSAGE_MAX_BYTES) {
    throw refuse(`message exceeds ${MESSAGE_MAX_BYTES} bytes`);
  }
  checkRetry(init.retry);
  const detail = init.detail;
  if (detail !== undefined) {
    if (!SHAPES_BY_CLASS[cls].includes(detail.shape)) {
      throw refuse(`class ${CLASS_TO_WIRE[cls]} does not take a ${detail.shape} detail`);
    }
    checkDetailFields(detail);
  }
  const sourceChain =
    init.sourceChain === undefined ? undefined : init.sourceChain.map((hop) => ({ ...hop }));
  if (sourceChain !== undefined) {
    checkSourceChain(sourceChain);
  }
  return {
    [ENVELOPE]: {
      message: init.message,
      code: init.code,
      class: cls,
      slug: init.slug,
      retry: init.retry,
      detail,
      sourceChain,
      padNonce: checkBytes(init.padNonce, PAD_NONCE_LEN, "pad_nonce"),
      registrationEventId: checkBytes(
        init.registrationEventId,
        REGISTRATION_EVENT_ID_LEN,
        "registration_event_id",
      ),
    },
  };
}

// --- descriptor reading -----------------------------------------------------

function asRecord(v: unknown, what: string): Readonly<Record<string, unknown>> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw refuse(`${what} must be an object`);
  }
  return v as Readonly<Record<string, unknown>>;
}

function onlyKeys(rec: Readonly<Record<string, unknown>>, keys: readonly string[], what: string) {
  for (const k of Object.keys(rec)) {
    if (!keys.includes(k)) {
      throw refuse(`${what} carries unknown field ${k}`);
    }
  }
}

function str(rec: Readonly<Record<string, unknown>>, key: string, what: string): string {
  const v = rec[key];
  if (typeof v !== "string") {
    throw refuse(`${what}.${key} must be a string`);
  }
  return v;
}

function u64(rec: Readonly<Record<string, unknown>>, key: string, what: string): bigint {
  const v = rec[key];
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) {
    return BigInt(v);
  }
  if (typeof v === "bigint" && v >= 0n && v <= U64_MAX) {
    return v;
  }
  throw refuse(`${what}.${key} must be a u64 (a safe-integer number or a bigint)`);
}

function smallUint(
  rec: Readonly<Record<string, unknown>>,
  key: string,
  max: number,
  what: string,
): number {
  const v = rec[key];
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > max) {
    throw refuse(`${what}.${key} must be an integer in [0, ${max}]`);
  }
  return v;
}

function hexBytes(v: unknown, len: number, what: string): Uint8Array {
  if (typeof v !== "string" || v.length !== len * 2 || !/^[0-9a-f]*$/.test(v)) {
    throw refuse(`${what} must be ${len * 2} lowercase hex characters`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = Number.parseInt(v.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function readDuration(v: unknown, what: string): OutletRetryDuration {
  const rec = asRecord(v, what);
  onlyKeys(rec, ["secs", "nanos"], what);
  return { secs: u64(rec, "secs", what), nanos: smallUint(rec, "nanos", U32_MAX, what) };
}

function readRetry(v: unknown): RetryPolicy {
  const rec = asRecord(v, "retry");
  switch (rec.policy) {
    case "never":
      onlyKeys(rec, ["policy"], "retry");
      return { policy: "Never" };
    case "immediate":
      onlyKeys(rec, ["policy"], "retry");
      return { policy: "Immediate" };
    case "after":
      onlyKeys(rec, ["policy", "delay"], "retry");
      return { policy: "After", delay: readDuration(rec.delay, "retry.delay") };
    case "with-backoff":
      onlyKeys(rec, ["policy", "min", "max"], "retry");
      return {
        policy: "WithBackoff",
        min: readDuration(rec.min, "retry.min"),
        max: readDuration(rec.max, "retry.max"),
      };
    default:
      throw refuse(`retry.policy ${String(rec.policy)} is not a RetryPolicy variant`);
  }
}

const RELAY_URL_KIND_FROM_WIRE: ReadonlyMap<string, RelayUrlKind> = new Map([
  ["wss", RelayUrlKind.Wss],
  ["ws-loopback", RelayUrlKind.WsLoopback],
  ["unknown", RelayUrlKind.Unknown],
]);
const RELAY_URL_KIND_TO_WIRE: Readonly<Record<RelayUrlKind, string>> = {
  [RelayUrlKind.Wss]: "wss",
  [RelayUrlKind.WsLoopback]: "ws-loopback",
  [RelayUrlKind.Unknown]: "unknown",
};

/** Reads one descriptor detail field set; `shape` names the Rust `DetailBody` variant. */
function readDetailBody(rec: Readonly<Record<string, unknown>>): OutletErrorDetail {
  const w = "detail";
  const fields = (keys: readonly string[]) => onlyKeys(rec, ["shape", ...keys], w);
  switch (rec.shape) {
    case "protocol":
      fields(["rule"]);
      return { shape: "Protocol", rule: str(rec, "rule", w) };
    case "authorization":
      fields(["capability"]);
      return { shape: "Authorization", capability: str(rec, "capability", w) };
    case "field-violation":
      fields(["field_path", "violation"]);
      return {
        shape: "FieldViolation",
        fieldPath: str(rec, "field_path", w),
        violation: str(rec, "violation", w),
      };
    case "execution-timeout":
      fields(["elapsed_ms"]);
      return { shape: "ExecutionTimeout", elapsedMs: u64(rec, "elapsed_ms", w) };
    case "execution-panic":
      fields(["panic_location_hash"]);
      return { shape: "ExecutionPanic", panicLocationHash: readHash(rec.panic_location_hash) };
    default:
      return readDetailBodyTail(rec);
  }
}

function readDetailBodyTail(rec: Readonly<Record<string, unknown>>): OutletErrorDetail {
  const w = "detail";
  const fields = (keys: readonly string[]) => onlyKeys(rec, ["shape", ...keys], w);
  switch (rec.shape) {
    case "economic-insufficient":
      fields(["needed", "currency"]);
      return {
        shape: "EconomicInsufficient",
        needed: u64(rec, "needed", w),
        currency: str(rec, "currency", w),
      };
    case "economic-adapter":
      fields(["adapter_id"]);
      return { shape: "EconomicAdapter", adapterId: str(rec, "adapter_id", w) };
    case "transport-rate-limit":
      fields(["retry_after_secs"]);
      return {
        shape: "TransportRateLimit",
        retryAfterSecs: smallUint(rec, "retry_after_secs", U32_MAX, w),
      };
    case "transport-relay": {
      fields(["relay_url_kind"]);
      const kind = RELAY_URL_KIND_FROM_WIRE.get(str(rec, "relay_url_kind", w));
      if (kind === undefined) {
        throw refuse("detail.relay_url_kind is not a RelayUrlKind");
      }
      return { shape: "TransportRelay", relayUrlKind: kind };
    }
    case "governance":
      fields(["action"]);
      return { shape: "Governance", action: str(rec, "action", w) };
    default:
      throw refuse(`detail.shape ${String(rec.shape)} is not a DetailBody variant`);
  }
}

/** Reads the 32-byte panic hash, which Rust `serde_hash_32` writes as an array of bytes. */
function readHash(v: unknown): Uint8Array {
  if (
    !Array.isArray(v) ||
    v.length !== PANIC_LOCATION_HASH_LEN ||
    !v.every((b) => Number.isInteger(b) && b >= 0 && b <= 0xff)
  ) {
    throw refuse("detail.panic_location_hash must be an array of 32 bytes");
  }
  return Uint8Array.from(v as number[]);
}

function readSourceChain(v: unknown): ContextHop[] {
  if (!Array.isArray(v)) {
    throw refuse("source_chain must be an array");
  }
  if (v.length > SOURCE_CHAIN_MAX_HOPS) {
    throw refuse(`source_chain holds ${v.length} hops, more than ${SOURCE_CHAIN_MAX_HOPS}`);
  }
  return v.map((entry: unknown, slot) => {
    const what = `source_chain[${slot}]`;
    const rec = asRecord(entry, what);
    onlyKeys(rec, ["context_id", "hop_index", "wrapped_code"], what);
    return {
      contextId: str(rec, "context_id", what),
      hopIndex: smallUint(rec, "hop_index", U16_MAX, what),
      wrappedCode: str(rec, "wrapped_code", what),
    };
  });
}

const DESCRIPTOR_KEYS = [
  "code",
  "slug",
  "class",
  "message",
  "retry",
  "detail",
  "source_chain",
  "pad_nonce",
  "registration_event_id",
] as const;

// --- descriptor writing -----------------------------------------------------

function writeU64(v: bigint): DescriptorU64 {
  return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
}

function writeDuration(d: OutletRetryDuration): OutletRetryDurationDescriptor {
  return { secs: writeU64(d.secs), nanos: d.nanos };
}

function writeRetry(retry: RetryPolicy): Record<string, unknown> {
  switch (retry.policy) {
    case "Never":
      return { policy: "never" };
    case "Immediate":
      return { policy: "immediate" };
    case "After":
      return { policy: "after", delay: writeDuration(retry.delay) };
    case "WithBackoff":
      return {
        policy: "with-backoff",
        min: writeDuration(retry.min),
        max: writeDuration(retry.max),
      };
  }
}

function writeDetail(d: OutletErrorDetail): Record<string, unknown> {
  switch (d.shape) {
    case "Protocol":
      return { shape: "protocol", rule: d.rule };
    case "Authorization":
      return { shape: "authorization", capability: d.capability };
    case "FieldViolation":
      return { shape: "field-violation", field_path: d.fieldPath, violation: d.violation };
    case "ExecutionTimeout":
      return { shape: "execution-timeout", elapsed_ms: writeU64(d.elapsedMs) };
    case "ExecutionPanic":
      return { shape: "execution-panic", panic_location_hash: Array.from(d.panicLocationHash) };
    case "EconomicInsufficient":
      return { shape: "economic-insufficient", needed: writeU64(d.needed), currency: d.currency };
    case "EconomicAdapter":
      return { shape: "economic-adapter", adapter_id: d.adapterId };
    case "TransportRateLimit":
      return { shape: "transport-rate-limit", retry_after_secs: d.retryAfterSecs };
    case "TransportRelay":
      return { shape: "transport-relay", relay_url_kind: RELAY_URL_KIND_TO_WIRE[d.relayUrlKind] };
    case "Governance":
      return { shape: "governance", action: d.action };
  }
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Every outlet error, the base of the outlet error family.
 *
 * An error whose code falls in a spec 05 §5.4.4 class range
 * (`SCP-OUTLET-6100..=6179`) and whose producer named its class and slug is
 * an instance of exactly one of the eight class types
 * ({@link OutletProtocolError}, {@link OutletAuthorizationError},
 * {@link OutletInputError}, {@link OutletExecutionError},
 * {@link OutletOutputError}, {@link OutletEconomicError},
 * {@link OutletTransportError}, {@link OutletGovernanceError}), and its
 * `class` and `slug` are set. An `OutletError` built directly is the generic
 * outlet error: an outlet-family code outside those ranges
 * (`SCP-OUTLET-6000..=6099`), an `SCP-SAGA-` code on a saga error, or a bridge
 * message that is not exactly an outlet surface. Its `class`, `slug`,
 * `retry`, `detail`, `sourceChain`, `padNonce` and `registrationEventId` are
 * `undefined`.
 *
 * A field the producer did not send is `undefined`, never a default: an error
 * built from a bridge message carries a class and slug but no retry, detail,
 * chain, pad nonce or registration event id (`.docs/standards/sdk-common.md`,
 * outlet error contract).
 *
 * The constructor stores only the PII-redacted form of the message
 * ({@link redactPii}) in `message`, for every outlet error and saga terminal.
 * No public property or method returns the unredacted message.
 *
 * `OutletError.isOutletProtocolError(err)` and its seven siblings check the
 * `class` tag, not the prototype, so they also hold for an error built by a
 * second copy of this module.
 */
export class OutletError extends ScpError {
  /** The §5.4.4 class, or `undefined` for the generic outlet error. */
  readonly class: OutletErrorClass | undefined;
  /** The §5.4.4 slug, or `undefined` for the generic outlet error. */
  readonly slug: string | undefined;
  /** The retry guidance, or `undefined` when the producer sent none (every bridge error). */
  readonly retry: RetryPolicy | undefined;
  /** The typed per-class detail, or `undefined` when the error carries none. */
  readonly detail: OutletErrorDetail | undefined;
  /** The cross-context hop trail, outermost caller first, or `undefined` when the producer sent none. */
  readonly sourceChain: readonly ContextHop[] | undefined;
  /** The 16-byte per-envelope nonce, or `undefined` when the producer sent none. */
  readonly padNonce: Uint8Array | undefined;
  /** The 32-byte registration event id, or `undefined` when the producer sent none. */
  readonly registrationEventId: Uint8Array | undefined;
  /** The unredacted message, which only the module-internal descriptor export writes out. */
  readonly #unredactedMessage: string;

  constructor(message: string, code: string, envelope?: EnvelopeToken) {
    super(redactPii(message), code);
    this.name = "OutletError";
    this.#unredactedMessage = message;
    const env = envelope?.[ENVELOPE];
    this.class = env?.class;
    this.slug = env?.slug;
    this.retry = env?.retry;
    this.detail = env?.detail;
    this.sourceChain = env?.sourceChain;
    this.padNonce = env?.padNonce;
    this.registrationEventId = env?.registrationEventId;
  }

  /**
   * Builds the classified outlet error one descriptor describes.
   *
   * @throws {ValidationError} `SCP-VALID-7005` for a descriptor that is not
   *   an object, carries a field {@link OutletErrorDescriptor} does not name,
   *   names an unknown class, a code its class does not own, a malformed slug,
   *   a malformed retry policy, a detail whose shape its class does not
   *   declare, a `u64` given as a `number` that is not a safe integer, a
   *   `pad_nonce` or `registration_event_id` that is not lowercase hex of 16
   *   or 32 bytes, or breaks a cap {@link OutletErrorInit} names.
   */
  static fromDescriptor(descriptor: unknown): ClassifiedOutletError {
    const rec = asRecord(descriptor, "descriptor");
    onlyKeys(rec, DESCRIPTOR_KEYS, "descriptor");
    const wireClass = str(rec, "class", "descriptor");
    const cls = CLASS_BY_RANGE.find((c) => CLASS_TO_WIRE[c] === wireClass);
    if (cls === undefined) {
      throw refuse(`class ${wireClass} is not an OutletErrorClass`);
    }
    const init: OutletErrorInit = {
      message: str(rec, "message", "descriptor"),
      code: str(rec, "code", "descriptor"),
      slug: str(rec, "slug", "descriptor"),
      retry: readRetry(rec.retry),
      ...(rec.source_chain === undefined ? {} : { sourceChain: readSourceChain(rec.source_chain) }),
      ...(rec.detail === undefined
        ? {}
        : { detail: readDetailBody(asRecord(rec.detail, "detail")) }),
      ...(rec.pad_nonce === undefined
        ? {}
        : { padNonce: hexBytes(rec.pad_nonce, PAD_NONCE_LEN, "pad_nonce") }),
      ...(rec.registration_event_id === undefined
        ? {}
        : {
            registrationEventId: hexBytes(
              rec.registration_event_id,
              REGISTRATION_EVENT_ID_LEN,
              "registration_event_id",
            ),
          }),
    };
    return constructClassified(cls, init);
  }

  /**
   * Writes this error back as a descriptor, with the unredacted message. Only
   * {@link outletErrorDescriptor} calls it, with the module-private key.
   */
  [DESCRIBE](key: typeof DESCRIBE_KEY): OutletErrorDescriptor {
    if (key !== DESCRIBE_KEY) {
      throw refuse("descriptor export is internal to the SDK");
    }
    if (this.class === undefined || this.slug === undefined || this.retry === undefined) {
      throw refuse(`${this.code} carries no §5.4.4 class, slug and retry to describe`);
    }
    return {
      code: this.code,
      slug: this.slug,
      class: CLASS_TO_WIRE[this.class],
      message: this.#unredactedMessage,
      retry: writeRetry(this.retry),
      ...(this.detail === undefined ? {} : { detail: writeDetail(this.detail) }),
      ...(this.sourceChain === undefined
        ? {}
        : {
            source_chain: this.sourceChain.map((h) => ({
              context_id: h.contextId,
              hop_index: h.hopIndex,
              wrapped_code: h.wrappedCode,
            })),
          }),
      ...(this.padNonce === undefined ? {} : { pad_nonce: toHex(this.padNonce) }),
      ...(this.registrationEventId === undefined
        ? {}
        : { registration_event_id: toHex(this.registrationEventId) }),
    };
  }

  static isOutletProtocolError(err: unknown): err is OutletProtocolError {
    return hasClassTag(err, OutletErrorClass.Protocol);
  }

  static isOutletAuthorizationError(err: unknown): err is OutletAuthorizationError {
    return hasClassTag(err, OutletErrorClass.Authorization);
  }

  static isOutletInputError(err: unknown): err is OutletInputError {
    return hasClassTag(err, OutletErrorClass.Input);
  }

  static isOutletExecutionError(err: unknown): err is OutletExecutionError {
    return hasClassTag(err, OutletErrorClass.Execution);
  }

  static isOutletOutputError(err: unknown): err is OutletOutputError {
    return hasClassTag(err, OutletErrorClass.Output);
  }

  static isOutletEconomicError(err: unknown): err is OutletEconomicError {
    return hasClassTag(err, OutletErrorClass.Economic);
  }

  static isOutletTransportError(err: unknown): err is OutletTransportError {
    return hasClassTag(err, OutletErrorClass.Transport);
  }

  static isOutletGovernanceError(err: unknown): err is OutletGovernanceError {
    return hasClassTag(err, OutletErrorClass.Governance);
  }
}

/**
 * Writes `err` back as a descriptor, with its unredacted message. For an
 * error built by {@link OutletError.fromDescriptor}, the result equals the
 * input field for field.
 *
 * Internal to the SDK and its tests: `src/index.ts` does not export it,
 * because it returns the text the redactor removes from `message`
 * (`.docs/standards/sdk-common.md`, outlet error contract).
 *
 * @internal
 * @throws {ValidationError} `SCP-VALID-7005` for an error that carries no
 *   §5.4.4 class, slug or retry policy, which includes every error built from
 *   a bridge message.
 */
export function outletErrorDescriptor(err: OutletError): OutletErrorDescriptor {
  return err[DESCRIBE](DESCRIBE_KEY);
}

/**
 * Checks the class tag and that the code lies in that class's range, which a
 * second copy of this module's classes also satisfies.
 */
function hasClassTag(err: unknown, cls: OutletErrorClass): boolean {
  if (typeof err !== "object" || err === null) {
    return false;
  }
  const { class: tag, code } = err as { class?: unknown; code?: unknown };
  return tag === cls && typeof code === "string" && classOwningCode(code) === cls;
}

/** Protocol-class outlet error (`SCP-OUTLET-6100..=6109`, spec 05 §5.4.4). */
export class OutletProtocolError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6100";
  declare readonly class: OutletErrorClass.Protocol;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Protocol, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletProtocolError";
  }
}

/** Authorization-class outlet error (`SCP-OUTLET-6110..=6119`, spec 05 §5.4.4). */
export class OutletAuthorizationError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6110";
  declare readonly class: OutletErrorClass.Authorization;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Authorization, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletAuthorizationError";
  }
}

/** Input-class outlet error (`SCP-OUTLET-6120..=6129`, spec 05 §5.4.4). */
export class OutletInputError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6120";
  declare readonly class: OutletErrorClass.Input;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Input, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletInputError";
  }
}

/** Execution-class outlet error (`SCP-OUTLET-6130..=6139`, spec 05 §5.4.4). */
export class OutletExecutionError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6130";
  declare readonly class: OutletErrorClass.Execution;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Execution, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletExecutionError";
  }
}

/** Output-class outlet error (`SCP-OUTLET-6140..=6149`, spec 05 §5.4.4). */
export class OutletOutputError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6140";
  declare readonly class: OutletErrorClass.Output;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Output, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletOutputError";
  }
}

/** Economic-class outlet error (`SCP-OUTLET-6150..=6159`, spec 05 §5.4.4). */
export class OutletEconomicError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6150";
  declare readonly class: OutletErrorClass.Economic;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Economic, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletEconomicError";
  }
}

/** Transport-class outlet error (`SCP-OUTLET-6160..=6169`, spec 05 §5.4.4). */
export class OutletTransportError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6160";
  declare readonly class: OutletErrorClass.Transport;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Transport, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletTransportError";
  }
}

/** Governance-class outlet error (`SCP-OUTLET-6170..=6179`, spec 05 §5.4.4). */
export class OutletGovernanceError extends OutletError {
  static readonly code: string = "SCP-OUTLET-6170";
  declare readonly class: OutletErrorClass.Governance;
  declare readonly slug: string;

  constructor(init: OutletErrorInit | EnvelopeToken) {
    const env = envelopeFor(OutletErrorClass.Governance, init);
    super(env[ENVELOPE].message, env[ENVELOPE].code, env);
    this.name = "OutletGovernanceError";
  }
}

/** An outlet error that carries a §5.4.4 class: one of the eight class types. */
export type ClassifiedOutletError =
  | OutletProtocolError
  | OutletAuthorizationError
  | OutletInputError
  | OutletExecutionError
  | OutletOutputError
  | OutletEconomicError
  | OutletTransportError
  | OutletGovernanceError;

function constructClassified(
  cls: OutletErrorClass,
  init: OutletErrorInit | EnvelopeToken,
): ClassifiedOutletError {
  switch (cls) {
    case OutletErrorClass.Protocol:
      return new OutletProtocolError(init);
    case OutletErrorClass.Authorization:
      return new OutletAuthorizationError(init);
    case OutletErrorClass.Input:
      return new OutletInputError(init);
    case OutletErrorClass.Execution:
      return new OutletExecutionError(init);
    case OutletErrorClass.Output:
      return new OutletOutputError(init);
    case OutletErrorClass.Economic:
      return new OutletEconomicError(init);
    case OutletErrorClass.Transport:
      return new OutletTransportError(init);
    case OutletErrorClass.Governance:
      return new OutletGovernanceError(init);
  }
}

/**
 * The whole outlet surface a bridge reports for an outlet error: the Rust
 * `ContextError::Outlet` display `[<code>] <class>: <slug>`. The slug is
 * checked by {@link isSlug} after the match.
 */
const BRIDGE_OUTLET_SURFACE = /^\[(SCP-OUTLET-\d{4})\] ([a-z]+): (\S+)$/;

/**
 * Builds the outlet error a napi-rs bridge error carrying an `SCP-OUTLET-`
 * code reports.
 *
 * The napi-rs bridge raises `ScpNapiError::Outlet` as
 * `[<code>] outlet error: <text>`. The error is one of the eight class types
 * only when the whole `<text>` is the outlet surface `[<code>] <class>: <slug>`
 * of the same code: the code is allocated, `<class>` is the wire name of the
 * class whose range holds the code, and `<slug>` matches the §5.4.4 slug
 * regex. The class type carries that class and slug and nothing else, because
 * the bridge text carries no retry, detail, chain, pad nonce or registration
 * event id. Every other text yields the generic {@link OutletError}, with the
 * code and the redacted message (`.docs/standards/sdk-common.md`, outlet
 * error contract). The stream-open rejection text
 * `outlet stream open rejected (<code>): <slug>`, which each bridge's
 * `open_rejection_to_err` renders, is not the outlet surface, so it yields
 * the generic error.
 */
function outletErrorFromBridge(message: string, code: string): OutletError {
  const prefix = `[${code}] outlet error: `;
  const cls = classOwningCode(code);
  if (cls === null || !ALLOCATED_CODES.has(code) || !message.startsWith(prefix)) {
    return new OutletError(message, code);
  }
  const surface = BRIDGE_OUTLET_SURFACE.exec(message.slice(prefix.length));
  const [, surfaceCode, wireClass, slug] = surface ?? [];
  if (
    surfaceCode !== code ||
    wireClass !== CLASS_TO_WIRE[cls] ||
    slug === undefined ||
    !isSlug(slug)
  ) {
    return new OutletError(message, code);
  }
  return constructClassified(cls, {
    [ENVELOPE]: {
      message,
      code,
      class: cls,
      slug,
      retry: undefined,
      detail: undefined,
      sourceChain: undefined,
      padNonce: undefined,
      registrationEventId: undefined,
    },
  });
}

/**
 * A stream-credit grant value outside the valid `u32` range (§5.4.5).
 *
 * Thrown at {@link Credit} construction — `new Credit(0)`, `new Credit(-1)`,
 * `new Credit(2 ** 32)`, and non-integer / non-number values all throw this
 * UNIFORMLY (never a bare `RangeError` / `TypeError`). It is an Input-class
 * error, code `SCP-OUTLET-6120`, slug `input.invalid-grant` (spec 05 §5.4.4,
 * "Slugs"): a bad caller-supplied scalar is an input range violation. The
 * valid range is the non-zero `u32` interval `[1, 2**32)`.
 */
export class InvalidGrant extends OutletInputError {
  static readonly code: string = "SCP-OUTLET-6120";
  static readonly slug = "input.invalid-grant";

  constructor(message: string) {
    super({ message, code: InvalidGrant.code, slug: InvalidGrant.slug, retry: RETRY_NEVER });
    this.name = "InvalidGrant";
  }
}

/**
 * A control-plane call on a handle whose stream already reached a terminal.
 *
 * Thrown by `InvocationHandle.grantCredit` and `InvocationHandle.cancel`
 * when the handle's stream has already delivered a terminal chunk (an `End`
 * or a terminal `Error`) — the §5.4.5 InvocationHandle lifecycle guard
 * (SCP-OUT-038, API MAJOR 24). A Protocol-class session-lifecycle error, code
 * `SCP-OUTLET-6101`, slug `protocol.stream-already-closed` (spec 05 §5.4.4).
 */
export class StreamAlreadyClosed extends OutletProtocolError {
  static readonly code: string = "SCP-OUTLET-6101";
  static readonly slug = "protocol.stream-already-closed";

  constructor(message: string) {
    super({
      message,
      code: StreamAlreadyClosed.code,
      slug: StreamAlreadyClosed.slug,
      retry: RETRY_NEVER,
    });
    this.name = "StreamAlreadyClosed";
  }
}

/**
 * A gap (missing sequence) in an outlet stream's chunk sequence (§5.4.5).
 *
 * Sequence values are strictly monotonic per `request_id`; a receiver that
 * observes a gap (a missing or regressed sequence) MUST cancel the stream and
 * surface this error (spec §5.4.5 "Ordering and gaps"). The SDK
 * {@link InvocationHandle} drain is that receiver: it tracks the expected next
 * sequence and, on any non-contiguous chunk, signs an `OutletCancel` through
 * the bridge and throws this error. A same-context stream flows over a
 * lossless ordered channel so a gap never occurs in production — this is a
 * defense-in-depth monotonicity check mirroring the §5.4.5 receiver-side
 * recheck posture.
 *
 * An Execution-class error, code `SCP-OUTLET-6131`, slug
 * `execution.stream-gap`, whose §5.4.4 default retry policy is `Immediate`
 * (the caller reruns the invocation).
 */
export class StreamGap extends OutletExecutionError {
  static readonly code: string = "SCP-OUTLET-6131";
  static readonly slug = "execution.stream-gap";

  constructor(message: string) {
    super({ message, code: StreamGap.code, slug: StreamGap.slug, retry: RETRY_IMMEDIATE });
    this.name = "StreamGap";
  }
}

/** Input validation, schema, parameter failures. */
export class ValidationError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "ValidationError";
  }
}

/** Storage read, write, or serialization failures. */
export class StorageError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "StorageError";
  }
}

/** Device attestation or attestation chain verification failures. */
export class AttestationError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "AttestationError";
  }
}

/** MCP server, client, or protocol failures. */
export class McpError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "McpError";
  }
}

/** Governance proposal, vote, or dispatch failures (SCP-GOV-* range). */
export class GovernanceError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "GovernanceError";
  }
}

/**
 * A bridge reported a governance name this SDK version does not enumerate.
 *
 * Every bridge names what a governance call did through one shared mapping in
 * `scp_ffi_common::governance_result`: an action outcome
 * (`GOVERNANCE_ACTION_RESULTS`), a proposal status (`PROPOSAL_STATUSES`), and
 * a rejection reason (`REJECTION_REASONS`). An SDK older than its bridge reads
 * a name none of those lists carries. `memberRoleFromBridge` throws it too, for
 * a role name that is neither built in nor a name `validate_role_name` admits
 * for a custom role. This error reports that name instead of
 * substituting a known one: governance decides authorization, and a
 * substituted name reports an action or status the engine never reported.
 */
export class UnknownGovernanceOutcomeError extends GovernanceError {
  /**
   * The name the bridge reported, or the whole response when the response
   * carried no readable name.
   */
  readonly rawOutcome: string;

  constructor(message: string, rawOutcome: string, code = "SCP-GOV-11040") {
    super(message, code);
    this.name = "UnknownGovernanceOutcomeError";
    this.rawOutcome = rawOutcome;
  }
}

/** Economy / payment / spending UCAN / budget failures (SCP-ECON-* range). */
export class EconomyError extends ScpError {
  constructor(message: string, code: string) {
    super(message, code);
    this.name = "EconomyError";
  }
}

// ---------------------------------------------------------------------------
// Cross-context outlet-invocation saga (§6.2.4 / ADR-049 §3a) terminal errors
// ---------------------------------------------------------------------------
//
// These three subclasses surface the typed terminal space of the §6.2.4
// cross-context outlet-invocation saga. They extend `OutletError` (the saga is a
// outlet operation) and each carries the structured terminal datum the contract
// makes load-bearing as a NAMED, read-only field. The napi bridge collapses the
// typed `SagaError` into a single `Error` whose only payload is the
// `ScpNapiError` Display string; `mapSagaError` reverses that string back into
// the matching class below, preserving the datum.

/**
 * A §6.2.4 saga that ended in an `Aborted` terminal, with the code
 * `decompose_saga_error` (crates/scp-ffi/common/src/saga_errors.rs) gives it.
 *
 * An `Aborted` terminal may be a PERMANENT rejection the caller must not
 * blindly retry, OR a RETRYABLE transient (rate limit / participant-actor
 * unavailable).
 */
export class SagaAbortedError extends OutletError {
  /**
   * Rate-limit back-off hint in milliseconds when the tripped limiter can
   * compute one, or `null` when no precise back-off instant exists. NEVER `0`
   * — a `0` would read as "retry immediately" and re-trip the same hard limit.
   */
  readonly retryAfterMs: number | null;

  constructor(message: string, code = "SCP-SAGA-13067", retryAfterMs: number | null = null) {
    super(message, code);
    this.name = "SagaAbortedError";
    this.retryAfterMs = retryAfterMs;
  }
}

/**
 * A §6.2.4 saga exhausted its Commit retries and may have diverged (a partial
 * commit requiring operator repair).
 */
export class SagaNeedsRepairError extends OutletError {
  /** The durable operator-repair handle for the diverged saga, PII-redacted like `message`. */
  readonly sagaId: string;

  constructor(message: string, code = "SCP-SAGA-13065", sagaId = "") {
    super(message, code);
    this.name = "SagaNeedsRepairError";
    this.sagaId = redactPii(sagaId);
  }
}

/**
 * A §6.2.4 saga's participant context set overlapped an in-flight saga
 * (per-participant-context-set gating, §5.15.4).
 */
export class SagaBusyError extends OutletError {
  /** The shared context id that overlapped an in-flight saga, PII-redacted like `message`. */
  readonly contendedContext: string;

  constructor(message: string, code = "SCP-SAGA-13066", contendedContext = "") {
    super(message, code);
    this.name = "SagaBusyError";
    this.contendedContext = redactPii(contendedContext);
  }
}

// ---------------------------------------------------------------------------
// Error parsing — bridge error message to typed ScpError
// ---------------------------------------------------------------------------

/**
 * Error code prefix to ScpError subclass mapping.
 *
 * The napi-rs bridge encodes errors as `"[{code}] {category} error: {message}"`,
 * which includes a bracketed code prefix that this function parses.
 */
type ScpErrorConstructor = new (message: string, code: string) => ScpError;

const ERROR_PREFIX_MAP: ReadonlyArray<readonly [string, ScpErrorConstructor]> = [
  ["SCP-IDENT-", IdentityError],
  ["SCP-CTX-", ContextError],
  ["SCP-PERM-", UcanPermissionError],
  ["SCP-CRYPTO-", CryptoError],
  ["SCP-TRANS-", TransportError],
  ["SCP-OUTLET-", OutletError],
  ["SCP-VALID-", ValidationError],
  ["SCP-STORAGE-", StorageError],
  ["SCP-ATTEST-", AttestationError],
  ["SCP-MCP-", McpError],
  ["SCP-GOV-", GovernanceError],
  ["SCP-ECON-", EconomyError],
];

/**
 * Parses a bridge error message and constructs the appropriate `ScpError`
 * subclass.
 *
 * Bridge errors follow the format `"[SCP-CATEGORY-NUMBER] description"`.
 * If the error message does not match any known prefix, a generic `ScpError`
 * is returned.
 *
 * @param error - The raw error from the bridge layer (Error, string, or unknown).
 * @returns A typed `ScpError` subclass instance.
 */
export function mapBridgeError(error: unknown): ScpError {
  // Pass already-typed SDK errors through untouched. SDK guard layers throw
  // fully-formed `ScpError` subclasses whose stable `.code` is the constructor
  // argument, not embedded in the message text. Re-deriving the code from the
  // message via the
  // bracket regex below cannot find a `[SCP-CAT-NNNN]` token in those messages,
  // so it would fall back to `SCP-UNKNOWN-0000` and downgrade a precise typed
  // error (e.g. `TransportError` → generic `ScpError`). An already-typed error
  // already carries the structured truth; re-mapping can only lose information.
  if (error instanceof ScpError) {
    return error;
  }

  const message = error instanceof Error ? error.message : String(error);

  // Try to extract the bracketed error code: "[SCP-IDENT-1001]".
  // Anchored at ^ so a code embedded mid-message (e.g. in advice text) is
  // not mistakenly extracted as the primary code (Fix 4).
  const codeMatch = /^\[([A-Z]+-[A-Z]+-\d+)\]/.exec(message);
  const code = codeMatch?.[1] ?? "SCP-UNKNOWN-0000";

  for (const [prefix, ErrorClass] of ERROR_PREFIX_MAP) {
    if (code.startsWith(prefix)) {
      // An outlet code in a spec 05 §5.4.4 class range builds that class's
      // type; `outletErrorFromBridge` keeps every other outlet code generic.
      if (ErrorClass === OutletError) {
        return outletErrorFromBridge(message, code);
      }
      return new ErrorClass(message, code);
    }
  }

  return new ScpError(message, code);
}

/**
 * Maps a §6.2.4 cross-context outlet-invocation saga terminal error onto its SDK
 * exception class.
 *
 * The napi bridge collapses the typed `SagaError` terminal into a single
 * `Error` whose only payload is the `ScpNapiError` Display string:
 *
 *   - `[{code}] saga aborted: {message} (retry_after_ms={null|<u64>})`
 *   - `[{code}] saga needs repair: {message} (saga_id={saga_id})`
 *   - `[{code}] saga busy: {message} (contended_context={contended_context})`
 *
 * This function reverses the structured terminal datum out of that suffix.
 * The Display suffix is ALWAYS terminal, so the datum regexes are
 * end-anchored (`\s*$`); end-anchored is therefore last-anchored — a decoy
 * `(retry_after_ms=…)` embedded inside `{message}` is non-terminal and cannot
 * match, so only the genuine trailing datum is read.
 *
 * The phrase after the `[{code}] ` prefix decides the class, whatever the
 * code, as the PyO3 and UniFFI bridges classify a saga terminal by its kind:
 * a saga refused by Supervisor shutdown is `saga aborted:` with
 * `SCP-CTX-2138`. Every other NAPI error variant has its own phrase there, so
 * an error without a saga phrase delegates to {@link mapBridgeError}
 * unchanged, except an `SCP-SAGA-` code with an unrecognized phrase, which
 * stays an `OutletError`.
 *
 * @param error - The raw error from the bridge layer (Error, string, or unknown).
 * @returns A typed saga `ScpError` subclass, or whatever `mapBridgeError` yields.
 */
export function mapSagaError(error: unknown): ScpError {
  const message = error instanceof Error ? error.message : String(error);

  // Dispatch on the phrase ANCHORED immediately after the `[{code}] ` prefix,
  // reading the code from the same start-anchored bracket. The NAPI Display
  // format (crates/scp-ffi/napi/src/error.rs) fixes the phrase there; a code or
  // phrase substring appearing only inside {message} is non-terminal and must
  // not win — same anchoring discipline as the end-anchored datum extraction.
  const phraseMatch = /^\s*\[(SCP-[A-Z]+-\d+)\] saga (aborted|needs repair|busy):/.exec(message);
  const sagaCode = /^\s*\[(SCP-SAGA-\d+)\]/.exec(message)?.[1];
  const code = phraseMatch?.[1] ?? sagaCode;
  if (code === undefined) {
    // Not a saga terminal — defer to the generic bridge error mapping.
    return mapBridgeError(error);
  }
  switch (phraseMatch?.[2]) {
    case "aborted": {
      const m = /\(retry_after_ms=(null|\d+)\)\s*$/.exec(message);
      const datum = m?.[1];
      // null / absent ⇒ null, NEVER 0 (a `0` would read as "retry immediately").
      const retryAfterMs = datum === undefined || datum === "null" ? null : Number(datum);
      return new SagaAbortedError(message, code, retryAfterMs);
    }
    case "needs repair": {
      const m = /\(saga_id=([^()]*)\)\s*$/.exec(message);
      return new SagaNeedsRepairError(message, code, m?.[1] ?? "");
    }
    case "busy": {
      const m = /\(contended_context=([^()]*)\)\s*$/.exec(message);
      return new SagaBusyError(message, code, m?.[1] ?? "");
    }
    default:
      // An SCP-SAGA code with an unrecognized phrase → preserve classification
      // as OutletError rather than silently dropping it.
      return new OutletError(message, code);
  }
}
