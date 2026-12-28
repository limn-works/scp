/**
 * Tests for the ScpError hierarchy and error mapping.
 *
 * See `.docs/standards/sdk-common.md` for the cross-SDK error hierarchy.
 */

import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  AttestationError,
  type ClassifiedOutletError,
  ContextError,
  CryptoError,
  EconomyError,
  GovernanceError,
  IdentityError,
  InvalidGrant,
  McpError,
  mapBridgeError,
  mapSagaError,
  OutletAuthorizationError,
  OutletEconomicError,
  OutletError,
  OutletErrorClass,
  OutletExecutionError,
  OutletGovernanceError,
  OutletInputError,
  OutletOutputError,
  OutletProtocolError,
  OutletTransportError,
  outletErrorDescriptor,
  PermissionError,
  redactPii,
  SagaAbortedError,
  SagaBusyError,
  SagaNeedsRepairError,
  ScpError,
  StorageError,
  TransportError,
  UcanPermissionError,
  ValidationError,
} from "../src/errors";
import { wrapBridgeErrors } from "../src/internal/bridge";
import { type CatalogKey, Credit, catalogKey } from "../src/outlets";

describe("ScpError hierarchy", () => {
  it("ScpError is the root error class", () => {
    const err = new ScpError("test", "SCP-TEST-0000");
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(ScpError);
    expect(err.name).toBe("ScpError");
    expect(err.message).toBe("test");
    expect(err.code).toBe("SCP-TEST-0000");
  });

  it("IdentityError extends ScpError", () => {
    const err = new IdentityError("identity failed", "SCP-IDENT-1001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(IdentityError);
    expect(err.name).toBe("IdentityError");
    expect(err.code).toBe("SCP-IDENT-1001");
  });

  it("ContextError extends ScpError", () => {
    const err = new ContextError("context failed", "SCP-CTX-2001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(ContextError);
    expect(err.name).toBe("ContextError");
  });

  it("UcanPermissionError extends ScpError", () => {
    const err = new UcanPermissionError("denied", "SCP-PERM-3001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(UcanPermissionError);
    expect(err.name).toBe("UcanPermissionError");
  });

  it("PermissionError alias points to UcanPermissionError", () => {
    expect(PermissionError).toBe(UcanPermissionError);
    const err = new PermissionError("denied", "SCP-PERM-3001");
    expect(err).toBeInstanceOf(UcanPermissionError);
  });

  it("CryptoError extends ScpError", () => {
    const err = new CryptoError("crypto failed", "SCP-CRYPTO-4001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(CryptoError);
    expect(err.name).toBe("CryptoError");
  });

  it("TransportError extends ScpError", () => {
    const err = new TransportError("connection failed", "SCP-TRANS-5001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(TransportError);
    expect(err.name).toBe("TransportError");
  });

  it("OutletError extends ScpError", () => {
    const err = new OutletError("outlet failed", "SCP-OUTLET-6001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(OutletError);
    expect(err.name).toBe("OutletError");
  });

  it("ValidationError extends ScpError", () => {
    const err = new ValidationError("invalid input", "SCP-VALID-7001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(ValidationError);
    expect(err.name).toBe("ValidationError");
  });

  it("StorageError extends ScpError", () => {
    const err = new StorageError("write failed", "SCP-STORAGE-8001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(StorageError);
    expect(err.name).toBe("StorageError");
  });

  it("AttestationError extends ScpError", () => {
    const err = new AttestationError("attestation failed", "SCP-ATTEST-9010");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(AttestationError);
    expect(err.name).toBe("AttestationError");
  });

  it("McpError extends ScpError", () => {
    const err = new McpError("mcp failed", "SCP-MCP-10001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(McpError);
    expect(err.name).toBe("McpError");
  });

  it("GovernanceError extends ScpError", () => {
    const err = new GovernanceError("gov failed", "SCP-GOV-11001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(GovernanceError);
    expect(err.name).toBe("GovernanceError");
  });

  it("EconomyError extends ScpError", () => {
    const err = new EconomyError("econ failed", "SCP-ECON-12001");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).toBeInstanceOf(EconomyError);
    expect(err.name).toBe("EconomyError");
  });
});

describe("mapBridgeError", () => {
  it("maps identity error codes to IdentityError", () => {
    const err = mapBridgeError(new Error("[SCP-IDENT-1001] identity error: failed"));
    expect(err).toBeInstanceOf(IdentityError);
    expect(err.code).toBe("SCP-IDENT-1001");
  });

  it("maps the missing-signing-custody code to IdentityError", () => {
    // SCP-IDENT-1017 is surfaced by the NAPI-backed mint /
    // event-log-checkpoint paths (and the UniFFI-only delegate path) when the
    // creator/identity retains no signing custody (externally loaded). The
    // NAPI delegate path is registry-based and surfaces SCP-IDENT-1001 instead.
    // It must route to IdentityError, not the permission/nonce family it was
    // formerly overloaded onto.
    const err = mapBridgeError(
      new Error("[SCP-IDENT-1017] identity error: UCAN minting requires retained signing custody"),
    );
    expect(err).toBeInstanceOf(IdentityError);
    expect(err.code).toBe("SCP-IDENT-1017");
  });

  it("maps context error codes to ContextError", () => {
    const err = mapBridgeError(new Error("[SCP-CTX-2001] context error: failed"));
    expect(err).toBeInstanceOf(ContextError);
    expect(err.code).toBe("SCP-CTX-2001");
  });

  it("maps permission error codes to UcanPermissionError", () => {
    const err = mapBridgeError(new Error("[SCP-PERM-3001] permission error: denied"));
    expect(err).toBeInstanceOf(UcanPermissionError);
    expect(err.code).toBe("SCP-PERM-3001");
  });

  it("maps PERM error codes in correct range to UcanPermissionError", () => {
    const err = mapBridgeError(new Error("[SCP-PERM-3021] permission error: denied"));
    expect(err).toBeInstanceOf(UcanPermissionError);
    expect(err.code).toBe("SCP-PERM-3021");
  });

  it("maps crypto error codes to CryptoError", () => {
    const err = mapBridgeError(new Error("[SCP-CRYPTO-4001] crypto error: failed"));
    expect(err).toBeInstanceOf(CryptoError);
    expect(err.code).toBe("SCP-CRYPTO-4001");
  });

  it("maps transport error codes to TransportError", () => {
    const err = mapBridgeError(new Error("[SCP-TRANS-5001] transport error: failed"));
    expect(err).toBeInstanceOf(TransportError);
    expect(err.code).toBe("SCP-TRANS-5001");
  });

  it("maps outlet error codes to OutletError", () => {
    const err = mapBridgeError(new Error("[SCP-OUTLET-6001] outlet error: failed"));
    expect(err).toBeInstanceOf(OutletError);
    expect(err.code).toBe("SCP-OUTLET-6001");
  });

  it("maps validation error codes to ValidationError", () => {
    const err = mapBridgeError(new Error("[SCP-VALID-7001] validation error: failed"));
    expect(err).toBeInstanceOf(ValidationError);
    expect(err.code).toBe("SCP-VALID-7001");
  });

  it("maps VALID error codes to ValidationError", () => {
    const err = mapBridgeError(new Error("[SCP-VALID-7000] validation error: failed"));
    expect(err).toBeInstanceOf(ValidationError);
    expect(err.code).toBe("SCP-VALID-7000");
  });

  it("maps storage error codes to StorageError", () => {
    const err = mapBridgeError(new Error("[SCP-STORAGE-8001] storage error: write failed"));
    expect(err).toBeInstanceOf(StorageError);
    expect(err.code).toBe("SCP-STORAGE-8001");
  });

  it("maps attestation error codes to AttestationError", () => {
    const err = mapBridgeError(new Error("[SCP-ATTEST-9010] attestation error: failed"));
    expect(err).toBeInstanceOf(AttestationError);
    expect(err.code).toBe("SCP-ATTEST-9010");
  });

  it("maps MCP error codes to McpError", () => {
    const err = mapBridgeError(new Error("[SCP-MCP-10001] mcp error: connection failed"));
    expect(err).toBeInstanceOf(McpError);
    expect(err.code).toBe("SCP-MCP-10001");
  });

  it("maps governance error codes to GovernanceError", () => {
    const err = mapBridgeError(new Error("[SCP-GOV-11001] governance error: failed"));
    expect(err).toBeInstanceOf(GovernanceError);
    expect(err.code).toBe("SCP-GOV-11001");
  });

  it("maps generic economy error codes to EconomyError", () => {
    const err = mapBridgeError(new Error("[SCP-ECON-12001] economy error: failed"));
    expect(err).toBeInstanceOf(EconomyError);
    expect(err.code).toBe("SCP-ECON-12001");
  });

  it("falls back to ScpError for unknown error codes", () => {
    const err = mapBridgeError(new Error("[SCP-UNKNOWN-9999] something failed"));
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-UNKNOWN-9999");
  });

  it("handles plain string errors", () => {
    const err = mapBridgeError("something went wrong");
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-UNKNOWN-0000");
  });

  it("handles errors without bracketed codes", () => {
    const err = mapBridgeError(new Error("no code here"));
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe("SCP-UNKNOWN-0000");
  });
});

// ---------------------------------------------------------------------------
// Finding N: the already-typed pass-through guard is security-load-bearing.
//
// `mapBridgeError` short-circuits when its argument is already an `ScpError`
// (errors.ts) — without it, a typed guard error whose message has no
// `[SCP-CAT-NNNN]` bracket (the code lives on `.code`, not in the message)
// would be re-derived to the generic `SCP-UNKNOWN-0000` fallback, DOWNGRADING
// a precise typed error. That guard had ZERO coverage, so a future deletion
// would silently re-open the downgrade with the suite green. These tests pin
// it directly AND through the `wrapBridgeErrors` Proxy dispatch surface.
// ---------------------------------------------------------------------------

describe("mapBridgeError already-typed pass-through (Finding N)", () => {
  it("returns the SAME instance for an already-typed ScpError (no downgrade)", () => {
    // A bracket-less message: the code is ONLY on `.code`. Re-deriving from the
    // message would fall back to SCP-UNKNOWN-0000.
    const typed = new TransportError("relay connection refused", "SCP-TRANS-5099");
    const mapped = mapBridgeError(typed);
    // Identity-preserving: not re-wrapped, not re-constructed.
    expect(mapped).toBe(typed);
    expect(mapped).toBeInstanceOf(TransportError);
    expect(mapped.code).toBe("SCP-TRANS-5099");
    // Crucially NOT downgraded to the unknown fallback.
    expect(mapped.code).not.toBe("SCP-UNKNOWN-0000");
  });

  it("keeps an already-typed throw intact when routed through wrapBridgeErrors", async () => {
    // A minimal bridge stub whose async method throws a typed error with a
    // bracket-LESS message. `wrapBridgeErrors` re-maps rejections through
    // `mapBridgeError`; the typed error must survive the round-trip with its
    // subclass and code intact (NOT downgraded to SCP-UNKNOWN-0000).
    const thrown = new TransportError("relay down", "SCP-TRANS-5099");
    const stub = {
      async failing(): Promise<never> {
        throw thrown;
      },
    } as unknown as Parameters<typeof wrapBridgeErrors>[0];
    const guarded = wrapBridgeErrors(stub) as unknown as { failing: () => Promise<never> };

    let caught: unknown;
    try {
      await guarded.failing();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(TransportError);
    expect((caught as ScpError).code).toBe("SCP-TRANS-5099");
    expect((caught as ScpError).code).not.toBe("SCP-UNKNOWN-0000");
  });

  it("keeps a synchronous already-typed throw intact through wrapBridgeErrors", () => {
    // The Proxy must also map synchronous throws (e.g. an argument guard firing
    // before the first await). A pre-typed sync throw must pass through untouched.
    const thrown = new TransportError("relay down", "SCP-TRANS-5099");
    const stub = {
      failing(): never {
        throw thrown;
      },
    } as unknown as Parameters<typeof wrapBridgeErrors>[0];
    const guarded = wrapBridgeErrors(stub) as unknown as { failing: () => never };

    let caught: unknown;
    try {
      guarded.failing();
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(TransportError);
    expect((caught as ScpError).code).toBe("SCP-TRANS-5099");
  });
});

// ---------------------------------------------------------------------------
// PreRotationCustodyError typed-code round-trip
//
// SDK-layer contract: when the NAPI bridge emits a typed
// IDENT_1047, IDENT_1048, IDENT_1049, IDENT_1050, IDENT_1051, or
// IDENT_1052 code for a PreRotationCustodyError variant, the TS SDK's
// `mapBridgeError` and the `IdentityError` class MUST preserve the code
// verbatim. The Rust bridge has its own co-located regression tests
// pinning the variant-to-code mapping; this suite pins the SDK-layer
// fall-through so a TypeScript wrapper change can't silently strip or
// rewrite the code.
//
// Literal codes also appear here as string constants — they trip a diff
// reviewer if the bridge ever re-numbers a variant without updating the
// SDK in lockstep.
// ---------------------------------------------------------------------------

const PRE_ROTATION_HANDLE_NOT_FOUND_CODE = "SCP-IDENT-1047";
const PRE_ROTATION_UNAVAILABLE_CODE = "SCP-IDENT-1048";
const PRE_ROTATION_USER_DECLINED_CODE = "SCP-IDENT-1049";
const PRE_ROTATION_STORAGE_CODE = "SCP-IDENT-1050";
const PRE_ROTATION_INVALID_CALLBACK_CODE = "SCP-IDENT-1051";
const PRE_ROTATION_COMMITMENT_MISMATCH_CODE = "SCP-IDENT-1052";

describe("PreRotationCustodyError typed codes round-trip", () => {
  it.each([
    PRE_ROTATION_HANDLE_NOT_FOUND_CODE,
    PRE_ROTATION_UNAVAILABLE_CODE,
    PRE_ROTATION_USER_DECLINED_CODE,
    PRE_ROTATION_STORAGE_CODE,
    PRE_ROTATION_INVALID_CALLBACK_CODE,
    PRE_ROTATION_COMMITMENT_MISMATCH_CODE,
  ])("IdentityError preserves typed code %s", (code) => {
    // SDK-layer construction — pins that the IdentityError class itself
    // does not strip, rewrite, or normalize the code.
    const err = new IdentityError("pre-rotation failure", code);
    expect(err).toBeInstanceOf(IdentityError);
    expect(err).toBeInstanceOf(ScpError);
    expect(err.code).toBe(code);
    expect(err.message).toBe("pre-rotation failure");
  });

  it.each([
    PRE_ROTATION_HANDLE_NOT_FOUND_CODE,
    PRE_ROTATION_UNAVAILABLE_CODE,
    PRE_ROTATION_USER_DECLINED_CODE,
    PRE_ROTATION_STORAGE_CODE,
    PRE_ROTATION_INVALID_CALLBACK_CODE,
    PRE_ROTATION_COMMITMENT_MISMATCH_CODE,
  ])("mapBridgeError routes %s to IdentityError with preserved code", (code) => {
    // Bridge-emitted format: "[{code}] identity error: {message}".
    // The TS SDK's parser must extract the code, route to IdentityError,
    // and surface the same code on `.code` — never rewrite it to a
    // generic SCP-IDENT-1001 fallback.
    const bridgeError = new Error(`[${code}] identity error: pre-rotation failure`);
    const mapped = mapBridgeError(bridgeError);
    expect(mapped).toBeInstanceOf(IdentityError);
    expect(mapped.code).toBe(code);
  });

  it("non-pre-rotation identity errors retain SCP-IDENT-1001 fallback", () => {
    // Defense-in-depth: pin the generic-envelope fallback so a future
    // refactor that accidentally promotes SCP-IDENT-1001 to one of the
    // typed pre-rotation codes is caught at test time.
    const bridgeError = new Error("[SCP-IDENT-1001] identity error: invalid DID format");
    const mapped = mapBridgeError(bridgeError);
    expect(mapped).toBeInstanceOf(IdentityError);
    expect(mapped.code).toBe("SCP-IDENT-1001");
  });
});

// ---------------------------------------------------------------------------
// mapSagaError — §6.2.4 saga terminal Display-string reversal
// ---------------------------------------------------------------------------

describe("mapSagaError", () => {
  it("maps a saga-aborted Display string to SagaAbortedError", () => {
    const err = mapSagaError(
      new Error("[SCP-SAGA-13067] saga aborted: rate limited (retry_after_ms=2500)"),
    );
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect(err.code).toBe("SCP-SAGA-13067");
    expect((err as SagaAbortedError).retryAfterMs).toBe(2500);
  });

  it("maps a saga-needs-repair Display string to SagaNeedsRepairError", () => {
    const err = mapSagaError(
      new Error("[SCP-SAGA-13065] saga needs repair: diverged (saga_id=repair-77)"),
    );
    expect(err).toBeInstanceOf(SagaNeedsRepairError);
    expect(err.code).toBe("SCP-SAGA-13065");
    expect((err as SagaNeedsRepairError).sagaId).toBe("repair-77");
  });

  it("maps a saga-busy Display string to SagaBusyError", () => {
    const err = mapSagaError(
      new Error("[SCP-SAGA-13066] saga busy: overlap (contended_context=ctx-shared)"),
    );
    expect(err).toBeInstanceOf(SagaBusyError);
    expect(err.code).toBe("SCP-SAGA-13066");
    expect((err as SagaBusyError).contendedContext).toBe("ctx-shared");
  });

  it("reads the LAST retry_after_ms, ignoring a decoy embedded in the message", () => {
    // The Display suffix is always terminal, so the end-anchored regex is
    // last-anchored: a decoy `(retry_after_ms=999)` inside `{message}` is
    // non-terminal and cannot match — only the genuine trailing 2500 does.
    const err = mapSagaError(
      new Error(
        "[SCP-SAGA-13026] saga aborted: limiter (retry_after_ms=999) tripped (retry_after_ms=2500)",
      ),
    );
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect((err as SagaAbortedError).retryAfterMs).toBe(2500);
  });

  it("reads the LAST saga_id, ignoring a decoy embedded in the message", () => {
    const err = mapSagaError(
      new Error("[SCP-SAGA-13065] saga needs repair: id (saga_id=decoy) here (saga_id=real-88)"),
    );
    expect(err).toBeInstanceOf(SagaNeedsRepairError);
    expect((err as SagaNeedsRepairError).sagaId).toBe("real-88");
  });

  it("reads the LAST contended_context, ignoring a decoy embedded in the message", () => {
    const err = mapSagaError(
      new Error(
        "[SCP-SAGA-13066] saga busy: ctx (contended_context=decoy) then (contended_context=real-ctx)",
      ),
    );
    expect(err).toBeInstanceOf(SagaBusyError);
    expect((err as SagaBusyError).contendedContext).toBe("real-ctx");
  });

  it("maps a null retry_after_ms suffix to retryAfterMs null (never 0)", () => {
    const err = mapSagaError(
      new Error("[SCP-SAGA-13067] saga aborted: hard limit (retry_after_ms=null)"),
    );
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect((err as SagaAbortedError).retryAfterMs).toBeNull();
  });

  it("maps an absent retry_after_ms suffix to retryAfterMs null", () => {
    // Defensive: even if the suffix is somehow missing, the datum is null,
    // never 0 (a `0` would read as "retry immediately" and re-trip the limit).
    const err = mapSagaError(new Error("[SCP-SAGA-13067] saga aborted: no suffix"));
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect((err as SagaAbortedError).retryAfterMs).toBeNull();
  });

  it("dispatches on the prefix-anchored phrase, not a body decoy (needs repair)", () => {
    // A NeedsRepair terminal whose {message} embeds the decoy phrase
    // "] saga aborted:" must classify on the prefix-anchored phrase
    // ("saga needs repair"), NOT the body decoy — otherwise the
    // load-bearing sagaId repair handle would be silently dropped.
    const err = mapSagaError(
      new Error("[SCP-SAGA-13065] saga needs repair: a] saga aborted: b (saga_id=SID123)"),
    );
    expect(err).toBeInstanceOf(SagaNeedsRepairError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect((err as SagaNeedsRepairError).sagaId).toBe("SID123");
  });

  it("dispatches on the prefix-anchored phrase, not a body decoy (busy)", () => {
    // Symmetric: a Busy terminal whose {message} embeds "] saga aborted:"
    // must classify as busy and preserve contendedContext.
    const err = mapSagaError(
      new Error("[SCP-SAGA-13066] saga busy: x] saga aborted: y (contended_context=ctxABC)"),
    );
    expect(err).toBeInstanceOf(SagaBusyError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect((err as SagaBusyError).contendedContext).toBe("ctxABC");
  });

  it("maps a Supervisor-shutdown saga refusal (SCP-CTX-2138) to SagaAbortedError", () => {
    // The PyO3 and UniFFI bridges raise SagaAborted for this refusal; the
    // class follows the `saga aborted:` phrase, not the code prefix.
    const err = mapSagaError(
      new Error(
        "[SCP-CTX-2138] saga aborted: start cross-context streaming saga (retry_after_ms=null)",
      ),
    );
    expect(err).toBeInstanceOf(SagaAbortedError);
    expect(err.code).toBe("SCP-CTX-2138");
    expect((err as SagaAbortedError).retryAfterMs).toBeNull();
  });

  it("delegates an SCP-CTX-2139 context error without a saga phrase to mapBridgeError", () => {
    const err = mapSagaError(
      new Error(
        "[SCP-CTX-2139] context error: streaming saga s1 started, then its receiver was dropped unregistered: bridge shutdown began before the bridge registered it",
      ),
    );
    expect(err).toBeInstanceOf(ContextError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect(err.code).toBe("SCP-CTX-2139");
  });

  it("delegates a non-saga error to mapBridgeError", () => {
    const err = mapSagaError(new Error("[SCP-OUTLET-6011] outlet error: target not active"));
    expect(err).toBeInstanceOf(OutletError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect(err).not.toBeInstanceOf(SagaNeedsRepairError);
    expect(err).not.toBeInstanceOf(SagaBusyError);
    expect(err.code).toBe("SCP-OUTLET-6011");
  });

  it("delegates a code-less string to mapBridgeError", () => {
    const err = mapSagaError("something went wrong");
    expect(err).toBeInstanceOf(ScpError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect(err.code).toBe("SCP-UNKNOWN-0000");
  });

  it("reads the code from the START-anchored bracket, not a body decoy", () => {
    // The code regex is start-anchored (`^\s*\[`), so a non-saga error whose
    // {message} embeds a literal `[SCP-SAGA-…]` cannot be hijacked into a saga
    // subclass: only the leading bracket is read as the code, which here is a
    // SCP-OUTLET code, so the error delegates to mapBridgeError as a OutletError.
    const err = mapSagaError(
      new Error("[SCP-OUTLET-6011] outlet error: see [SCP-SAGA-13067] note"),
    );
    expect(err).toBeInstanceOf(OutletError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect(err).not.toBeInstanceOf(SagaNeedsRepairError);
    expect(err).not.toBeInstanceOf(SagaBusyError);
    expect(err.code).toBe("SCP-OUTLET-6011");
  });

  it("falls to the default arm for a valid SCP-SAGA code with an unrecognized phrase", () => {
    // A genuine SCP-SAGA code whose phrase matches none of the three known
    // terminals falls to the `default` arm → a generic OutletError that preserves
    // the code, rather than silently dropping it or mis-classifying it as a saga
    // subclass.
    const err = mapSagaError(new Error("[SCP-SAGA-13099] saga vanished: weird state (x=1)"));
    expect(err).toBeInstanceOf(OutletError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect(err).not.toBeInstanceOf(SagaNeedsRepairError);
    expect(err).not.toBeInstanceOf(SagaBusyError);
    expect(err.code).toBe("SCP-SAGA-13099");
  });

  it("does not over-capture saga_id across an unbalanced inner paren", () => {
    // The caller-influenced {message} body embeds an unbalanced `(saga_id=`
    // before the genuine trailing suffix. With a `[^)]*` capture the regex
    // would cross the inner `(` and read "spoof here (saga_id=GENUINE",
    // corrupting the repair handle. The `[^()]*` capture cannot cross a `(`,
    // so only the genuine trailing UUID-shaped value is read.
    const err = mapSagaError(
      new Error("[SCP-SAGA-13065] saga needs repair: evil (saga_id=spoof here (saga_id=GENUINE)"),
    );
    expect(err).toBeInstanceOf(SagaNeedsRepairError);
    expect((err as SagaNeedsRepairError).sagaId).toBe("GENUINE");
  });

  it("does not over-capture contended_context across an unbalanced inner paren", () => {
    // Symmetric to the saga_id case: an unbalanced `(contended_context=` in the
    // body must not let the capture cross the inner `(` and corrupt the value.
    const err = mapSagaError(
      new Error(
        "[SCP-SAGA-13066] saga busy: evil (contended_context=spoof (contended_context=CTXHEX)",
      ),
    );
    expect(err).toBeInstanceOf(SagaBusyError);
    expect((err as SagaBusyError).contendedContext).toBe("CTXHEX");
  });

  it("phrase dispatch is start-anchored against a full-bracket body decoy", () => {
    // The {message} embeds a full `[SCP-SAGA-13067] saga aborted: …` decoy after
    // the genuine prefix. The phrase regex is start-anchored (`^\s*\[`), so the
    // leading SCP-SAGA-13099 "vanished" phrase (unrecognized) forces the default
    // arm → a generic OutletError preserving the leading code. Without the anchor,
    // the body decoy would forge SagaAbortedError + retryAfterMs.
    const err = mapSagaError(
      new Error(
        "[SCP-SAGA-13099] saga vanished: oops [SCP-SAGA-13067] saga aborted: x (retry_after_ms=999)",
      ),
    );
    expect(err).toBeInstanceOf(OutletError);
    expect(err).not.toBeInstanceOf(SagaAbortedError);
    expect(err.code).toBe("SCP-SAGA-13099");
  });

  it("falls back to an empty sagaId when the needs-repair suffix is absent", () => {
    // No `(saga_id=…)` suffix at all ⇒ the `?? ""` fallback yields "", never a
    // fabricated handle.
    const err = mapSagaError(new Error("[SCP-SAGA-13065] saga needs repair: no suffix"));
    expect(err).toBeInstanceOf(SagaNeedsRepairError);
    expect((err as SagaNeedsRepairError).sagaId).toBe("");
  });

  it("falls back to an empty contendedContext when the busy suffix is absent", () => {
    // No `(contended_context=…)` suffix at all ⇒ the `?? ""` fallback yields "".
    const err = mapSagaError(new Error("[SCP-SAGA-13066] saga busy: no suffix"));
    expect(err).toBeInstanceOf(SagaBusyError);
    expect((err as SagaBusyError).contendedContext).toBe("");
  });
});

// ---------------------------------------------------------------------------
// Outlet error taxonomy (spec 05 §5.4.4): the eight class types, the bridge
// mapping, the descriptor round-trip over the shared conformance fixtures, PII
// redaction, InvalidGrant and CatalogKey.
// ---------------------------------------------------------------------------

/** The repository root, three levels above this file. */
const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url));

/** The cross-SDK outlet error fixtures every SDK round-trips. */
const OUTLET_FIXTURES = join(REPO_ROOT, "tests/conformance/vectors/outlet_error_fixtures.json");

type FixtureEntry = Record<string, unknown> & { code: string; slug: string; class: string };

interface BridgeMessageEntry {
  name: string;
  message: string;
  code: string;
  class: string | null;
  slug: string | null;
}

interface FixtureFile {
  fixtures: FixtureEntry[];
  malformed: FixtureEntry[];
  supplementary: FixtureEntry[];
  malformed_descriptor: (FixtureEntry & { rule: string })[];
  bridge_messages: BridgeMessageEntry[];
  bridge_envelopes: { napi: string; pyo3: string };
  redaction: { text: string; redacted: string }[];
}

/**
 * Parses `text` as JSON, turning each integer literal that a `number` cannot
 * hold exactly into a `bigint`, so the fixture `u64` above 2^53 keeps its value.
 * An integer that fits stays a `number`, as the SDK writes it back.
 */
function parseLossless(text: string): unknown {
  const marked = text.replace(/([:[,]\s*)(\d{16,})(?=\s*[,}\]])/g, '$1"__u64:$2"');
  return JSON.parse(marked, (_key, value: unknown) => {
    if (typeof value !== "string" || !value.startsWith("__u64:")) {
      return value;
    }
    const n = BigInt(value.slice("__u64:".length));
    return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n;
  });
}

const FIXTURE_FILE = parseLossless(readFileSync(OUTLET_FIXTURES, "utf8")) as FixtureFile;

/**
 * The text the napi bridge raises for an outlet error with `code` and
 * `message`: the fixture's `bridge_envelopes.napi`, which the napi bridge's
 * Rust test asserts byte for byte.
 */
function napiRaised(code: string, message: string): Error {
  return new Error(
    FIXTURE_FILE.bridge_envelopes.napi.replace("{code}", code).replace("{message}", message),
  );
}

/** The fixture keys that mark an entry and are not descriptor fields. */
const MARKER_KEYS = new Set(["name", "malformed", "supplementary", "rule"]);

function descriptorOf(entry: FixtureEntry): FixtureEntry {
  return Object.fromEntries(
    Object.entries(entry).filter(([key]) => !MARKER_KEYS.has(key)),
  ) as FixtureEntry;
}

/** The class type each wire class name selects. */
const CLASS_TYPES: Record<string, abstract new (...args: never[]) => OutletError> = {
  protocol: OutletProtocolError,
  authorization: OutletAuthorizationError,
  input: OutletInputError,
  execution: OutletExecutionError,
  output: OutletOutputError,
  economic: OutletEconomicError,
  transport: OutletTransportError,
  governance: OutletGovernanceError,
};

/** The static tag guard each wire class name selects. */
const GUARDS: Record<string, (err: unknown) => boolean> = {
  protocol: OutletError.isOutletProtocolError,
  authorization: OutletError.isOutletAuthorizationError,
  input: OutletError.isOutletInputError,
  execution: OutletError.isOutletExecutionError,
  output: OutletError.isOutletOutputError,
  economic: OutletError.isOutletEconomicError,
  transport: OutletError.isOutletTransportError,
  governance: OutletError.isOutletGovernanceError,
};

/** Runs `f` and returns the `ValidationError` it throws; fails when it throws none or another type. */
function refusal(f: () => unknown): ValidationError {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(ValidationError);
    return e as ValidationError;
  }
  throw new Error("expected a ValidationError, none was thrown");
}

/** Asserts `err` is the class type and passes only the guard `wireClass` names. */
function expectClass(err: unknown, wireClass: string): void {
  const type = CLASS_TYPES[wireClass];
  if (type === undefined) {
    throw new Error(`fixture names unknown class ${wireClass}`);
  }
  expect(err).toBeInstanceOf(type);
  expect(err).toBeInstanceOf(OutletError);
  for (const [name, guard] of Object.entries(GUARDS)) {
    expect([name, guard(err)]).toEqual([name, name === wireClass]);
  }
}

function fixtureNamed(name: string): FixtureEntry {
  const all = [...FIXTURE_FILE.fixtures, ...FIXTURE_FILE.supplementary];
  const entry = all.find((e) => e.name === name);
  if (entry === undefined) {
    throw new Error(`no fixture named ${name}`);
  }
  return entry;
}

describe("outlet error descriptor round-trip (spec 05 §5.4.4)", () => {
  it("loads every section of the fixture file", () => {
    expect(FIXTURE_FILE.fixtures.length).toBeGreaterThanOrEqual(30);
    expect(FIXTURE_FILE.malformed).toHaveLength(8);
    expect(FIXTURE_FILE.supplementary.length).toBeGreaterThanOrEqual(2);
    expect(FIXTURE_FILE.malformed_descriptor.length).toBeGreaterThan(0);
    expect(FIXTURE_FILE.bridge_messages.length).toBeGreaterThan(0);
    // The lossless loader kept the u64 above 2^53.
    const timeout = fixtureNamed("supp--execution-timeout-large-u64").detail as {
      elapsed_ms: unknown;
    };
    expect(timeout.elapsed_ms).toBe(9007199254740993n);
  });

  it("writes every fixture and supplementary descriptor back field for field", () => {
    for (const entry of [...FIXTURE_FILE.fixtures, ...FIXTURE_FILE.supplementary]) {
      const descriptor = descriptorOf(entry);
      const err = OutletError.fromDescriptor(descriptor);
      expect([entry.name, outletErrorDescriptor(err)]).toEqual([entry.name, descriptor]);
      expectClass(err, entry.class);
      expect(err.code).toBe(entry.code);
      expect(err.slug).toBe(entry.slug);
    }
  });

  it("round-trips every supplementary entry, its source chain included", () => {
    const withChain = FIXTURE_FILE.supplementary.filter((e) => e.source_chain !== undefined);
    // The one-, three- and sixteen-hop chains.
    expect(
      withChain.map((e) => (e.source_chain as unknown[]).length).sort((a, b) => a - b),
    ).toEqual([1, 3, 16]);
    for (const entry of FIXTURE_FILE.supplementary) {
      const descriptor = descriptorOf(entry);
      const err = OutletError.fromDescriptor(descriptor);
      expect([entry.name, outletErrorDescriptor(err)]).toEqual([entry.name, descriptor]);
      const chain = entry.source_chain as
        | { context_id: string; hop_index: number; wrapped_code: string }[]
        | undefined;
      expect([entry.name, err.sourceChain]).toEqual([
        entry.name,
        chain?.map((h) => ({
          contextId: h.context_id,
          hopIndex: h.hop_index,
          wrappedCode: h.wrapped_code,
        })),
      ]);
    }
  });

  it("refuses every malformed_descriptor entry with SCP-VALID-7005", () => {
    for (const entry of FIXTURE_FILE.malformed_descriptor) {
      const err = refusal(() => OutletError.fromDescriptor(descriptorOf(entry)));
      expect([entry.name, entry.rule, err.code]).toEqual([
        entry.name,
        entry.rule,
        "SCP-VALID-7005",
      ]);
    }
  });

  it("keeps the supplementary panic hash bytes and the u64 above 2^53", () => {
    const panic = OutletError.fromDescriptor(
      descriptorOf(fixtureNamed("supp--execution-panic-hash-bytes")),
    );
    expect(panic.detail).toEqual({
      shape: "ExecutionPanic",
      panicLocationHash: Uint8Array.from({ length: 32 }, (_, i) => i),
    });
    const timeout = OutletError.fromDescriptor(
      descriptorOf(fixtureNamed("supp--execution-timeout-large-u64")),
    );
    expect(timeout.detail).toEqual({ shape: "ExecutionTimeout", elapsedMs: 9007199254740993n });
  });

  it("refuses every malformed descriptor, one detail shape mismatch per class", () => {
    const classes = new Set<string>();
    for (const entry of FIXTURE_FILE.malformed) {
      classes.add(entry.class);
      const descriptor = descriptorOf(entry);
      expect(refusal(() => OutletError.fromDescriptor(descriptor)).code).toBe("SCP-VALID-7005");
      // The detail alone makes the descriptor malformed.
      const { detail: _detail, ...withoutDetail } = descriptor;
      expect(OutletError.fromDescriptor(withoutDetail)).toBeInstanceOf(CLASS_TYPES[entry.class]);
    }
    expect(classes.size).toBe(8);
  });

  it("refuses a class that does not own its code's range", () => {
    const denied = descriptorOf(fixtureNamed("scp-outlet-6110--authorization.denied"));
    expect(() => OutletError.fromDescriptor({ ...denied, code: "SCP-OUTLET-6120" })).toThrow(
      ValidationError,
    );
    // 6180..6199 is reserved: no class owns it.
    const governance = descriptorOf(
      fixtureNamed("scp-outlet-6170--governance.outlet-deregistered"),
    );
    expect(() => OutletError.fromDescriptor({ ...governance, code: "SCP-OUTLET-6180" })).toThrow(
      ValidationError,
    );
  });

  it("refuses an unknown class, an unknown field, a lossy u64 and a malformed nonce", () => {
    const denied = descriptorOf(fixtureNamed("scp-outlet-6110--authorization.denied"));
    const timeout = descriptorOf(fixtureNamed("supp--execution-timeout-large-u64"));
    const malformed: unknown[] = [
      { ...denied, class: "network" },
      { ...denied, extra: 1 },
      { ...timeout, detail: { shape: "execution-timeout", elapsed_ms: 2 ** 53 + 2 } },
      { ...denied, pad_nonce: "00" },
      { ...denied, pad_nonce: "A".repeat(32) },
      { ...denied, slug: "Authorization.Denied" },
      { ...denied, retry: { policy: "sometimes" } },
      null,
      "SCP-OUTLET-6110",
    ];
    for (const descriptor of malformed) {
      expect(refusal(() => OutletError.fromDescriptor(descriptor)).code).toBe("SCP-VALID-7005");
    }
  });
});

/** Asserts the fields a bridge message never carries are absent, not defaulted. */
function expectFieldsAbsent(label: string, err: OutletError): void {
  expect([
    label,
    err.retry,
    err.detail,
    err.sourceChain,
    err.padNonce,
    err.registrationEventId,
  ]).toEqual([label, undefined, undefined, undefined, undefined, undefined]);
}

describe("outlet bridge errors map to their spec 05 §5.4.4 class", () => {
  it("builds the class type for every fixture's code and slug", () => {
    for (const entry of FIXTURE_FILE.fixtures) {
      // The napi envelope around the Rust `ContextError::Outlet` display
      // `[{code}] {class}: {slug}`.
      const err = mapBridgeError(
        napiRaised(entry.code, `[${entry.code}] ${entry.class}: ${entry.slug}`),
      );
      expectClass(err, entry.class);
      const classified = err as ClassifiedOutletError;
      expect([entry.name, classified.code, classified.slug]).toEqual([
        entry.name,
        entry.code,
        entry.slug,
      ]);
      expectFieldsAbsent(String(entry.name), classified);
    }
  });

  it("maps every bridge_messages entry as the napi bridge raises it", () => {
    for (const entry of FIXTURE_FILE.bridge_messages) {
      const err = mapBridgeError(napiRaised(entry.code, entry.message));
      expect([entry.name, (err as ScpError).code]).toEqual([entry.name, entry.code]);
      if (entry.class === null) {
        expect([entry.name, err.constructor]).toEqual([entry.name, OutletError]);
        expect([entry.name, (err as OutletError).class]).toEqual([entry.name, undefined]);
        expect([entry.name, (err as OutletError).slug]).toEqual([entry.name, undefined]);
      } else {
        expectClass(err, entry.class);
        expect([entry.name, (err as OutletError).slug ?? null]).toEqual([entry.name, entry.slug]);
      }
      expectFieldsAbsent(entry.name, err as OutletError);
    }
  });

  it("keeps the stream-open rejection render generic, because it is not the outlet surface", () => {
    const err = mapBridgeError(
      new Error(
        "[SCP-OUTLET-6110] outlet error: outlet stream open rejected (SCP-OUTLET-6110): authorization.denied",
      ),
    );
    expect(err.constructor).toBe(OutletError);
    expect([err.code, (err as OutletError).class, (err as OutletError).slug]).toEqual([
      "SCP-OUTLET-6110",
      undefined,
      undefined,
    ]);
  });

  it("keeps the generic OutletError for a code outside the class ranges or a message naming no slug", () => {
    const generic = [
      "[SCP-OUTLET-6036] outlet error: registration unavailable",
      "[SCP-OUTLET-6180] outlet error: [SCP-OUTLET-6180] governance: governance.reserved",
      // 6111 is unallocated inside the Authorization range: no default retry.
      "[SCP-OUTLET-6111] outlet error: [SCP-OUTLET-6111] authorization: authorization.denied",
      // No `{class}: {slug}` surface.
      "[SCP-OUTLET-6110] outlet error: permission denied",
      // The surface names another class than the code's range.
      "[SCP-OUTLET-6110] outlet error: [SCP-OUTLET-6110] input: input.schema-violation",
      // The surface names another code.
      "[SCP-OUTLET-6110] outlet error: [SCP-OUTLET-6114] authorization: authorization.denied",
    ];
    for (const message of generic) {
      const err = mapBridgeError(new Error(message));
      expect([message, err.constructor]).toEqual([message, OutletError]);
      expect([message, (err as OutletError).class]).toEqual([message, undefined]);
      expectFieldsAbsent(message, err as OutletError);
    }
  });
});

describe("an outlet refusal that crossed the napi-rs bridge", () => {
  // The napi-rs bridge throws a plain `Error` whose message is
  // `ScpNapiError::Outlet`'s `[{code}] outlet error: {message}` around the Rust
  // `ContextError::Outlet` display. No addon call in this repository reaches an
  // `SCP-OUTLET-6110` refusal without an installed outlet, and every bridge
  // refuses outlet installation with `SCP-OUTLET-6036` (SCP-342), so this test
  // throws that exact `Error` through the production `wrapBridgeErrors` proxy
  // every `SCP` bridge call goes through.
  const NAPI_6110 =
    "[SCP-OUTLET-6110] outlet error: [SCP-OUTLET-6110] authorization: authorization.denied";

  async function crossBridge(): Promise<unknown> {
    const stub = {
      async outletInvoke(): Promise<never> {
        throw new Error(NAPI_6110);
      },
    } as unknown as Parameters<typeof wrapBridgeErrors>[0];
    const guarded = wrapBridgeErrors(stub) as unknown as { outletInvoke: () => Promise<never> };
    return guarded.outletInvoke().catch((e: unknown) => e);
  }

  it("is an OutletAuthorizationError by instanceof and by the static guard", async () => {
    const err = await crossBridge();
    expect(err instanceof OutletAuthorizationError).toBe(true);
    expect(OutletError.isOutletAuthorizationError(err)).toBe(true);
    const typed = err as OutletAuthorizationError;
    expect([typed.code, typed.slug, typed.class]).toEqual([
      "SCP-OUTLET-6110",
      "authorization.denied",
      OutletErrorClass.Authorization,
    ]);
    expectFieldsAbsent("crossBridge", typed);
  });

  it("refuses descriptor export of a bridge-built error, which carries no retry policy", async () => {
    const err = (await crossBridge()) as OutletAuthorizationError;
    expect(refusal(() => outletErrorDescriptor(err)).code).toBe("SCP-VALID-7005");
  });

  it("the static guard reads the class tag of an error a second module copy built", () => {
    // A second copy of this module (a dual package) builds classes this copy's
    // `instanceof` does not recognize; the tag guard still classifies them.
    const foreign = Object.assign(new Error("foreign"), {
      class: OutletErrorClass.Authorization,
      code: "SCP-OUTLET-6110",
    });
    expect(foreign instanceof OutletAuthorizationError).toBe(false);
    expect(OutletError.isOutletAuthorizationError(foreign)).toBe(true);
    expect(OutletError.isOutletInputError(foreign)).toBe(false);
    // The tag must agree with the code's range.
    expect(OutletError.isOutletAuthorizationError({ ...foreign, code: "SCP-OUTLET-6120" })).toBe(
      false,
    );
  });
});

describe("outlet error PII redaction", () => {
  const PII_FIXTURE = "scp-outlet-6110--authorization.denied";

  it("redacts every fixture redaction text as the email and DID patterns do", () => {
    expect(FIXTURE_FILE.redaction.length).toBeGreaterThan(20);
    for (const { text, redacted } of FIXTURE_FILE.redaction) {
      expect([text, redactPii(text)]).toEqual([text, redacted]);
    }
  });

  it("parses and redacts a million repeated percent signs in linear time", () => {
    // A backtracking email pattern tries every start in the run, which is
    // quadratic: at this length the test would time out.
    const percents = "%".repeat(1_000_000);
    expect(redactPii(percents)).toBe(percents);
    expect(redactPii(`${percents}@`)).toBe(`${percents}@`);
    for (const message of [percents, `[SCP-OUTLET-6110] authorization: ${percents}`]) {
      const err = mapBridgeError(napiRaised("SCP-OUTLET-6110", message));
      expect(err.constructor).toBe(OutletError);
      expect(err.code).toBe("SCP-OUTLET-6110");
      expect(err.message.endsWith(percents)).toBe(true);
    }
  }, 5000);

  it("redacts every email and every DID", () => {
    expect(
      redactPii("mail bob.smith+x@mail.example.org and did:web:example.com:user%20a, done"),
    ).toBe("mail [redacted] and [redacted], done");
  });

  it("the error message and string form carry neither the email nor the DID", () => {
    const entry = fixtureNamed(PII_FIXTURE);
    const raw = entry.message as string;
    expect(raw).toContain("alice@example.com");
    expect(raw).toContain("did:key:");
    const err = OutletError.fromDescriptor(descriptorOf(entry));
    expect(err.message).toBe("Access denied for [redacted] acting as [redacted] on this outlet.");
    for (const printed of [err.message, String(err), JSON.stringify(err)]) {
      expect(printed).not.toContain("alice@example.com");
      expect(printed).not.toContain("did:key:");
    }
    // No public property or method holds the raw text; the module-internal
    // descriptor export writes back the message the error was built with.
    expect("toDescriptor" in err).toBe(false);
    for (const key of Object.getOwnPropertyNames(err)) {
      expect([key, String((err as unknown as Record<string, unknown>)[key])]).not.toEqual([
        key,
        expect.stringContaining("alice@example.com"),
      ]);
    }
    expect(outletErrorDescriptor(err).message).toBe(raw);
  });

  it("a saga terminal whose message holds a DID holds no DID on any public surface", () => {
    const did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const messages = [
      `[SCP-SAGA-13013] saga aborted: caller ${did} re-bound to caller_did '${did}' (retry_after_ms=null)`,
      `[SCP-SAGA-13065] saga needs repair: commit for ${did} diverged (saga_id=${did})`,
      `[SCP-SAGA-13066] saga busy: ${did} holds the context (contended_context=${did})`,
    ];
    for (const message of messages) {
      const err = mapSagaError(new Error(message));
      expect(err).toBeInstanceOf(OutletError);
      const surfaces = [
        err.message,
        String(err),
        JSON.stringify(err),
        err.stack ?? "",
        ...Object.getOwnPropertyNames(err).map((key) =>
          String((err as unknown as Record<string, unknown>)[key]),
        ),
      ];
      for (const printed of surfaces) {
        expect([message, printed]).not.toEqual([message, expect.stringContaining("did:key:")]);
      }
    }
    // The base constructor redacts, so a saga terminal built directly does too.
    const direct = new SagaAbortedError(`refused ${did}`, "SCP-SAGA-13013");
    expect(direct.message).toBe("refused [redacted]");
  });

  it("redacts a bridge message too", () => {
    const err = mapBridgeError(
      new Error("[SCP-OUTLET-6001] outlet error: did:key:z6MkAbc failed for carol@example.net"),
    );
    expect(err.message).toBe("[SCP-OUTLET-6001] outlet error: [redacted] failed for [redacted]");
  });
});

describe("InvalidGrant", () => {
  it("Credit(0) raises an Input-class InvalidGrant with the registered slug", () => {
    let caught: unknown;
    try {
      new Credit(0);
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(InvalidGrant);
    expect(caught).toBeInstanceOf(OutletInputError);
    expect(caught).toBeInstanceOf(OutletError);
    expect(OutletError.isOutletInputError(caught)).toBe(true);
    const grant = caught as InvalidGrant;
    expect([grant.code, grant.slug]).toEqual(["SCP-OUTLET-6120", "input.invalid-grant"]);
    expect([InvalidGrant.code, InvalidGrant.slug]).toEqual([
      "SCP-OUTLET-6120",
      "input.invalid-grant",
    ]);
  });

  it("every out-of-range raw value raises InvalidGrant", () => {
    for (const raw of [-1, 2 ** 32, 1.5, Number.NaN]) {
      expect(() => new Credit(raw)).toThrow(InvalidGrant);
    }
  });
});

describe("CatalogKey", () => {
  it("accepts what Rust CatalogKey::try_new accepts", () => {
    const segment64 = `a${"b".repeat(63)}`;
    // Four 63-byte segments and three dots: 255 bytes.
    const key255 = Array.from({ length: 4 }, () => `a${"b".repeat(62)}`).join(".");
    expect(key255).toHaveLength(255);
    for (const raw of ["a", "outlet.denied", "a-1.b2-c", segment64, key255]) {
      expect(catalogKey(raw) as string).toBe(raw);
    }
  });

  it("refuses everything else with ValidationError", () => {
    // Four 64-byte segments and three dots: 259 bytes.
    const key259 = Array.from({ length: 4 }, () => `a${"b".repeat(63)}`).join(".");
    const refused = [
      "",
      "A",
      "1a",
      "-a",
      "a.",
      ".a",
      "a..b",
      "a_b",
      "a.1b",
      "a\n",
      `a${"b".repeat(64)}`,
      key259,
      "é",
    ];
    for (const raw of refused) {
      expect(() => catalogKey(raw)).toThrow(ValidationError);
    }
  });

  it("a raw string is not a CatalogKey", () => {
    const takesKey = (key: CatalogKey): string => key;
    // @ts-expect-error a raw string is not a CatalogKey; build one with catalogKey()
    expect(takesKey("outlet.denied")).toBe("outlet.denied");
    expect(takesKey(catalogKey("outlet.denied"))).toBe("outlet.denied");
  });
});
