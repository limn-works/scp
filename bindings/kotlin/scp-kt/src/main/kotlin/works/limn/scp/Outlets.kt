// Outlets.kt — the outlet namespace (SCP-OUT-006 criteria 23-25 and 33-37,
// SCP-OUT-017 criterion 5): `OutletNamespace` with its `sessions` and `offers`
// sub-namespaces, the `RegisteredOutlet` record, the `ContextId`, `OutletId`
// and `SessionId` newtypes, the `ContextHandle.id` extension, and the
// `InvokeCrossContextSagaOptions` and `InvokeCrossContextStreamingSagaOptions`
// flat named-field objects (ADR-052).
//
// The Kotlin SDK has no `Context` type: a context is its opaque UniFFI
// `ContextHandle`. `scp.outlets(handle, identity)` returns the namespace bound
// to that context and to the identity that invokes through it, the analogue of
// `ctx.outlets` in the other SDKs. Every verb forwards to one internal
// SCP-level bridge forwarder in SCP.kt, except the two cross-context sagas,
// which call the UniFFI saga exports directly; `invoke(...)` returns the
// streaming [InvocationHandle] of OutletsStreaming.kt.
//
// Provenance: spec 05 §5.4 (registration and its policy), §5.4.5 (streaming),
// spec 06 §6.2 (cross-context invocation, `target_context: ContextId`),
// §6.2.1 (sessions), §6.2.4 (the cross-context sagas), ADR-028 (Kotlin SDK),
// ADR-052 (construction).

package works.limn.scp

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import uniffi.scp.ContextHandle
import uniffi.scp.Identity
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletKind
import uniffi.scp.OutletVerificationResult
import uniffi.scp.SagaResult
import uniffi.scp.ScpException

/** The code the SDK raises when the bridge returns an outlet value it cannot decode (§5.4.4 Protocol anchor). */
private const val MALFORMED_BRIDGE_VALUE_CODE = "SCP-OUTLET-6100"

/** The code an identifier constructor raises for an empty string. */
private const val EMPTY_IDENTIFIER_CODE = "SCP-VALID-7001"

/** What a token field prints in a `toString` (design: no SDK type prints a UCAN or proof token). */
internal const val TOKEN_REDACTED: String = "<redacted>"

/** `registered_at` as the bridge renders it: a decimal string with no sign and no leading zero. */
private val DECIMAL_U64 = Regex("0|[1-9][0-9]*")

private fun requireIdentifier(
    typeName: String,
    raw: String,
) {
    if (raw.isEmpty()) {
        throw ScpException.Validation(msg = "$typeName takes a non-empty identifier", code = EMPTY_IDENTIFIER_CODE)
    }
}

/**
 * A context identifier (spec 06 §6.2 `target_context: ContextId`). Opaque: the
 * constructor accepts any non-empty string and checks no format. A distinct
 * type from [OutletId], [SessionId] and [String], so the compiler rejects a
 * context id passed where an outlet id belongs.
 *
 * @throws ScpException.Validation with `SCP-VALID-7001` when [raw] is empty.
 */
@JvmInline
public value class ContextId(
    /** The identifier exactly as given. */
    public val raw: String,
) {
    init {
        requireIdentifier("ContextId", raw)
    }
}

/**
 * This context's own identifier as a [ContextId], so a caller never wraps
 * `contextId()` by hand. The Kotlin SDK has no `Context` type, so the id is an
 * extension of the context's [ContextHandle].
 *
 * @throws ScpException.Outlet with `SCP-OUTLET-6100` when the bridge returns an
 *   empty id.
 */
public val ContextHandle.id: ContextId
    get() = bridgeIdentifier("context id", contextId(), ::ContextId)

/**
 * An outlet registration identifier (spec 05 §5.4.1 `outlet_id`). Opaque: the
 * constructor accepts any non-empty string and checks no format. A distinct
 * type from [ContextId], [SessionId] and [String].
 *
 * @throws ScpException.Validation with `SCP-VALID-7001` when [raw] is empty.
 */
@JvmInline
public value class OutletId(
    /** The identifier exactly as given. */
    public val raw: String,
) {
    init {
        requireIdentifier("OutletId", raw)
    }
}

/**
 * An outlet session identifier (spec 06 §6.2.1: "an opaque session
 * identifier", for example `sched:abc123`). The constructor accepts any
 * non-empty string and checks no format. A distinct type from [ContextId],
 * [OutletId] and [String], so the compiler rejects an outlet id passed to
 * [SessionsNamespace.invoke] or [SessionsNamespace.close].
 *
 * @throws ScpException.Validation with `SCP-VALID-7001` when [raw] is empty.
 */
@JvmInline
public value class SessionId(
    /** The identifier exactly as given. */
    public val raw: String,
) {
    init {
        requireIdentifier("SessionId", raw)
    }
}

/**
 * Wraps an identifier the bridge returned. An empty one is a malformed bridge
 * value, so it raises [ScpException.Outlet] `SCP-OUTLET-6100`, not the
 * caller-facing validation error.
 */
private inline fun <T> bridgeIdentifier(
    field: String,
    raw: String,
    wrap: (String) -> T,
): T {
    if (raw.isEmpty()) {
        throw ScpException.Outlet(msg = "the bridge returned an empty $field", code = MALFORMED_BRIDGE_VALUE_CODE)
    }
    return wrap(raw)
}

/**
 * The arguments of [OutletNamespace.invokeCrossContextSaga] as one flat
 * named-field object (ADR-052), so a target context and an outlet id cannot be
 * swapped. The source context is the namespace's own context and the caller is
 * the namespace's bound identity; neither is a member.
 *
 * @property target The context holding the outlet to invoke (spec 06 §6.2).
 * @property outletId Registration id of the target outlet.
 * @property inputJson JSON-encoded outlet input.
 * @property assertedNonceHex The asserted replay-protection nonce as hex.
 * @property timestampMs The invocation timestamp in milliseconds; [ULong] is
 *   the bridge's `u64`.
 * @property chainDepth Current cross-context chain depth (0 for the first hop);
 *   [UByte] is the bridge's `u8`, so no value outside `0..255` is representable.
 * @property ucanProofId UCAN proof id for delegation-chain traversal, `null`
 *   for none.
 */
public data class InvokeCrossContextSagaOptions(
    public val target: ContextId,
    public val outletId: OutletId,
    public val inputJson: String,
    public val assertedNonceHex: String,
    public val timestampMs: ULong,
    public val chainDepth: UByte,
    public val ucanProofId: String? = null,
)

/**
 * The arguments of [OutletNamespace.invokeCrossContextStreamingSaga] as one
 * flat named-field object (ADR-052): the members of
 * [InvokeCrossContextSagaOptions] plus the stream's authority and bounds.
 * [toString] prints [ucanToken] and [proofTokens] as `<redacted>`.
 *
 * @property target The context holding the outlet to invoke (spec 06 §6.2).
 * @property outletId Registration id of the target outlet.
 * @property inputJson JSON-encoded outlet input.
 * @property assertedNonceHex The asserted replay-protection nonce as hex.
 * @property timestampMs The invocation timestamp in milliseconds; [ULong] is
 *   the bridge's `u64`.
 * @property chainDepth Current cross-context chain depth (0 for the first hop);
 *   [UByte] is the bridge's `u8`.
 * @property ucanToken The invocation UCAN authorizing the outlet call.
 * @property proofTokens UCAN delegation-chain proof tokens, `null` for none.
 * @property ucanProofId Id of the spending UCAN proof, `null` for none.
 * @property timeoutMs Per-stream timeout in milliseconds, `null` for none;
 *   [UInt] is the bridge's `u32`.
 * @property estimatedChunkCount Invoker-declared billable-chunk ceiling, which
 *   fixes the stream's credit window at open (§6.2.5), `null` for none; [UInt]
 *   is the bridge's `u32`.
 */
public data class InvokeCrossContextStreamingSagaOptions(
    public val target: ContextId,
    public val outletId: OutletId,
    public val inputJson: String,
    public val assertedNonceHex: String,
    public val timestampMs: ULong,
    public val chainDepth: UByte,
    public val ucanToken: String,
    public val proofTokens: List<String>? = null,
    public val ucanProofId: String? = null,
    public val timeoutMs: UInt? = null,
    public val estimatedChunkCount: UInt? = null,
) {
    override fun toString(): String =
        "InvokeCrossContextStreamingSagaOptions(target=$target, outletId=$outletId, inputJson=$inputJson, " +
            "assertedNonceHex=$assertedNonceHex, timestampMs=$timestampMs, chainDepth=$chainDepth, " +
            "ucanToken=$TOKEN_REDACTED, proofTokens=${proofTokens?.let { TOKEN_REDACTED }}, " +
            "ucanProofId=$ucanProofId, timeoutMs=$timeoutMs, estimatedChunkCount=$estimatedChunkCount)"
}

/**
 * A registered outlet, decoded from the `OutletRegistrationTerms` JSON the
 * bridge returns (spec 05 §5.4.1).
 *
 * @property outletId The outlet's registration id.
 * @property kind The outlet's semantic class (§5.4.2).
 * @property name Human-readable outlet name.
 * @property description Outlet description.
 * @property operatorDid DID of the outlet operator.
 * @property registeredAt The registration time, in the terms' `registered_at` unit.
 * @property terms The whole decoded terms object, so no term is dropped. Its
 *   `registered_at` is a [JsonPrimitive] of the same parsed [ULong] as
 *   [registeredAt], not the bridge's decimal string.
 */
public data class RegisteredOutlet(
    public val outletId: OutletId,
    public val kind: OutletKind,
    public val name: String,
    public val description: String,
    public val operatorDid: String,
    public val registeredAt: ULong,
    public val terms: JsonObject,
) {
    internal companion object {
        /**
         * Decodes one terms JSON object. A root that is not an object, a field
         * that is missing or of the wrong type, an empty `outlet_id`, or a
         * `registered_at` that is not a decimal string of at most 2^64 - 1
         * (ASCII digits, no sign, no leading zero except `"0"`) raises
         * [ScpException.Outlet] with code `SCP-OUTLET-6100`; no field is
         * defaulted. The returned [terms] carry `registered_at` as the parsed
         * [ULong], the unquoted JSON number `JsonPrimitive(ULong)` writes.
         */
        @OptIn(ExperimentalSerializationApi::class) // JsonPrimitive(ULong): the one exact u64 JSON number.
        fun fromTermsJson(raw: String): RegisteredOutlet {
            val terms =
                runCatching { Json.parseToJsonElement(raw) }.getOrNull() as? JsonObject
                    ?: throw malformed("the terms are not a JSON object")
            val registeredAt = parseRegisteredAt(terms.requireString("registered_at"))
            return RegisteredOutlet(
                outletId = bridgeIdentifier("outlet_id", terms.requireString("outlet_id"), ::OutletId),
                kind = parseKind(terms.requireString("kind")),
                name = terms.requireString("name"),
                description = terms.requireString("description"),
                operatorDid = terms.requireString("operator_did"),
                registeredAt = registeredAt,
                terms = JsonObject(terms + ("registered_at" to JsonPrimitive(registeredAt))),
            )
        }

        /** The one `registered_at` parse rule of every SDK: a decimal string, nothing else. */
        internal fun parseRegisteredAt(value: String): ULong =
            value.takeIf { DECIMAL_U64.matches(it) }?.toULongOrNull()
                ?: throw malformed("field `registered_at` is `$value`, not a decimal string of at most 2^64 - 1")

        private fun parseKind(value: String): OutletKind =
            when (value) {
                "Query" -> OutletKind.QUERY
                "Action" -> OutletKind.ACTION
                else -> throw malformed("field `kind` is `$value`, not `Query` or `Action`")
            }

        private fun JsonObject.requireString(key: String): String {
            val value = this[key] as? JsonPrimitive
            if (value == null || !value.isString) {
                throw malformed("field `$key` is missing or not a string")
            }
            return value.content
        }

        private fun malformed(reason: String): ScpException.Outlet =
            ScpException.Outlet(
                msg = "malformed outlet registration terms from bridge: $reason",
                code = MALFORMED_BRIDGE_VALUE_CODE,
            )
    }
}

/**
 * The outlet sessions of one context (spec 06 §6.2.1). Obtain it from
 * [OutletNamespace.sessions].
 */
public interface SessionsNamespace {
    /**
     * Opens a session on [outletId] for callers in [sourceContextId] and
     * returns its [SessionId]. Forwards to the bridge `outlet_session_create`.
     *
     * @param ttlSeconds Session lifetime in seconds. Omit `ttlSeconds` and the
     *   session persists for the lifetime of the context; set it and the
     *   outlet's context garbage-collects the session once it expires (spec 06
     *   §6.2.1). [ULong] is the bridge's `u64`, so no negative or out-of-range
     *   value is representable.
     */
    public suspend fun open(
        outletId: OutletId,
        sourceContextId: ContextId,
        ttlSeconds: ULong? = null,
    ): SessionId

    /**
     * Invokes the outlet through the open session [sessionId] as the
     * namespace's bound identity and returns the output JSON. Distinct from
     * [OutletNamespace.invoke], which opens a stream outside any session.
     * Forwards to the bridge `outlet_session_invoke`.
     *
     * @param inputJson JSON-encoded outlet input.
     * @param ucanToken The invoker's authorizing UCAN.
     * @param proofTokens UCAN delegation-chain proof tokens, `null` for none.
     */
    public suspend fun invoke(
        sessionId: SessionId,
        inputJson: String,
        ucanToken: String,
        proofTokens: List<String>? = null,
    ): String

    /** Closes the session [sessionId]. Forwards to the bridge `outlet_session_close`. */
    public suspend fun close(sessionId: SessionId)
}

/**
 * The outlet interface offers of one context (spec 06 §6.2): an interface
 * this context exposes to another, or accepts from one. Obtain it from
 * [OutletNamespace.offers].
 */
public interface OffersNamespace {
    /**
     * Proposes exposing [outletId] to [targetContextId] and returns the offer
     * JSON. Forwards to the bridge `outlet_interface_expose`.
     *
     * @param rateLimitJson JSON-encoded rate limit, `null` for none.
     */
    public suspend fun propose(
        outletId: OutletId,
        targetContextId: ContextId,
        rateLimitJson: String? = null,
    ): String

    /** Accepts the offer [offerJson] and returns the interface JSON. Forwards to `outlet_interface_accept`. */
    public suspend fun accept(offerJson: String): String

    /** Revokes the interface [interfaceIdHex]. Forwards to the bridge `outlet_interface_revoke`. */
    public suspend fun revoke(interfaceIdHex: String): String

    /** Returns one `OutletInterface` JSON object per established interface. Forwards to `outlet_interface_list`. */
    public suspend fun list(): List<String>
}

/**
 * The outlets of one context, bound to the identity that invokes through it.
 * Obtain it from [SCP.outlets]; the Kotlin analogue of `ctx.outlets`. Every
 * verb throws the [ScpException] variant and code the bridge raised.
 */
public interface OutletNamespace {
    /** The context's outlet sessions. */
    public val sessions: SessionsNamespace

    /** The context's outlet interface offers. */
    public val offers: OffersNamespace

    /**
     * Registers [definition] and returns its outlet id. Forwards to the bridge
     * `outlet_register`, which validates the definition and then refuses with
     * [ScpException.Outlet] `SCP-OUTLET-6036`: no code builds the outlet
     * Commit until SCP-342.
     */
    public suspend fun register(definition: OutletDefinition): OutletId

    /**
     * Invokes [outletId] and returns its [InvocationHandle]. The handle exposes
     * `suspend fun aggregate(): Aggregate` and `fun asFlow(): Flow<OutletStreamChunk>`.
     * `invoke` performs no I/O: the stream opens on the first drain or
     * control-plane call, where an open rejection surfaces as its
     * [ScpException] variant.
     *
     * @param outletId Registration id of the target outlet.
     * @param inputJson JSON-encoded input value.
     * @param ucanToken The invoker's authorizing UCAN.
     * @param callerDid The invoking DID; the bound identity's DID when `null`.
     * @param proofTokens UCAN delegation-chain proof tokens, `null` for none.
     * @param spendingUcan Spending-authorization UCAN for a paid outlet, `null` for none.
     * @param timeoutMs Per-stream timeout in milliseconds, `null` for none;
     *   [UInt] is the bridge's `u32`.
     * @param estimatedChunkCount Invoker-declared upper bound on billable
     *   chunks, `null` for none; [UInt] is the bridge's `u32`.
     */
    @Suppress("LongParameterList") // Flat §5.4.5 invoke envelope — agent-first named params.
    public fun invoke(
        outletId: OutletId,
        inputJson: String,
        ucanToken: String,
        callerDid: String? = null,
        proofTokens: List<String>? = null,
        spendingUcan: String? = null,
        timeoutMs: UInt? = null,
        estimatedChunkCount: UInt? = null,
    ): InvocationHandle

    /**
     * Updates the registered outlet whose name is `definition.name` and
     * returns its outlet id. Forwards to the bridge `outlet_update`, which
     * validates the definition and then refuses with [ScpException.Outlet]
     * `SCP-OUTLET-6036` before any name lookup: no code builds the outlet
     * Commit until SCP-342.
     */
    public suspend fun update(definition: OutletDefinition): OutletId

    /**
     * Returns the registered outlet [outletId]. Forwards to the bridge
     * `outlet_get`, which refuses an outlet the context does not hold with
     * [ScpException.Outlet] `SCP-OUTLET-6002`.
     */
    public suspend fun get(outletId: OutletId): RegisteredOutlet

    /** Returns every registered outlet of the context. Forwards to the bridge `outlet_list`. */
    public suspend fun list(): List<RegisteredOutlet>

    /**
     * Verifies [outletId] against its test vectors. Forwards to the bridge
     * `outlet_verify`, which refuses an outlet the context does not hold with
     * [ScpException.Outlet] `SCP-OUTLET-6002` and a registered one with
     * `SCP-OUTLET-6037`: no executor runs test vectors until SCP-026, so no
     * result is returned today.
     */
    public suspend fun verify(outletId: OutletId): OutletVerificationResult

    /**
     * Deregisters [outletId]. Forwards to the bridge `outlet_deregister`,
     * which validates the id and then refuses with [ScpException.Outlet]
     * `SCP-OUTLET-6036` before any lookup: removal is an outlet Commit
     * carrying `OutletRemoved`, and no code builds one until SCP-342.
     */
    public suspend fun deregister(outletId: OutletId)

    /**
     * Runs the spec 06 §6.2.4 atomic cross-context outlet-invocation saga
     * (ADR-049 §3a) from this context into [InvokeCrossContextSagaOptions.target]
     * as the bound identity. Forwards to the bridge
     * `outlet_invoke_cross_context_saga` with this context as source and the
     * bound identity's DID as caller. Blocks until the saga reaches a terminal
     * state and returns its [SagaResult] on commit (the supervisor-minted
     * `sagaId`, the target's signed receipt and captured output, each `null`
     * when absent). A non-committed terminal throws `ScpException.SagaAborted`,
     * `ScpException.SagaNeedsRepair` or `ScpException.SagaBusy`; a bridge
     * refusal throws its [ScpException] variant and code, including a target
     * this SCP instance does not hold.
     */
    public suspend fun invokeCrossContextSaga(options: InvokeCrossContextSagaOptions): SagaResult

    /**
     * Opens the spec 06 §6.2.4 cross-context streaming saga (SCP-OUT-047) from
     * this context into [InvokeCrossContextStreamingSagaOptions.target] as the
     * bound identity and returns its [StreamingSagaHandle]. Performs no I/O:
     * the handle calls the bridge `outlet_streaming_saga_open` (this context
     * as source, the bound identity's DID as caller) on its first
     * [StreamingSagaHandle.aggregate] or [StreamingSagaHandle.asFlow]
     * collection, where an open rejection surfaces as its [ScpException]
     * variant. The stream has no live control plane: the credit window is
     * fixed at open by `estimatedChunkCount` (§6.2.5).
     */
    public fun invokeCrossContextStreamingSaga(options: InvokeCrossContextStreamingSagaOptions): StreamingSagaHandle
}

/** The production [SessionsNamespace]: forwards to the SCP-level session forwarders for one context. */
internal class ScpSessionsNamespace(
    private val scp: SCP,
    private val handle: ContextHandle,
    private val identity: Identity,
) : SessionsNamespace {
    override suspend fun open(
        outletId: OutletId,
        sourceContextId: ContextId,
        ttlSeconds: ULong?,
    ): SessionId {
        val raw =
            scp.outletSessionCreate(
                handle = handle,
                outletId = outletId.raw,
                sourceContextId = sourceContextId.raw,
                ttlSeconds = ttlSeconds,
            )
        return bridgeIdentifier("session id", raw, ::SessionId)
    }

    override suspend fun invoke(
        sessionId: SessionId,
        inputJson: String,
        ucanToken: String,
        proofTokens: List<String>?,
    ): String =
        scp.outletSessionInvoke(
            handle = handle,
            sessionId = sessionId.raw,
            inputJson = inputJson,
            identity = identity,
            ucanToken = ucanToken,
            proofTokens = proofTokens,
        )

    override suspend fun close(sessionId: SessionId) {
        scp.outletSessionClose(handle = handle, sessionId = sessionId.raw)
    }
}

/** The production [OffersNamespace]: forwards to the SCP-level interface forwarders for one context. */
internal class ScpOffersNamespace(
    private val scp: SCP,
    private val handle: ContextHandle,
) : OffersNamespace {
    override suspend fun propose(
        outletId: OutletId,
        targetContextId: ContextId,
        rateLimitJson: String?,
    ): String =
        scp.outletInterfaceExpose(
            handle = handle,
            outletId = outletId.raw,
            targetContextId = targetContextId.raw,
            rateLimitJson = rateLimitJson,
        )

    override suspend fun accept(offerJson: String): String {
        return scp.outletInterfaceAccept(handle = handle, interfaceJson = offerJson)
    }

    override suspend fun revoke(interfaceIdHex: String): String =
        scp.outletInterfaceRevoke(handle = handle, interfaceIdHex = interfaceIdHex)

    override suspend fun list(): List<String> = scp.outletInterfaceList(handle = handle)
}

/**
 * The production [OutletNamespace] for the context [handle], invoking as
 * [identity]. [stream] is the §5.4.5 streaming seam [invoke] drives; the
 * factory passes the [ScpOutletStreamNative] for the same context.
 */
internal class ScpOutletNamespace(
    private val scp: SCP,
    private val handle: ContextHandle,
    identity: Identity,
    private val stream: OutletStreamNative,
) : OutletNamespace {
    private val callerDid: String = identity.did()

    override val sessions: SessionsNamespace = ScpSessionsNamespace(scp, handle, identity)

    override val offers: OffersNamespace = ScpOffersNamespace(scp, handle)

    override suspend fun register(definition: OutletDefinition): OutletId {
        return bridgeIdentifier("outlet id", scp.outletRegister(handle = handle, definition = definition), ::OutletId)
    }

    override fun invoke(
        outletId: OutletId,
        inputJson: String,
        ucanToken: String,
        callerDid: String?,
        proofTokens: List<String>?,
        spendingUcan: String?,
        timeoutMs: UInt?,
        estimatedChunkCount: UInt?,
    ): InvocationHandle =
        InvocationHandle(
            stream,
            StreamOpenParams(
                outletId = outletId.raw,
                inputJson = inputJson,
                callerDid = callerDid ?: this.callerDid,
                ucanToken = ucanToken,
                proofTokens = proofTokens,
                spendingUcan = spendingUcan,
                timeoutMs = timeoutMs,
                estimatedChunkCount = estimatedChunkCount,
            ),
        )

    override suspend fun update(definition: OutletDefinition): OutletId {
        return bridgeIdentifier("outlet id", scp.outletUpdate(handle = handle, definition = definition), ::OutletId)
    }

    override suspend fun get(outletId: OutletId): RegisteredOutlet =
        RegisteredOutlet.fromTermsJson(scp.outletGet(handle = handle, outletId = outletId.raw))

    override suspend fun list(): List<RegisteredOutlet> {
        return scp.outletList(handle = handle).map(RegisteredOutlet::fromTermsJson)
    }

    override suspend fun verify(outletId: OutletId): OutletVerificationResult {
        return scp.outletVerify(handle = handle, outletId = outletId.raw)
    }

    override suspend fun deregister(outletId: OutletId) {
        scp.outletDeregister(handle = handle, outletId = outletId.raw)
    }

    override suspend fun invokeCrossContextSaga(options: InvokeCrossContextSagaOptions): SagaResult =
        scp.callNative {
            it.outletInvokeCrossContextSaga(
                sourceHandle = handle,
                targetContextId = options.target.raw,
                callerDid = callerDid,
                outletRegistrationId = options.outletId.raw,
                inputJson = options.inputJson,
                assertedNonceHex = options.assertedNonceHex,
                timestampMs = options.timestampMs,
                chainDepth = options.chainDepth,
                ucanProofId = options.ucanProofId,
            )
        }

    override fun invokeCrossContextStreamingSaga(options: InvokeCrossContextStreamingSagaOptions): StreamingSagaHandle =
        StreamingSagaHandle(
            native = ScpStreamingSagaNative(scp, handle, options.target.raw),
            params =
                StreamingSagaOpenParams(
                    callerDid = callerDid,
                    outletRegistrationId = options.outletId.raw,
                    inputJson = options.inputJson,
                    assertedNonceHex = options.assertedNonceHex,
                    timestampMs = options.timestampMs,
                    chainDepth = options.chainDepth,
                    ucanToken = options.ucanToken,
                    proofTokens = options.proofTokens,
                    ucanProofId = options.ucanProofId,
                    timeoutMs = options.timeoutMs,
                    estimatedChunkCount = options.estimatedChunkCount,
                ),
        )
}

/**
 * The production [OutletStreamNative] — forwards to the UniFFI-generated
 * `Scp.outletStream*` suspend methods on the owned opaque native object, pinning
 * the [ContextHandle] at construction (the handle the whole stream is scoped
 * to). One instance per (native, context) pair.
 */
internal class ScpOutletStreamNative(
    private val scp: SCP,
    private val handle: ContextHandle,
) : OutletStreamNative {
    override suspend fun outletStreamOpen(
        outletId: String,
        inputJson: String,
        callerDid: String,
        ucanToken: String,
        proofTokens: List<String>?,
        spendingUcan: String?,
        timeoutMs: UInt?,
        estimatedChunkCount: UInt?,
    ): String =
        scp.callNative {
            it.outletStreamOpen(
                handle = handle,
                outletId = outletId,
                inputJson = inputJson,
                callerDid = callerDid,
                ucanToken = ucanToken,
                proofTokens = proofTokens,
                spendingUcan = spendingUcan,
                timeoutMs = timeoutMs,
                estimatedChunkCount = estimatedChunkCount,
            )
        }

    override suspend fun outletStreamPollNext(handleId: String): ByteArray? {
        return scp.callNative { it.outletStreamPollNext(handleId = handleId) }
    }

    override suspend fun outletStreamGrantCredit(
        handleId: String,
        callerDid: String,
        grant: UInt,
    ) = scp.callNative { it.outletStreamGrantCredit(handleId = handleId, callerDid = callerDid, grant = grant) }

    override suspend fun outletStreamCancel(
        handleId: String,
        callerDid: String,
    ) = scp.callNative { it.outletStreamCancel(handleId = handleId, callerDid = callerDid) }
}

/**
 * Returns the [OutletNamespace] of the context [handle], invoking as
 * [identity]: cross-context and session invocations sign as [identity], and a
 * stream's default invoker is `identity.did()`. The Kotlin analogue of
 * `ctx.outlets`, since the Kotlin SDK has no `Context` type.
 *
 * Usage: `scp.outlets(handle, identity).invoke(outletId, inputJson, ucanToken)`.
 */
public fun SCP.outlets(
    handle: ContextHandle,
    identity: Identity,
): OutletNamespace = ScpOutletNamespace(this, handle, identity, ScpOutletStreamNative(this, handle))
