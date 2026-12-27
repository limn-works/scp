// Outlets.kt — the outlet namespace (SCP-OUT-006 criteria 23-25 and 33-35,
// SCP-OUT-017 criterion 5): `OutletNamespace` with its `sessions` and `offers`
// sub-namespaces, the `RegisteredOutlet` record, the `SessionId` newtype, and
// the `InvokeCrossContextOptions` flat named-field object (ADR-052).
//
// The Kotlin SDK has no `Context` type: a context is its opaque UniFFI
// `ContextHandle`. `scp.outlets(handle, identity)` returns the namespace bound
// to that context and to the identity that invokes through it, the analogue of
// `ctx.outlets` in the other SDKs. Every verb forwards to one SCP-level bridge
// forwarder in SCP.kt; `invoke(...)` returns the streaming [InvocationHandle]
// of OutletsStreaming.kt.
//
// Provenance: spec 05 §5.4 (registration and its policy), §5.4.5 (streaming),
// spec 06 §6.2.1 (sessions), ADR-028 (Kotlin SDK), ADR-052 (construction).

package works.limn.scp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import uniffi.scp.ContextHandle
import uniffi.scp.Identity
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletKind
import uniffi.scp.OutletVerificationResult
import uniffi.scp.ScpException
import uniffi.scp.Scp as NativeScp

/** The code the SDK raises when the bridge returns outlet terms it cannot decode (§5.4.4 Protocol anchor). */
private const val MALFORMED_TERMS_CODE = "SCP-OUTLET-6100"

/** The code for an outlet the context does not hold (the bridge's `outlet_get` refusal). */
private const val OUTLET_NOT_FOUND_CODE = "SCP-OUTLET-6002"

/** The code an outlet registry change raises while no outlet Commit can be built (SCP-342). */
private const val NO_OUTLET_COMMIT_CODE = "SCP-OUTLET-6036"

/**
 * An outlet session identifier (spec 06 §6.2.1: "an opaque session
 * identifier"). A distinct type from a plain [String], so the compiler rejects
 * an outlet id passed to [SessionsNamespace.invoke] or [SessionsNamespace.close].
 * The SDK checks no format: the identifier is opaque.
 */
@JvmInline
public value class SessionId(
    /** The identifier exactly as the bridge returned it. */
    public val raw: String,
)

/**
 * The arguments of [OutletNamespace.invokeCrossContext] as one flat
 * named-field object (ADR-052), so a target context and an outlet id cannot be
 * swapped positionally. The source context is the namespace's own context.
 *
 * @property target The context holding the outlet to invoke.
 * @property outletId Registration id of the target outlet.
 * @property input JSON-encoded outlet input.
 * @property ucanToken The invoker's authorizing UCAN.
 * @property chainDepth Current cross-context chain depth (0 for the first hop).
 * @property proofTokens UCAN delegation-chain proof tokens, `null` when the
 *   chain has none.
 */
public data class InvokeCrossContextOptions(
    public val target: ContextHandle,
    public val outletId: String,
    public val input: String,
    public val ucanToken: String,
    public val chainDepth: UByte,
    public val proofTokens: List<String>? = null,
)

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
 * @property terms The whole decoded terms object, so no term is dropped.
 */
public data class RegisteredOutlet(
    public val outletId: String,
    public val kind: OutletKind,
    public val name: String,
    public val description: String,
    public val operatorDid: String,
    public val registeredAt: ULong,
    public val terms: JsonObject,
) {
    internal companion object {
        /**
         * Decodes one terms JSON object. A root that is not an object, or a
         * field that is missing or of the wrong type, raises
         * [ScpException.Outlet] with code `SCP-OUTLET-6100`; no field is
         * defaulted.
         */
        fun fromTermsJson(raw: String): RegisteredOutlet {
            val terms =
                runCatching { Json.parseToJsonElement(raw) }.getOrNull() as? JsonObject
                    ?: throw malformed("the terms are not a JSON object")
            return RegisteredOutlet(
                outletId = terms.requireString("outlet_id"),
                kind = parseKind(terms.requireString("kind")),
                name = terms.requireString("name"),
                description = terms.requireString("description"),
                operatorDid = terms.requireString("operator_did"),
                registeredAt = terms.requireUnsigned("registered_at"),
                terms = terms,
            )
        }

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

        private fun JsonObject.requireUnsigned(key: String): ULong {
            val value = this[key] as? JsonPrimitive
            return value?.takeUnless { it.isString }?.content?.toULongOrNull()
                ?: throw malformed("field `$key` is missing or not an unsigned integer")
        }

        private fun malformed(reason: String): ScpException.Outlet =
            ScpException.Outlet(
                msg = "malformed outlet registration terms from bridge: $reason",
                code = MALFORMED_TERMS_CODE,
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
     * @param ttlSeconds Session lifetime in seconds, `null` for the bridge's
     *   protocol default.
     */
    public suspend fun open(
        outletId: String,
        sourceContextId: String,
        ttlSeconds: ULong? = null,
    ): SessionId

    /**
     * Invokes the outlet through the open session [sessionId] as the
     * namespace's bound identity and returns the output JSON. Distinct from
     * [OutletNamespace.invoke], which opens a stream outside any session.
     * Forwards to the bridge `outlet_session_invoke`.
     */
    public suspend fun invoke(
        sessionId: SessionId,
        input: String,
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
     * @param rateLimit JSON-encoded rate limit, `null` for none.
     */
    public suspend fun propose(
        outletId: String,
        targetContextId: String,
        rateLimit: String? = null,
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
 * Obtain it from [SCP.outlets]; the Kotlin analogue of `ctx.outlets`.
 */
public interface OutletNamespace {
    /** The context's outlet sessions. */
    public val sessions: SessionsNamespace

    /** The context's outlet interface offers. */
    public val offers: OffersNamespace

    /**
     * Registers [definition] and returns its outlet id. Forwards to the bridge
     * `outlet_register`, which validates the definition and then refuses with
     * `SCP-OUTLET-6036` until SCP-342 builds the outlet Commit.
     */
    public suspend fun register(definition: OutletDefinition): String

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
     * @param timeoutMs Per-stream timeout in milliseconds, `null` for none.
     * @param estimatedChunkCount Invoker-declared upper bound on billable chunks, `null` for none.
     */
    @Suppress("LongParameterList") // Flat §5.4.5 invoke envelope — agent-first named params.
    public fun invoke(
        outletId: String,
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
     * returns its outlet id. One Commit kind registers a new outlet and
     * updates a registered one (spec 05 §5.4), so this first looks the name up
     * in [list] and refuses with [ScpException.Outlet] code `SCP-OUTLET-6002`
     * when no registered outlet carries it, then makes the same
     * `outlet_register` call as [register].
     */
    public suspend fun update(definition: OutletDefinition): String

    /**
     * Returns the registered outlet [outletId]. Forwards to the bridge
     * `outlet_get`, which refuses an outlet the context does not hold with
     * `SCP-OUTLET-6002`.
     */
    public suspend fun get(outletId: String): RegisteredOutlet

    /** Returns every registered outlet of the context. Forwards to the bridge `outlet_list`. */
    public suspend fun list(): List<RegisteredOutlet>

    /** Verifies [outletId] against its test vectors. Forwards to the bridge `outlet_verify`. */
    public suspend fun verify(outletId: String): OutletVerificationResult

    /**
     * Deregisters [outletId]. Reads the outlet through [get] first, which
     * refuses an unregistered one with `SCP-OUTLET-6002`, then refuses with
     * [ScpException.Outlet] code `SCP-OUTLET-6036`: removal is an outlet
     * Commit carrying `OutletRemoved`, and no code builds one yet.
     */
    public suspend fun deregister(outletId: String)

    /**
     * Invokes an outlet of [InvokeCrossContextOptions.target] from this
     * context as the bound identity and returns the output JSON. Forwards to
     * the bridge `outlet_invoke_cross_context`.
     */
    public suspend fun invokeCrossContext(options: InvokeCrossContextOptions): String
}

/** The production [SessionsNamespace]: forwards to the SCP-level session forwarders for one context. */
internal class ScpSessionsNamespace(
    private val scp: SCP,
    private val handle: ContextHandle,
    private val identity: Identity,
) : SessionsNamespace {
    override suspend fun open(
        outletId: String,
        sourceContextId: String,
        ttlSeconds: ULong?,
    ): SessionId =
        SessionId(
            scp.outletSessionCreate(
                handle = handle,
                outletId = outletId,
                sourceContextId = sourceContextId,
                ttlSeconds = ttlSeconds,
            ),
        )

    override suspend fun invoke(
        sessionId: SessionId,
        input: String,
        ucanToken: String,
        proofTokens: List<String>?,
    ): String =
        scp.outletSessionInvoke(
            handle = handle,
            sessionId = sessionId.raw,
            inputJson = input,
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
        outletId: String,
        targetContextId: String,
        rateLimit: String?,
    ): String =
        scp.outletInterfaceExpose(
            handle = handle,
            outletId = outletId,
            targetContextId = targetContextId,
            rateLimitJson = rateLimit,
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
    private val identity: Identity,
    private val stream: OutletStreamNative,
) : OutletNamespace {
    private val callerDid: String = identity.did()

    override val sessions: SessionsNamespace = ScpSessionsNamespace(scp, handle, identity)

    override val offers: OffersNamespace = ScpOffersNamespace(scp, handle)

    override suspend fun register(definition: OutletDefinition): String {
        return scp.outletRegister(handle = handle, definition = definition)
    }

    override fun invoke(
        outletId: String,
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
                outletId = outletId,
                inputJson = inputJson,
                callerDid = callerDid ?: this.callerDid,
                ucanToken = ucanToken,
                proofTokens = proofTokens,
                spendingUcan = spendingUcan,
                timeoutMs = timeoutMs,
                estimatedChunkCount = estimatedChunkCount,
            ),
        )

    override suspend fun update(definition: OutletDefinition): String {
        if (list().none { it.name == definition.name }) {
            throw ScpException.Outlet(
                msg = "cannot update outlet `${definition.name}`: the context holds no outlet with that name",
                code = OUTLET_NOT_FOUND_CODE,
            )
        }
        return scp.outletRegister(handle = handle, definition = definition)
    }

    override suspend fun get(outletId: String): RegisteredOutlet =
        RegisteredOutlet.fromTermsJson(scp.outletGet(handle = handle, outletId = outletId))

    override suspend fun list(): List<RegisteredOutlet> {
        return scp.outletList(handle = handle).map(RegisteredOutlet::fromTermsJson)
    }

    override suspend fun verify(outletId: String): OutletVerificationResult {
        return scp.outletVerify(handle = handle, outletId = outletId)
    }

    override suspend fun deregister(outletId: String) {
        get(outletId)
        // Stub — see SCP-342
        throw ScpException.Outlet(
            msg = "cannot deregister outlet `$outletId`: no outlet Commit carrying OutletRemoved can be built yet",
            code = NO_OUTLET_COMMIT_CODE,
        )
    }

    override suspend fun invokeCrossContext(options: InvokeCrossContextOptions): String =
        scp.outletInvokeCrossContext(
            sourceHandle = handle,
            targetHandle = options.target,
            outletId = options.outletId,
            inputJson = options.input,
            identity = identity,
            ucanToken = options.ucanToken,
            chainDepth = options.chainDepth,
            proofTokens = options.proofTokens,
        )
}

/**
 * The production [OutletStreamNative] — forwards to the UniFFI-generated
 * `Scp.outletStream*` suspend methods on the owned opaque native object, pinning
 * the [ContextHandle] at construction (the handle the whole stream is scoped
 * to). One instance per (native, context) pair.
 */
internal class ScpOutletStreamNative(
    private val inner: NativeScp,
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
        inner.outletStreamOpen(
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

    override suspend fun outletStreamPollNext(handleId: String): ByteArray? {
        return inner.outletStreamPollNext(handleId = handleId)
    }

    override suspend fun outletStreamGrantCredit(
        handleId: String,
        callerDid: String,
        grant: UInt,
    ) = inner.outletStreamGrantCredit(handleId = handleId, callerDid = callerDid, grant = grant)

    override suspend fun outletStreamCancel(
        handleId: String,
        callerDid: String,
    ) = inner.outletStreamCancel(handleId = handleId, callerDid = callerDid)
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
): OutletNamespace = ScpOutletNamespace(this, handle, identity, ScpOutletStreamNative(inner, handle))
