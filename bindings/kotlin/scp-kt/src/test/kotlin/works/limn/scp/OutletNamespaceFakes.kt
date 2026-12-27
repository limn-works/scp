// OutletNamespaceFakes.kt — native stand-ins for the outlet namespace tests.
//
// The engine is a `uniffi.scp.Scp` built with UniFFI's `NoPointer` constructor
// (the McpClientConnectSseTest pattern): each outlet method it overrides records
// its arguments and answers from the fixture it was built with, so the tests
// drive the real `SCP` forwarders and the real namespace with no native library.

package works.limn.scp

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import uniffi.scp.ContextHandle
import uniffi.scp.Identity
import uniffi.scp.NoPointer
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletKind
import uniffi.scp.OutletVerificationResult
import uniffi.scp.ScpException
import uniffi.scp.Scp as NativeScp

/** An identity handle whose only answer is its DID; any other call would reach the `NoPointer` base. */
internal class DidOnlyIdentity(
    private val didValue: String,
) : Identity(NoPointer) {
    override fun did(): String = didValue
}

/** One bridge call the engine received: the UniFFI method name and its arguments in declaration order. */
internal data class NativeCall(
    val op: String,
    val args: List<Any?>,
)

/**
 * An engine that records every outlet call. [registered] maps an outlet id to
 * the terms JSON `outletGet` returns; an id it lacks raises `SCP-OUTLET-6002`,
 * as the bridge does. [listed] and [interfaces] are what `outletList` and
 * `outletInterfaceList` return.
 */
internal class OutletRecordingNativeScp(
    private val registered: Map<String, String> = emptyMap(),
    private val listed: List<String> = emptyList(),
    private val interfaces: List<String> = emptyList(),
) : NativeScp(NoPointer) {
    val calls = mutableListOf<NativeCall>()

    // `SCP`'s finalizer reads the instance id, which the `NoPointer` base cannot answer.
    override fun instanceId(): ULong = 0UL

    override suspend fun outletRegister(
        handle: ContextHandle,
        definition: OutletDefinition,
    ): String {
        calls += NativeCall("outletRegister", listOf(handle, definition))
        return REGISTERED_ID
    }

    override suspend fun outletGet(
        handle: ContextHandle,
        outletId: String,
    ): String {
        calls += NativeCall("outletGet", listOf(handle, outletId))
        return registered[outletId]
            ?: throw ScpException.Outlet(msg = "outlet '$outletId' not found", code = "SCP-OUTLET-6002")
    }

    override suspend fun outletList(handle: ContextHandle): List<String> {
        calls += NativeCall("outletList", listOf(handle))
        return listed
    }

    override suspend fun outletVerify(
        handle: ContextHandle,
        outletId: String,
    ): OutletVerificationResult {
        calls += NativeCall("outletVerify", listOf(handle, outletId))
        return OutletVerificationResult(outletId = outletId, passed = true, failures = emptyList())
    }

    @Suppress("LongParameterList")
    override suspend fun outletInvokeCrossContext(
        sourceHandle: ContextHandle,
        targetHandle: ContextHandle,
        outletId: String,
        inputJson: String,
        identity: Identity,
        ucanToken: String,
        chainDepth: UByte,
        proofTokens: List<String>?,
    ): String {
        calls +=
            NativeCall(
                "outletInvokeCrossContext",
                listOf(sourceHandle, targetHandle, outletId, inputJson, identity, ucanToken, chainDepth, proofTokens),
            )
        return CROSS_CONTEXT_OUTPUT
    }

    override suspend fun outletSessionCreate(
        handle: ContextHandle,
        outletId: String,
        sourceContextId: String,
        ttlSeconds: ULong?,
    ): String {
        calls += NativeCall("outletSessionCreate", listOf(handle, outletId, sourceContextId, ttlSeconds))
        return SESSION_ID
    }

    @Suppress("LongParameterList")
    override suspend fun outletSessionInvoke(
        handle: ContextHandle,
        sessionId: String,
        inputJson: String,
        identity: Identity,
        ucanToken: String,
        proofTokens: List<String>?,
    ): String {
        calls +=
            NativeCall("outletSessionInvoke", listOf(handle, sessionId, inputJson, identity, ucanToken, proofTokens))
        return SESSION_OUTPUT
    }

    override suspend fun outletSessionClose(
        handle: ContextHandle,
        sessionId: String,
    ) {
        calls += NativeCall("outletSessionClose", listOf(handle, sessionId))
    }

    override suspend fun outletInterfaceExpose(
        handle: ContextHandle,
        outletId: String,
        targetContextId: String,
        rateLimitJson: String?,
    ): String {
        calls += NativeCall("outletInterfaceExpose", listOf(handle, outletId, targetContextId, rateLimitJson))
        return OFFER_JSON
    }

    override suspend fun outletInterfaceAccept(
        handle: ContextHandle,
        interfaceJson: String,
    ): String {
        calls += NativeCall("outletInterfaceAccept", listOf(handle, interfaceJson))
        return INTERFACE_JSON
    }

    override suspend fun outletInterfaceRevoke(
        handle: ContextHandle,
        interfaceIdHex: String,
    ): String {
        calls += NativeCall("outletInterfaceRevoke", listOf(handle, interfaceIdHex))
        return REVOKED_JSON
    }

    override suspend fun outletInterfaceList(handle: ContextHandle): List<String> {
        calls += NativeCall("outletInterfaceList", listOf(handle))
        return interfaces
    }

    @Suppress("LongParameterList")
    override suspend fun outletStreamOpen(
        handle: ContextHandle,
        outletId: String,
        inputJson: String,
        callerDid: String,
        ucanToken: String,
        proofTokens: List<String>?,
        spendingUcan: String?,
        timeoutMs: UInt?,
        estimatedChunkCount: UInt?,
    ): String {
        calls += NativeCall("outletStreamOpen", listOf(handle, outletId, inputJson, callerDid, ucanToken))
        return STREAM_ID
    }

    override suspend fun outletStreamGrantCredit(
        handleId: String,
        callerDid: String,
        grant: UInt,
    ) {
        calls += NativeCall("outletStreamGrantCredit", listOf(handleId, callerDid, grant))
    }

    internal companion object {
        const val STREAM_ID = "stream-9"
        const val REGISTERED_ID = "outlet-registered"
        const val CROSS_CONTEXT_OUTPUT = """{"cross":true}"""
        const val SESSION_ID = "session-7"
        const val SESSION_OUTPUT = """{"session":true}"""
        const val OFFER_JSON = """{"offer":1}"""
        const val INTERFACE_JSON = """{"interface":1}"""
        const val REVOKED_JSON = """{"revoked":1}"""
    }
}

/** The DID the namespace under test is bound to. */
internal const val OUTLET_CALLER_DID = "did:dht:outlet-caller"

/** An `OutletDefinition` whose `kind` is [kind]; the constructor has no default for it. */
internal fun outletDefinition(
    name: String,
    kind: OutletKind,
): OutletDefinition =
    OutletDefinition(
        name = name,
        description = "Weather for a city",
        kind = kind,
        readsContext = emptyList(),
        declaredCapabilities = emptyList(),
        inputSchemaJson = """{"type":"object"}""",
        outputSchemaJson = """{"type":"object"}""",
        aggregateSchemaJson = null,
        operatorDid = "did:dht:operator",
        testVectorsJson = null,
        implementationHash = ByteArray(32),
        cost = null,
        messageCatalog = emptyList(),
    )

/** The serde form of one `OutletRegistrationTerms`, with [kind] written verbatim. */
internal fun termsObject(
    outletId: String,
    kind: String = "Query",
): JsonObject =
    buildJsonObject {
        put("outlet_id", outletId)
        put("kind", kind)
        putJsonArray("reads_context") {}
        putJsonArray("declared_capabilities") { add(JsonPrimitive("messages:read")) }
        put("name", "weather")
        put("description", "Weather for a city")
        put("operator_did", "did:dht:operator")
        put("schema", buildJsonObject { put("input_schema", buildJsonObject { put("type", "object") }) })
        putJsonArray("implementation_hash") { repeat(32) { add(JsonPrimitive(0)) } }
        putJsonArray("test_vectors") {}
        put("cost", null as String?)
        putJsonArray("message_catalog") {}
        put("registered_at", 1_700_000_000_000L)
    }

/** A namespace bound to a fresh context handle and [OUTLET_CALLER_DID], over [engine]. */
internal class BoundNamespace(
    val engine: OutletRecordingNativeScp,
) {
    val handle: ContextHandle = ContextHandle(NoPointer)
    val identity: Identity = DidOnlyIdentity(OUTLET_CALLER_DID)
    val outlets: OutletNamespace = SCP(engine).outlets(handle, identity)
}
