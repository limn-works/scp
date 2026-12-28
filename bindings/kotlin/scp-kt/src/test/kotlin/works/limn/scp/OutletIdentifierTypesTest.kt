// OutletIdentifierTypesTest.kt — the `ContextId`, `OutletId` and `SessionId`
// newtypes (spec 06 §6.2, §6.2.1; SCP-OUT-006 criteria 36 and 37), the
// namespace's declared parameter types, and token redaction in every type that
// holds a UCAN or proof token.
//
// Each signature test binds a namespace method to a function value of its exact
// declared parameter types. A signature that took a bare `String` for an id, or
// swapped `OutletId` and `ContextId`, or widened a numeric option past its
// bridge type (`UByte` for `u8`, `UInt` for `u32`, `ULong` for `u64`), stops
// this file compiling. Unsigned types make a fraction, a negative and an
// over-range value of a numeric option unrepresentable, so no runtime refusal
// exists to test; OutletSubNamespacesTest shows each type's largest value
// reaches the bridge unchanged.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletKind
import uniffi.scp.OutletVerificationResult
import uniffi.scp.ScpException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class OutletIdentifierTypesTest {
    /** The names of [type]'s own fields, without the synthetic ones a coverage agent adds. */
    private fun fieldNames(type: Class<*>): Set<String> =
        type.declaredFields
            .filterNot { it.isSynthetic }
            .map { it.name }
            .toSet()

    @Test
    fun `each identifier round-trips an opaque value through raw`() {
        assertEquals("sched:abc123", ContextId("sched:abc123").raw)
        assertEquals("sched:abc123", OutletId("sched:abc123").raw)
        assertEquals("sched:abc123", SessionId("sched:abc123").raw)
    }

    @Test
    fun `each identifier refuses an empty string with SCP-VALID-7001`() {
        val constructors =
            mapOf<String, (String) -> Any>(
                "ContextId" to ::ContextId,
                "OutletId" to ::OutletId,
                "SessionId" to ::SessionId,
            )
        for ((name, construct) in constructors) {
            val error = assertFailsWith<ScpException.Validation>(name) { construct("") }
            assertEquals("SCP-VALID-7001", error.code, name)
        }
    }

    @Test
    fun `the three identifier types are distinct`() {
        assertNotEquals<Any>(ContextId("x"), OutletId("x"))
        assertNotEquals<Any>(OutletId("x"), SessionId("x"))
        assertNotEquals<Any>(ContextId("x"), SessionId("x"))
        assertNotEquals<Any>(ContextId::class, OutletId::class)
    }

    @Test
    fun `sessions and offers take an OutletId then a ContextId, and session verbs take a SessionId`() {
        runTest {
            val open: suspend SessionsNamespace.(OutletId, ContextId, ULong?) -> SessionId = SessionsNamespace::open
            val invoke: suspend SessionsNamespace.(SessionId, String, String, List<String>?) -> String =
                SessionsNamespace::invoke
            val close: suspend SessionsNamespace.(SessionId) -> Unit = SessionsNamespace::close
            val propose: suspend OffersNamespace.(OutletId, ContextId, String?) -> String = OffersNamespace::propose
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val sessions = bound.outlets.sessions
            val sessionId = open(sessions, OutletId("outlet-1"), ContextId("ctx-source"), null)
            invoke(sessions, sessionId, "{}", "ucan-1", null)
            close(sessions, sessionId)
            propose(bound.outlets.offers, OutletId("outlet-1"), ContextId("ctx-target"), null)

            assertEquals(
                listOf("outletSessionCreate", "outletSessionInvoke", "outletSessionClose", "outletInterfaceExpose"),
                bound.engine.calls.map { it.op },
            )
            assertEquals(OutletRecordingNativeScp.SESSION_ID, bound.engine.calls[1].args[1])
        }
    }

    @Test
    fun `outlet verbs take an OutletId and keep each numeric option at its bridge type`() {
        runTest {
            val invoke: OutletNamespace.(
                OutletId,
                String,
                String,
                String?,
                List<String>?,
                String?,
                UInt?,
                UInt?,
            ) -> InvocationHandle = OutletNamespace::invoke
            val get: suspend OutletNamespace.(OutletId) -> RegisteredOutlet = OutletNamespace::get
            val verify: suspend OutletNamespace.(OutletId) -> OutletVerificationResult = OutletNamespace::verify
            val deregister: suspend OutletNamespace.(OutletId) -> Unit = OutletNamespace::deregister
            val register: suspend OutletNamespace.(OutletDefinition) -> OutletId = OutletNamespace::register
            val registered = mapOf("outlet-1" to termsObject(outletId = "outlet-1").toString())
            val bound = BoundNamespace(OutletRecordingNativeScp(registered = registered))

            val outlets = bound.outlets
            invoke(outlets, OutletId("outlet-1"), "{}", "ucan-1", null, null, null, 1u, 2u).grantCredit(Credit(1u))
            assertEquals(OutletId("outlet-1"), get(outlets, OutletId("outlet-1")).outletId)
            verify(outlets, OutletId("outlet-1"))
            register(outlets, outletDefinition(name = "weather", kind = OutletKind.QUERY))
            assertFailsWith<ScpException.Outlet> { deregister(outlets, OutletId("outlet-1")) }

            assertEquals(
                listOf(
                    "outletStreamOpen",
                    "outletStreamGrantCredit",
                    "outletGet",
                    "outletVerify",
                    "outletRegister",
                    "outletDeregister",
                ),
                bound.engine.calls.map { it.op },
            )
        }
    }

    @Test
    fun `the saga options take a ContextId target and an OutletId outlet`() {
        runTest {
            val saga: (ContextId, OutletId, String, String, ULong, UByte, String?) -> InvokeCrossContextSagaOptions =
                ::InvokeCrossContextSagaOptions
            val streaming: (
                ContextId,
                OutletId,
                String,
                String,
                ULong,
                UByte,
                String,
                List<String>?,
                String?,
                UInt?,
                UInt?,
            ) -> InvokeCrossContextStreamingSagaOptions = ::InvokeCrossContextStreamingSagaOptions
            val unary: suspend OutletNamespace.(InvokeCrossContextSagaOptions) -> uniffi.scp.SagaResult =
                OutletNamespace::invokeCrossContextSaga
            val open: OutletNamespace.(InvokeCrossContextStreamingSagaOptions) -> StreamingSagaHandle =
                OutletNamespace::invokeCrossContextStreamingSaga
            val bound = BoundNamespace(OutletRecordingNativeScp())

            unary(bound.outlets, saga(ContextId("ctx-target"), OutletId("outlet-1"), "{}", "00", 1UL, 2u, null))
            val options =
                streaming(ContextId("ctx-target"), OutletId("outlet-1"), "{}", "00", 1UL, 2u, "u", null, null, 3u, 4u)
            runCatching { open(bound.outlets, options).aggregate() }

            assertEquals(
                listOf("outletInvokeCrossContextSaga", "outletStreamingSagaOpen", "outletStreamingSagaPollNext"),
                bound.engine.calls.map { it.op },
            )
        }
    }

    @Test
    fun `neither saga options type has a source or caller member`() {
        assertEquals(
            setOf(
                "target",
                "outletId",
                "inputJson",
                "assertedNonceHex",
                "timestampMs",
                "chainDepth",
                "ucanProofId",
            ),
            fieldNames(InvokeCrossContextSagaOptions::class.java),
        )
        assertEquals(
            setOf(
                "target",
                "outletId",
                "inputJson",
                "assertedNonceHex",
                "timestampMs",
                "chainDepth",
                "ucanToken",
                "proofTokens",
                "ucanProofId",
                "timeoutMs",
                "estimatedChunkCount",
            ),
            fieldNames(InvokeCrossContextStreamingSagaOptions::class.java),
        )
    }

    @Test
    fun `no type that holds a UCAN or proof token prints it`() {
        val printed =
            listOf(
                InvokeCrossContextStreamingSagaOptions(
                    target = ContextId("ctx-target"),
                    outletId = OutletId("outlet-1"),
                    inputJson = "{}",
                    assertedNonceHex = "00",
                    timestampMs = 0UL,
                    chainDepth = 0u,
                    ucanToken = "ucan-secret",
                    proofTokens = listOf("proof-secret"),
                ).toString(),
                StreamOpenParams(
                    outletId = "outlet-1",
                    inputJson = "{}",
                    callerDid = OUTLET_CALLER_DID,
                    ucanToken = "ucan-secret",
                    proofTokens = listOf("proof-secret"),
                    spendingUcan = "spend-secret",
                    timeoutMs = null,
                    estimatedChunkCount = null,
                ).toString(),
                StreamingSagaOpenParams(
                    callerDid = OUTLET_CALLER_DID,
                    outletRegistrationId = "outlet-1",
                    inputJson = "{}",
                    assertedNonceHex = "00",
                    timestampMs = 0UL,
                    chainDepth = 0u,
                    ucanToken = "ucan-secret",
                    proofTokens = listOf("proof-secret"),
                    ucanProofId = null,
                    timeoutMs = null,
                    estimatedChunkCount = null,
                ).toString(),
            )
        for (text in printed) {
            assertFalse(text.contains("secret"), text)
            assertTrue(text.contains("<redacted>"), text)
            assertTrue(text.contains("outlet-1"), text)
        }
    }
}
