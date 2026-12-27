// OutletSubNamespacesTest.kt — `sessions`, `offers` and `invokeCrossContext` of
// `scp.outlets(handle, identity)` (SCP-OUT-006 criteria 23, 24, 34 and 35):
// each verb reaches its bridge call with the real arguments, sessions carry a
// `SessionId`, and the invoker of a session or cross-context call is the
// identity the namespace is bound to. The engine is OutletRecordingNativeScp,
// so the real SCP forwarders run and no native library is loaded.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import uniffi.scp.ContextHandle
import uniffi.scp.NoPointer
import kotlin.test.Test
import kotlin.test.assertEquals

class OutletSubNamespacesTest {
    @Test
    fun `sessions open returns the bridge session id as a SessionId`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val sessionId: SessionId = bound.outlets.sessions.open("outlet-1", "ctx-source", ttlSeconds = 600UL)

            assertEquals(SessionId(OutletRecordingNativeScp.SESSION_ID), sessionId)
            assertEquals(
                listOf(NativeCall("outletSessionCreate", listOf(bound.handle, "outlet-1", "ctx-source", 600UL))),
                bound.engine.calls,
            )
        }
    }

    @Test
    fun `sessions invoke passes the raw session id and the bound identity`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val output =
                bound.outlets.sessions.invoke(
                    sessionId = SessionId("session-1"),
                    input = """{"q":1}""",
                    ucanToken = "ucan-1",
                    proofTokens = listOf("proof-1"),
                )

            assertEquals(OutletRecordingNativeScp.SESSION_OUTPUT, output)
            val expected =
                NativeCall(
                    "outletSessionInvoke",
                    listOf(bound.handle, "session-1", """{"q":1}""", bound.identity, "ucan-1", listOf("proof-1")),
                )
            assertEquals(listOf(expected), bound.engine.calls)
        }
    }

    @Test
    fun `sessions close passes the raw session id`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            bound.outlets.sessions.close(SessionId("session-1"))

            val expected = NativeCall("outletSessionClose", listOf(bound.handle, "session-1"))
            assertEquals(listOf(expected), bound.engine.calls)
        }
    }

    @Test
    fun `offers propose accept and revoke forward to the interface bridge calls`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            assertEquals(
                OutletRecordingNativeScp.OFFER_JSON,
                bound.outlets.offers.propose("outlet-1", "ctx-target", rateLimit = """{"per_minute":5}"""),
            )
            assertEquals(OutletRecordingNativeScp.INTERFACE_JSON, bound.outlets.offers.accept("""{"offer":1}"""))
            assertEquals(OutletRecordingNativeScp.REVOKED_JSON, bound.outlets.offers.revoke("abcd"))

            assertEquals(
                listOf(
                    NativeCall(
                        "outletInterfaceExpose",
                        listOf(bound.handle, "outlet-1", "ctx-target", """{"per_minute":5}"""),
                    ),
                    NativeCall("outletInterfaceAccept", listOf(bound.handle, """{"offer":1}""")),
                    NativeCall("outletInterfaceRevoke", listOf(bound.handle, "abcd")),
                ),
                bound.engine.calls,
            )
        }
    }

    @Test
    fun `offers list returns the bridge strings unchanged`() {
        runTest {
            val interfaces = listOf("""{"interface_id":"aa"}""", """{"interface_id":"bb"}""")
            val bound = BoundNamespace(OutletRecordingNativeScp(interfaces = interfaces))

            assertEquals(interfaces, bound.outlets.offers.list())
            assertEquals(listOf(NativeCall("outletInterfaceList", listOf(bound.handle))), bound.engine.calls)
        }
    }

    @Test
    fun `invokeCrossContext sends the options from the namespace context as the bound identity`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())
            val target = ContextHandle(NoPointer)

            val output =
                bound.outlets.invokeCrossContext(
                    InvokeCrossContextOptions(
                        target = target,
                        outletId = "outlet-1",
                        input = """{"q":2}""",
                        ucanToken = "ucan-2",
                        chainDepth = 1u,
                        proofTokens = listOf("proof-2"),
                    ),
                )

            assertEquals(OutletRecordingNativeScp.CROSS_CONTEXT_OUTPUT, output)
            val expected =
                NativeCall(
                    "outletInvokeCrossContext",
                    listOf(
                        bound.handle,
                        target,
                        "outlet-1",
                        """{"q":2}""",
                        bound.identity,
                        "ucan-2",
                        1.toUByte(),
                        listOf("proof-2"),
                    ),
                )
            assertEquals(listOf(expected), bound.engine.calls)
        }
    }

    @Test
    fun `invoke opens the stream lazily on the namespace context with the bound identity DID as invoker`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val handle = bound.outlets.invoke(outletId = "outlet-1", inputJson = "{}", ucanToken = "ucan-3")
            assertEquals(emptyList(), bound.engine.calls)
            handle.grantCredit(Credit(2u))

            assertEquals(
                listOf(
                    NativeCall("outletStreamOpen", listOf(bound.handle, "outlet-1", "{}", OUTLET_CALLER_DID, "ucan-3")),
                    NativeCall(
                        "outletStreamGrantCredit",
                        listOf(OutletRecordingNativeScp.STREAM_ID, OUTLET_CALLER_DID, 2u),
                    ),
                ),
                bound.engine.calls,
            )
        }
    }
}
