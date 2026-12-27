// OutletSubNamespacesTest.kt — `sessions`, `offers` and `invokeCrossContext` of
// `scp.outlets(handle, identity)` (SCP-OUT-006 criteria 23, 24, 34 and 35):
// each verb reaches its bridge call with the real arguments, sessions carry a
// `SessionId`, ids cross the bridge as their raw strings, the largest value of
// each unsigned numeric option reaches the bridge unchanged, and the invoker of
// a session or cross-context call is the identity the namespace is bound to. The engine is OutletRecordingNativeScp,
// so the real SCP forwarders run and no native library is loaded.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import uniffi.scp.ScpException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class OutletSubNamespacesTest {
    @Test
    fun `sessions open returns the bridge session id as a SessionId`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val sessionId: SessionId =
                bound.outlets.sessions.open(OutletId("outlet-1"), ContextId("ctx-source"), ttlSeconds = 600UL)

            assertEquals(SessionId(OutletRecordingNativeScp.SESSION_ID), sessionId)
            assertEquals(
                listOf(NativeCall("outletSessionCreate", listOf(bound.handle, "outlet-1", "ctx-source", 600UL))),
                bound.engine.calls,
            )
        }
    }

    @Test
    fun `sessions open passes the largest ttlSeconds unchanged and null for an omitted one`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            bound.outlets.sessions.open(OutletId("outlet-1"), ContextId("ctx-source"), ttlSeconds = ULong.MAX_VALUE)
            bound.outlets.sessions.open(OutletId("outlet-1"), ContextId("ctx-source"))

            assertEquals(
                listOf(ULong.MAX_VALUE, null),
                bound.engine.calls.map { it.args[3] },
            )
        }
    }

    @Test
    fun `sessions open refuses an empty bridge session id with SCP-OUTLET-6100`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp(returnedId = ""))

            val error =
                assertFailsWith<ScpException.Outlet> {
                    bound.outlets.sessions.open(OutletId("outlet-1"), ContextId("ctx-source"))
                }

            assertEquals("SCP-OUTLET-6100", error.code)
        }
    }

    @Test
    fun `sessions invoke passes the raw session id and the bound identity`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val output =
                bound.outlets.sessions.invoke(
                    sessionId = SessionId("session-1"),
                    inputJson = """{"q":1}""",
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
                bound.outlets.offers.propose(
                    OutletId("outlet-1"),
                    ContextId("ctx-target"),
                    rateLimitJson = """{"per_minute":5}""",
                ),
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

            val output =
                bound.outlets.invokeCrossContext(
                    InvokeCrossContextOptions(
                        target = ContextId("ctx-target"),
                        outletId = OutletId("outlet-1"),
                        inputJson = """{"q":2}""",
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
                        "ctx-target",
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

            val handle = bound.outlets.invoke(outletId = OutletId("outlet-1"), inputJson = "{}", ucanToken = "ucan-3")
            assertEquals(emptyList(), bound.engine.calls)
            handle.grantCredit(Credit(2u))

            assertEquals(
                listOf(
                    NativeCall(
                        "outletStreamOpen",
                        listOf(bound.handle, "outlet-1", "{}", OUTLET_CALLER_DID, "ucan-3", null, null, null, null),
                    ),
                    NativeCall(
                        "outletStreamGrantCredit",
                        listOf(OutletRecordingNativeScp.STREAM_ID, OUTLET_CALLER_DID, 2u),
                    ),
                ),
                bound.engine.calls,
            )
        }
    }

    @Test
    fun `invoke passes every option, the largest timeoutMs and estimatedChunkCount included, unchanged`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            bound.outlets
                .invoke(
                    outletId = OutletId("outlet-1"),
                    inputJson = "{}",
                    ucanToken = "ucan-4",
                    callerDid = "did:dht:other",
                    proofTokens = listOf("proof-4"),
                    spendingUcan = "spend-4",
                    timeoutMs = UInt.MAX_VALUE,
                    estimatedChunkCount = UInt.MAX_VALUE,
                ).grantCredit(Credit(1u))

            assertEquals(
                NativeCall(
                    "outletStreamOpen",
                    listOf(
                        bound.handle,
                        "outlet-1",
                        "{}",
                        "did:dht:other",
                        "ucan-4",
                        listOf("proof-4"),
                        "spend-4",
                        UInt.MAX_VALUE,
                        UInt.MAX_VALUE,
                    ),
                ),
                bound.engine.calls.first(),
            )
        }
    }

    @Test
    fun `invokeCrossContext passes the largest chainDepth unchanged`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            bound.outlets.invokeCrossContext(
                InvokeCrossContextOptions(
                    target = ContextId("ctx-target"),
                    outletId = OutletId("outlet-1"),
                    inputJson = "{}",
                    ucanToken = "ucan-5",
                    chainDepth = UByte.MAX_VALUE,
                ),
            )

            assertEquals(UByte.MAX_VALUE, bound.engine.calls.single().args[6])
        }
    }
}
