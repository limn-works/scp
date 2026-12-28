// OutletNamespaceSagaTest.kt — the two spec 06 §6.2.4 cross-context sagas of
// `scp.outlets(handle, identity)` (SCP-OUT-006, SCP-OUT-047) and the
// `ContextHandle.id` extension. Each saga makes exactly one bridge call to its
// UniFFI export, with the namespace's context handle as source,
// `options.target.raw` as target and the bound identity's DID as caller; the
// largest value of each unsigned numeric option reaches the bridge unchanged.
// The engine is OutletRecordingNativeScp, so no native library is loaded.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import uniffi.scp.ContextHandle
import uniffi.scp.NoPointer
import uniffi.scp.OutletStreamAuthority
import uniffi.scp.ScpException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/** A context handle whose only answer is its id; any other call would reach the `NoPointer` base. */
private class IdOnlyContextHandle(
    private val idValue: String,
) : ContextHandle(NoPointer) {
    override fun contextId(): String = idValue
}

class OutletNamespaceSagaTest {
    @Test
    fun `invokeCrossContextSaga makes one bridge call from the namespace context as the bound identity`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val result =
                bound.outlets.invokeCrossContextSaga(
                    InvokeCrossContextSagaOptions(
                        target = ContextId("ctx-target"),
                        outletId = OutletId("outlet-1"),
                        inputJson = """{"q":1}""",
                        assertedNonceHex = "ab",
                        timestampMs = ULong.MAX_VALUE,
                        chainDepth = UByte.MAX_VALUE,
                        ucanProofId = "proof-id-1",
                    ),
                )

            assertEquals(OutletRecordingNativeScp.SAGA_ID, result.sagaId)
            assertNull(result.receipt)
            val expected =
                NativeCall(
                    "outletInvokeCrossContextSaga",
                    listOf(
                        bound.handle,
                        "ctx-target",
                        OUTLET_CALLER_DID,
                        "outlet-1",
                        """{"q":1}""",
                        "ab",
                        ULong.MAX_VALUE,
                        UByte.MAX_VALUE,
                        "proof-id-1",
                    ),
                )
            assertEquals(listOf(expected), bound.engine.calls)
        }
    }

    @Test
    fun `invokeCrossContextStreamingSaga opens once on the first drain from the namespace context`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val handle =
                bound.outlets.invokeCrossContextStreamingSaga(
                    InvokeCrossContextStreamingSagaOptions(
                        target = ContextId("ctx-target"),
                        outletId = OutletId("outlet-1"),
                        inputJson = """{"q":2}""",
                        assertedNonceHex = "cd",
                        timestampMs = ULong.MAX_VALUE,
                        chainDepth = UByte.MAX_VALUE,
                        ucanToken = "ucan-2",
                        proofTokens = listOf("proof-2"),
                        ucanProofId = "proof-id-2",
                        timeoutMs = UInt.MAX_VALUE,
                        estimatedChunkCount = UInt.MAX_VALUE,
                    ),
                )
            assertEquals(emptyList(), bound.engine.calls)

            // The engine's poll answers the terminal sentinel at once, so the
            // drain ends with no `End` chunk and `aggregate` refuses it.
            assertFailsWith<OutletProtocolException> { handle.aggregate() }

            val open =
                NativeCall(
                    "outletStreamingSagaOpen",
                    listOf(
                        bound.handle,
                        "ctx-target",
                        OUTLET_CALLER_DID,
                        "outlet-1",
                        """{"q":2}""",
                        "cd",
                        ULong.MAX_VALUE,
                        UByte.MAX_VALUE,
                        OutletStreamAuthority(
                            ucanToken = "ucan-2",
                            proofTokens = listOf("proof-2"),
                            ucanProofId = "proof-id-2",
                        ),
                        UInt.MAX_VALUE,
                        UInt.MAX_VALUE,
                    ),
                )
            assertEquals(open, bound.engine.calls.first())
            assertEquals(1, bound.engine.calls.count { it.op == "outletStreamingSagaOpen" })
            assertEquals(OutletRecordingNativeScp.SAGA_ID, handle.sagaId)
        }
    }

    @Test
    fun `ContextHandle id is the context's id string as a ContextId`() {
        assertEquals(ContextId("ctx-7"), IdOnlyContextHandle("ctx-7").id)
    }

    @Test
    fun `ContextHandle id refuses an empty bridge id with SCP-OUTLET-6100`() {
        val error = assertFailsWith<ScpException.Outlet> { IdOnlyContextHandle("").id }
        assertEquals("SCP-OUTLET-6100", error.code)
    }
}
