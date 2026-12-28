// OutletNamespaceRejectionTest.kt — every verb of `scp.outlets(handle, identity)`
// rejects with the `ScpException` variant and code the bridge raised. Each test
// builds OutletRecordingNativeScp with a failure that its outlet calls throw
// once recorded, then asserts the variant, the code, and that the verb's own
// bridge call was the one that refused.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import uniffi.scp.OutletKind
import uniffi.scp.ScpException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class OutletNamespaceRejectionTest {
    private val outletId = OutletId("outlet-1")

    private fun rejecting(failure: ScpException): BoundNamespace {
        return BoundNamespace(OutletRecordingNativeScp(failure = failure))
    }

    private fun sagaOptions(): InvokeCrossContextSagaOptions =
        InvokeCrossContextSagaOptions(
            target = ContextId("ctx-target"),
            outletId = outletId,
            inputJson = "{}",
            assertedNonceHex = "00",
            timestampMs = 1UL,
            chainDepth = 0u,
        )

    private fun streamingSagaOptions(): InvokeCrossContextStreamingSagaOptions =
        InvokeCrossContextStreamingSagaOptions(
            target = ContextId("ctx-target"),
            outletId = outletId,
            inputJson = "{}",
            assertedNonceHex = "00",
            timestampMs = 1UL,
            chainDepth = 0u,
            ucanToken = "ucan-1",
        )

    @Test
    fun `register rejects with the bridge's outlet error`() {
        runTest {
            val bound = rejecting(ScpException.Validation(msg = "bad schema", code = "SCP-VALID-7002"))
            val error =
                assertFailsWith<ScpException.Validation> {
                    bound.outlets.register(outletDefinition(name = "weather", kind = OutletKind.QUERY))
                }
            assertEquals("SCP-VALID-7002", error.code)
            assertEquals(listOf("outletRegister"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `update rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Context(msg = "not active", code = "SCP-CTX-2001"))
            val error =
                assertFailsWith<ScpException.Context> {
                    bound.outlets.update(outletDefinition(name = "weather", kind = OutletKind.QUERY))
                }
            assertEquals("SCP-CTX-2001", error.code)
            assertEquals(listOf("outletUpdate"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `deregister rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Validation(msg = "bad id", code = "SCP-VALID-7001"))
            val error = assertFailsWith<ScpException.Validation> { bound.outlets.deregister(outletId) }
            assertEquals("SCP-VALID-7001", error.code)
            assertEquals(listOf("outletDeregister"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `get rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Context(msg = "closed", code = "SCP-CTX-2001"))
            val error = assertFailsWith<ScpException.Context> { bound.outlets.get(outletId) }
            assertEquals("SCP-CTX-2001", error.code)
            assertEquals(listOf("outletGet"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `list rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Context(msg = "closed", code = "SCP-CTX-2001"))
            val error = assertFailsWith<ScpException.Context> { bound.outlets.list() }
            assertEquals("SCP-CTX-2001", error.code)
            assertEquals(listOf("outletList"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `verify rejects with the bridge's SCP-OUTLET-6037`() {
        runTest {
            val bound = rejecting(ScpException.Outlet(msg = "no executor", code = "SCP-OUTLET-6037"))
            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.verify(outletId) }
            assertEquals("SCP-OUTLET-6037", error.code)
            assertEquals(listOf("outletVerify"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `invoke rejects at open with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Permission(msg = "ucan refused", code = "SCP-PERM-3001"))
            val handle = bound.outlets.invoke(outletId = outletId, inputJson = "{}", ucanToken = "ucan-1")
            val error = assertFailsWith<ScpException.Permission> { handle.aggregate() }
            assertEquals("SCP-PERM-3001", error.code)
            assertEquals(listOf("outletStreamOpen"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `invokeCrossContextSaga rejects with the bridge's error`() {
        runTest {
            val busy =
                ScpException.SagaBusy(msg = "contended", code = "SCP-SAGA-13066", contendedContext = "ctx-target")
            val bound = rejecting(busy)
            val error = assertFailsWith<ScpException.SagaBusy> { bound.outlets.invokeCrossContextSaga(sagaOptions()) }
            assertEquals("SCP-SAGA-13066", error.code)
            assertEquals(listOf("outletInvokeCrossContextSaga"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `invokeCrossContextStreamingSaga rejects with the bridge's error on the first drain`() {
        runTest {
            val bound = rejecting(ScpException.Permission(msg = "ucan refused", code = "SCP-PERM-3001"))
            val handle = bound.outlets.invokeCrossContextStreamingSaga(streamingSagaOptions())
            val error = assertFailsWith<ScpException.Permission> { handle.aggregate() }
            assertEquals("SCP-PERM-3001", error.code)
            assertEquals(listOf("outletStreamingSagaOpen"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `sessions open rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Outlet(msg = "session cap", code = "SCP-OUTLET-6010"))
            val error =
                assertFailsWith<ScpException.Outlet> {
                    bound.outlets.sessions.open(outletId, ContextId("ctx-source"))
                }
            assertEquals("SCP-OUTLET-6010", error.code)
            assertEquals(listOf("outletSessionCreate"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `sessions invoke rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Outlet(msg = "no session", code = "SCP-OUTLET-6011"))
            val error =
                assertFailsWith<ScpException.Outlet> {
                    bound.outlets.sessions.invoke(SessionId("session-1"), inputJson = "{}", ucanToken = "ucan-1")
                }
            assertEquals("SCP-OUTLET-6011", error.code)
            assertEquals(listOf("outletSessionInvoke"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `sessions close rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Outlet(msg = "no session", code = "SCP-OUTLET-6011"))
            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.sessions.close(SessionId("session-1")) }
            assertEquals("SCP-OUTLET-6011", error.code)
            assertEquals(listOf("outletSessionClose"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `offers propose rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Outlet(msg = "not found", code = "SCP-OUTLET-6002"))
            val error =
                assertFailsWith<ScpException.Outlet> {
                    bound.outlets.offers.propose(outletId, ContextId("ctx-target"))
                }
            assertEquals("SCP-OUTLET-6002", error.code)
            assertEquals(listOf("outletInterfaceExpose"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `offers accept rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Validation(msg = "bad offer", code = "SCP-VALID-7002"))
            val error = assertFailsWith<ScpException.Validation> { bound.outlets.offers.accept("{}") }
            assertEquals("SCP-VALID-7002", error.code)
            assertEquals(listOf("outletInterfaceAccept"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `offers revoke rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Outlet(msg = "no interface", code = "SCP-OUTLET-6002"))
            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.offers.revoke("abcd") }
            assertEquals("SCP-OUTLET-6002", error.code)
            assertEquals(listOf("outletInterfaceRevoke"), bound.engine.calls.map { it.op })
        }
    }

    @Test
    fun `offers list rejects with the bridge's error`() {
        runTest {
            val bound = rejecting(ScpException.Context(msg = "closed", code = "SCP-CTX-2001"))
            val error = assertFailsWith<ScpException.Context> { bound.outlets.offers.list() }
            assertEquals("SCP-CTX-2001", error.code)
            assertEquals(listOf("outletInterfaceList"), bound.engine.calls.map { it.op })
        }
    }
}
