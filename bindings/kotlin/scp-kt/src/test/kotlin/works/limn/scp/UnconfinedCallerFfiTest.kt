// UnconfinedCallerFfiTest.kt — Real-FFI test that SDK suspend calls complete for a caller on
// Dispatchers.Unconfined.
//
// UniFFI resumes the Kotlin continuation of an async call from the Rust thread that woke the
// future, while that thread holds the future's scheduler mutex. A caller on
// Dispatchers.Unconfined resumed inline there, polled the future again and relocked the mutex
// on the same thread, so the call never returned. Every SDK suspend call into the bridge now
// runs on a dispatching I/O dispatcher through `runUniffiAsync`; without it this class hangs
// until the timeout fails it.
//
// Requires the compiled UniFFI cdylib built with the `testing` feature
// (`identityCreateInMemory`). A cdylib that is absent or fails to load throws
// `UnsatisfiedLinkError` from the first native call and fails the test.
//
// Provenance: ADR-028 (Kotlin SDK: FFI calls run on Dispatchers.IO), ADR-048

package works.limn.scp

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

@Timeout(value = 60, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class UnconfinedCallerFfiTest {
    private fun bridge(io: CoroutineDispatcher = Dispatchers.IO): CoroutineBridge =
        CoroutineBridge(
            nativeBindings = ConformanceStubBindings(),
            ioDispatcher = io,
            cpuDispatcher = Dispatchers.Default,
        )

    private val params =
        TypedContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling = listOf("messages:read"),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
            memoryScope = MemoryScope.EPHEMERAL,
            ttlSeconds = 0uL,
            promotable = false,
            consequenceRules = null,
            allowAutomaticAccessRevocation = false,
            nodeList = null,
        )

    @Test
    fun `create, read and shutdown complete for a caller on Dispatchers-Unconfined`() {
        runBlocking {
            withContext(Dispatchers.Unconfined) {
                val scp = SCP(StorageConfig.InMemory)
                val creator = scp.identityCreateInMemory()
                val handle = scp.contextCreate(creator, params)
                assertNull(scp.contextNodeList(handle).genesis)
                scp.shutdown(bridge(), 1.seconds)
                assertTrue(scp.isShutdown)
            }
        }
    }

    // An inline I/O dispatcher would resume the native continuation on the Rust thread again,
    // so the call is refused before it starts rather than left to hang.
    @Test
    fun `an inline I-O dispatcher is refused before the native call`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory, ioDispatcher = Dispatchers.Unconfined)
            assertFailsWith<IllegalStateException> { scp.identityCreateInMemory() }
            assertFailsWith<IllegalStateException> { scp.shutdown(bridge(Dispatchers.Unconfined), 1.seconds) }
            assertEquals(false, scp.isShutdown)
            scp.shutdown(bridge(), 1.seconds)
        }
    }
}
