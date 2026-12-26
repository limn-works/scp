// ContextSubscribeFfiTest.kt — Real-FFI test of the refusal contextSubscribe
// returns while the bridge has no path that delivers messages.
//
// Requires the compiled UniFFI cdylib. A cdylib that is absent or fails to load
// throws `UnsatisfiedLinkError` from the first native call and fails the test.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.Message
import uniffi.scp.MessageListener
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

class ContextSubscribeFfiTest {
    private lateinit var scp: SCP

    private fun bridge(): CoroutineBridge =
        CoroutineBridge(
            nativeBindings = ConformanceStubBindings(),
            ioDispatcher = Dispatchers.IO,
            cpuDispatcher = Dispatchers.Default,
        )

    @BeforeEach
    fun setUp() {
        scp = SCP(StorageConfig.InMemory)
    }

    @AfterEach
    fun tearDown() {
        if (!this::scp.isInitialized) return
        runBlocking { scp.shutdown(bridge(), 1.seconds) }
    }

    /** Records the name of each callback the bridge makes. */
    private class RecordingListener : MessageListener {
        val calls = CopyOnWriteArrayList<String>()

        override fun onMessage(message: Message) {
            calls.add("onMessage")
        }

        override fun onError(error: ScpException) {
            calls.add("onError")
        }

        override fun onComplete() {
            calls.add("onComplete")
        }
    }

    @Test
    fun `contextSubscribe on an active context throws SCP-CTX-2147 and never calls the listener`() {
        runBlocking {
            val creator = scp.identityCreateInMemory()
            val handle =
                scp.contextCreate(
                    creator,
                    TypedContextParams(
                        mode = ContextMode.ENCRYPTED,
                        ceiling = listOf("messages:read"),
                        ceilingPolicy = CeilingPolicy.IMMUTABLE,
                        governance = GovernancePolicy.SingleAdmin,
                        epochRetention = 8u,
                        outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
                        memoryScope = MemoryScope.EPHEMERAL,
                        ttlSeconds = 3600uL,
                        promotable = false,
                        consequenceRules = null,
                        allowAutomaticAccessRevocation = false,
                        capabilityRequirements = emptyList(),
                    ),
                )
            val listener = RecordingListener()

            val refusal =
                assertFailsWith<ScpException.Context> { scp.contextSubscribe(handle, listener) }

            assertEquals("SCP-CTX-2147", refusal.code)
            assertEquals(emptyList<String>(), listener.calls.toList())
        }
    }
}
