// EventLogStreamFfiTest.kt — Real-FFI test of the cold event-log flow (SCP-116 criterion 1).
//
// Requires the compiled UniFFI cdylib. A cdylib that is absent or fails to load
// throws `UnsatisfiedLinkError` from the first native call and fails the test.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextHandle
import uniffi.scp.ContextMode
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import works.limn.scp.stream.ColdStreamFactory
import works.limn.scp.stream.EventLogStreamFilter
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class EventLogStreamFfiTest {
    private lateinit var scp: SCP

    @BeforeEach
    fun setUp() {
        scp = SCP(StorageConfig.InMemory)
    }

    @AfterEach
    fun tearDown() {
        if (!this::scp.isInitialized) return
        val bridge =
            CoroutineBridge(
                nativeBindings = ConformanceStubBindings(),
                ioDispatcher = Dispatchers.IO,
                cpuDispatcher = Dispatchers.Default,
            )
        runBlocking { scp.shutdown(bridge, 1.seconds) }
    }

    private suspend fun createdContext(): ContextHandle =
        scp.contextCreate(
            scp.identityCreateInMemory(),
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

    @Test
    fun `the paged flow returns the whole log one event per query and then ends`() {
        runBlocking {
            val handle = createdContext()
            val unpaged = scp.eventLogQuery(handle, null)
            assertTrue(unpaged.isNotEmpty(), "a created context logs ContextCreated")

            // A bridge that ignored after_sequence or limit would answer the second page with
            // the first page's events, so the flow would stop short of the whole log.
            val paged = ColdStreamFactory(scp).eventLog(handle, pageSize = 1).toList()

            assertEquals(unpaged, paged)
        }
    }

    @Test
    fun `the event type filter reaches the bridge on every page`() {
        runBlocking {
            val handle = createdContext()
            val unpaged = scp.eventLogQuery(handle, null)
            val created = unpaged.filter { it.eventType == "ContextCreated" }
            assertEquals(1, created.size, "one ContextCreated event in $unpaged")

            val paged =
                ColdStreamFactory(scp)
                    .eventLog(handle, EventLogStreamFilter(eventType = "ContextCreated"), pageSize = 1)
                    .toList()

            assertEquals(created, paged)
        }
    }
}
