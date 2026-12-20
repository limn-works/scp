// GovernanceExtendTtlFfiTest.kt — Real-FFI test of a TTL extension through the
// SDK's governancePropose wrapper (spec 05 §5.10.1).
//
// Requires the compiled UniFFI cdylib. A cdylib that is absent or fails to load
// throws `UnsatisfiedLinkError` from the first native call and fails the test.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.GovernanceModel
import uniffi.scp.MemoryScope
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class GovernanceExtendTtlFfiTest {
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

    /**
     * The only member's proposal carries every member's approval, so the
     * `ExtendTtl` executes in the same call and lands one `TtlExtended` leaf.
     * The SDK reads no deadline (the event log projects no `TtlExtended`
     * payload field), so the test asserts the outcome, the leaf's presence,
     * its actor and its timestamp.
     */
    @Test
    fun `an ExtendTtl in a one-member context executes at proposal`() {
        runBlocking {
            val admin = scp.identityCreateInMemory()
            val beforeSecs = System.currentTimeMillis() / 1000
            val handle =
                scp.contextCreate(
                    admin,
                    TypedContextParams(
                        mode = ContextMode.ENCRYPTED,
                        ceiling = listOf("messages:read", "governance:propose"),
                        ceilingPolicy = CeilingPolicy.IMMUTABLE,
                        governance = GovernanceModel.SINGLE_ADMIN,
                        memoryScope = MemoryScope.EPHEMERAL,
                        ttlSeconds = 3600uL,
                        promotable = false,
                        consequenceRules = null,
                        consequenceConfig = null,
                        capabilityRequirements = emptyList(),
                    ),
                )

            val response =
                Json
                    .parseToJsonElement(
                        scp.governancePropose(handle, admin.did(), """{"ExtendTtl":{"additional_secs":1800}}"""),
                    ).jsonObject
            val afterSecs = System.currentTimeMillis() / 1000

            assertEquals("Approved", response["status"]?.jsonPrimitive?.content)
            assertEquals("TtlExtended", response["execution_result"]?.jsonPrimitive?.content)
            val extended = scp.eventLogQuery(handle, null).filter { it.eventType == "TtlExtended" }
            assertEquals(1, extended.size)
            assertEquals(admin.did(), extended[0].actorDid)
            assertTrue(extended[0].timestamp.toLong() in beforeSecs..afterSecs)
        }
    }
}
