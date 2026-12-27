// ContextNodeListFfiTest.kt — Real-FFI test of the create params member
// `nodeList` and the read `contextNodeList`: spec 05 §5.12.3.5 (the genesis
// member), §5.13.3 (the governance-state field), spec 09 §9.6.3 "The record"
// (the rules a list meets), and `.docs/standards/sdk-common.md` §A node list
// in the create params.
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
import uniffi.scp.NodeList
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds

class ContextNodeListFfiTest {
    private lateinit var scp: SCP

    private val list =
        NodeList(
            entries =
                listOf(
                    "wss://node00.example.com/scp/v1",
                    "wss://node01.example.com/scp/v1",
                    "wss://node02.example.com/scp/v1",
                ),
            bootstrap = listOf("ws://8.8.8.1/scp/v1"),
        )

    private fun bridge(): CoroutineBridge =
        CoroutineBridge(
            nativeBindings = ConformanceStubBindings(),
            ioDispatcher = Dispatchers.IO,
            cpuDispatcher = Dispatchers.Default,
        )

    private fun params(nodeList: NodeList?): TypedContextParams =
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
            nodeList = nodeList,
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

    /** The typed params carry `nodeList` into the UniFFI record as written. */
    @Test
    fun `the typed params carry the node list into the record`() {
        assertEquals(list, params(list).toContextParams().nodeList)
        assertNull(params(null).toContextParams().nodeList)
    }

    /**
     * A create with a list founds a context whose genesis member and
     * governance-state field hold it; a create with none holds `null` in both.
     */
    @Test
    fun `a supplied node list is committed and read back`() {
        runBlocking {
            val creator = scp.identityCreateInMemory()
            val read = scp.contextNodeList(scp.contextCreate(creator, params(list)))
            assertEquals(list, read.genesis)
            assertEquals(list, read.inForce)
            assertEquals(true, Regex("^[0-9a-f]{64}$").matches(read.paramsHash), read.paramsHash)

            val none = scp.contextNodeList(scp.contextCreate(creator, params(null)))
            assertNull(none.genesis)
            assertNull(none.inForce)
        }
    }

    /** A list that breaks a rule fails the create with the rule's code. */
    @Test
    fun `a list that breaks a rule is refused with its code`() {
        runBlocking {
            val creator = scp.identityCreateInMemory()
            for ((refused, code) in listOf(
                NodeList(entries = list.entries.take(2), bootstrap = list.bootstrap) to "SCP-VALID-7160",
                NodeList(entries = list.entries, bootstrap = listOf("wss://boot.example.com/scp/v1")) to
                    "SCP-VALID-7165",
            )) {
                val error =
                    assertFailsWith<ScpException.Validation>(code) {
                        scp.contextCreate(creator, params(refused))
                    }
                assertEquals(code, error.code)
            }
        }
    }
}
