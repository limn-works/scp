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
        ContextNodeList(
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

    private fun params(nodeList: ContextNodeList?): TypedContextParams =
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

    /**
     * The typed params encode `nodeList` to the JSON object of `entries` and
     * `bootstrap`, and leave `nodeListJson` `null` when the caller passes none.
     */
    @Test
    fun `the typed params encode the node list into the record`() {
        val json = params(list).toContextParams().nodeListJson
        assertEquals(
            "{\"bootstrap\":[\"ws://8.8.8.1/scp/v1\"],\"entries\":[\"wss://node00.example.com/scp/v1\"," +
                "\"wss://node01.example.com/scp/v1\",\"wss://node02.example.com/scp/v1\"]}",
            json,
        )
        assertNull(params(null).toContextParams().nodeListJson)
    }

    /**
     * A quote, a backslash, a control character and every surrogate code unit
     * are escaped, so a lone surrogate crosses the bridge as `\ud800`.
     */
    @Test
    fun `the encoding escapes surrogates and control characters`() {
        val odd = ContextNodeList(entries = listOf("a\"b\\c\u0001\ud800"), bootstrap = emptyList())
        assertEquals("{\"bootstrap\":[],\"entries\":[\"a\\\"b\\\\c\\u0001\\ud800\"]}", odd.jsonText())
    }

    /**
     * `entries` and `bootstrap` bind only by name: every parameter after the
     * `vararg` is named, and no caller can build a [NamedArgumentsOnly].
     */
    @Test
    fun `the two lists bind by name only`() {
        val swapped = ContextNodeList(bootstrap = list.bootstrap, entries = list.entries)
        assertEquals(list, swapped)
        assertEquals(list.hashCode(), swapped.hashCode())
        assertEquals(0, NamedArgumentsOnly::class.java.constructors.size)
    }

    /** The read's JSON decodes into [ContextNodeLists]; other text throws `SCP-VALID-7000`. */
    @Test
    fun `the read decodes the bridge JSON`() {
        val read =
            ContextNodeLists.fromBridge(
                "{\"genesis\":{\"entries\":[\"a\"],\"bootstrap\":[\"b\"]}," +
                    "\"in_force\":null,\"params_hash\":\"00\"}",
            )
        val expected =
            ContextNodeLists(
                genesis = ContextNodeList(entries = listOf("a"), bootstrap = listOf("b")),
                inForce = null,
                paramsHash = "00",
            )
        assertEquals(expected, read)
        val malformed =
            listOf("{", "{}", "{\"params_hash\":\"00\",\"genesis\":{\"entries\":[1],\"bootstrap\":[]}}")
        for (text in malformed) {
            val error = assertFailsWith<ScpException.Validation> { ContextNodeLists.fromBridge(text) }
            assertEquals("SCP-VALID-7000", error.code)
        }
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
                ContextNodeList(entries = list.entries.take(2), bootstrap = list.bootstrap) to "SCP-VALID-7160",
                ContextNodeList(entries = list.entries, bootstrap = listOf("wss://boot.example.com/scp/v1")) to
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

    /** A URL holding a lone surrogate fails the create with `SCP-VALID-7000`. */
    @Test
    fun `a lone surrogate is refused with 7000`() {
        runBlocking {
            val creator = scp.identityCreateInMemory()
            val refused =
                ContextNodeList(
                    entries = list.entries.dropLast(1) + "${list.entries.last()}\ud800",
                    bootstrap = list.bootstrap,
                )
            val error = assertFailsWith<ScpException.Validation> { scp.contextCreate(creator, params(refused)) }
            assertEquals("SCP-VALID-7000", error.code)
        }
    }
}
