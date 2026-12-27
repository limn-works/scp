// GovernanceProposeChildFfiTest.kt — Real-FFI test of a child context proposed
// through the SDK's typed child record (spec 05 §5.13.3), and of the parameter
// form the SDK writes for it (`.docs/standards/sdk-common.md` §Child context
// proposals).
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
import uniffi.scp.ContextHandle
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.Identity
import uniffi.scp.MemoryScope
import uniffi.scp.OutletField
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds

class GovernanceProposeChildFfiTest {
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

    private fun params(ceiling: List<String>): ContextParams =
        ContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling = ceiling,
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
            memoryScope = MemoryScope.EPHEMERAL,
            ttlSeconds = 0uL,
            promotable = false,
            minProtocolVersion = 0.toUShort(),
            maxChainDepth = null,
            maxNestingDepth = null,
            sessionCap = null,
            economicPolicy = null,
            consequenceRulesJson = null,
            allowAutomaticAccessRevocation = false,
            capabilityRequirementsJson = null,
            pseudonymRotation = null,
        )

    private fun child(
        parents: List<String>,
        ceiling: List<String> = listOf("messages:read"),
    ): ChildContextProposal =
        ChildContextProposal(
            params = params(ceiling),
            creator = CHILD_ADMIN,
            operatorThreshold = 1u,
            operators = listOf(ChildOperator(operator = CHILD_ADMIN, role = "admin")),
            leafOperator = CHILD_ADMIN,
            parents = parents,
        )

    private suspend fun parent(admin: Identity): ContextHandle =
        scp.contextCreate(
            admin,
            params(listOf("messages:read", "governance:propose", "context:child:create")),
        )

    /** The code [block] throws, from any [ScpException] case that carries one. */
    private suspend fun refusalCode(block: suspend () -> Unit): String? =
        try {
            block()
            null
        } catch (e: ScpException.Context) {
            e.code
        } catch (e: ScpException.Validation) {
            e.code
        }

    /**
     * A one-admin parent executes the child at proposal and returns its
     * `child_params` and `match_hash`; a second parent re-proposes those
     * bytes and gets the same `match_hash`.
     */
    @Test
    fun `a child proposed through the record executes and a co-parent matches it`() {
        runBlocking {
            val admin = scp.identityCreateInMemory()
            val first = parent(admin)
            val second = parent(admin)

            val proposed =
                scp.governanceProposeChild(
                    first,
                    admin.did(),
                    child(listOf(first.contextId(), second.contextId())),
                )
            val body = Json.parseToJsonElement(proposed.response).jsonObject
            assertEquals("ChildContextCreated", body["execution_result"]?.jsonPrimitive?.content)
            assertEquals(64, proposed.matchHash.length)
            assertFalse(proposed.toString().contains(proposed.childParams))

            val coProposed = scp.governanceCoProposeChild(second, admin.did(), proposed.childParams)
            assertEquals(proposed.matchHash, coProposed.matchHash)
            assertEquals(proposed.childParams, coProposed.childParams)
        }
    }

    /**
     * A parent refuses a child whose parents omit it (`SCP-CTX-2047`) and one
     * whose ceiling its own does not cover (`SCP-CTX-2029`); the co-parent
     * form refuses bytes that are not hexadecimal (`SCP-CTX-2040`) or that
     * fail §5.9.1 check 3 (`SCP-CTX-2048`).
     */
    @Test
    fun `each refusal carries its code`() {
        runBlocking {
            val admin = scp.identityCreateInMemory()
            val context = parent(admin)
            val did = admin.did()

            assertEquals(
                "SCP-CTX-2047",
                refusalCode { scp.governanceProposeChild(context, did, child(listOf("0".repeat(64)))) },
            )
            assertEquals(
                "SCP-CTX-2029",
                refusalCode {
                    scp.governanceProposeChild(
                        context,
                        did,
                        child(listOf(context.contextId()), listOf("messages:read", "outlet:register")),
                    )
                },
            )
            assertEquals("SCP-CTX-2040", refusalCode { scp.governanceCoProposeChild(context, did, "not hex") })
            assertEquals("SCP-CTX-2048", refusalCode { scp.governanceCoProposeChild(context, did, "00") })
        }
    }

    /**
     * The parameter form names `params` as the TypeScript `ContextParams`
     * does, draws no key, and writes each outlet field under its Rust variant
     * name.
     */
    @Test
    fun `the parameter form names every member as the bridge reads it`() {
        val form = encodeChildProposal(child(listOf("ab")))
        assertFalse(form.contains("context_metadata_key"))
        val input = Json.parseToJsonElement(form).jsonObject.getValue("CreateChildContext").jsonObject
        assertEquals(
            setOf("params", "creator", "operator_threshold", "operators", "leaf_operator", "parents"),
            input.keys,
        )
        val wire = input.getValue("params").jsonObject
        assertEquals("8", wire["epochRetention"]?.jsonPrimitive?.content)
        assertEquals("no_promotion", wire["promotionPolicy"]?.jsonPrimitive?.content)
        assertNull(wire["ttlSeconds"])
        assertEquals("single_admin", wire.getValue("governance").jsonObject["model"]?.jsonPrimitive?.content)
        assertEquals(
            listOf(
                "Kind",
                "ReadsContext",
                "DeclaredCapabilities",
                "Name",
                "Description",
                "Operator",
                "Schema",
                "Implementation",
                "TestVectors",
                "Cost",
                "Catalog",
            ),
            OutletField.entries.map(::outletFieldName),
        )
    }

    private companion object {
        /** The child's creator, single admin and one operator, an `scp:` identifier. */
        const val CHILD_ADMIN = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"
    }
}
