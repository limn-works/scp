// GovernanceProposeChildFfiTest.kt — Real-FFI test of a child context proposed
// through the bridge's child record (spec 05 §5.13.3), whose `params` the bridge
// lowers as it lowers `contextCreate`'s, and of the opaque `ChildParams` the
// response carries (`.docs/standards/sdk-common.md` §Child context proposals).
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
import uniffi.scp.ChildContextOperator
import uniffi.scp.ChildContextProposal
import uniffi.scp.ContextHandle
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.Identity
import uniffi.scp.MemoryScope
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

    /** The child's creator, single admin and one operator, an `scp:` identifier. */
    private val childAdmin = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"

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
        operatorThreshold: UInt = 1u,
    ): ChildContextProposal =
        ChildContextProposal(
            params = params(ceiling),
            creator = childAdmin,
            operatorThreshold = operatorThreshold,
            operators = listOf(ChildContextOperator(operator = childAdmin, role = "admin")),
            leafOperator = childAdmin,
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
     * [ChildParams] and `match_hash`; a second parent re-proposes those bytes
     * and gets the same `match_hash`. No printed form of the response carries
     * the bytes.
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
            assertNull(body["child_params"])
            assertEquals(64, proposed.matchHash.length)
            // The second parent's proposer starts from the serialized form the
            // first parent's proposer sent, and rebuilds the ChildParams from it.
            val sent = proposed.childParams.toHex()
            for (printed in listOf(proposed.toString(), proposed.childParams.toString(), proposed.response)) {
                assertFalse(printed.contains(sent))
            }

            val coProposed = scp.governanceCoProposeChild(second, admin.did(), ChildParams.fromHex(sent))
            assertEquals(proposed.matchHash, coProposed.matchHash)
            assertEquals(proposed.childParams, coProposed.childParams)
            for (malformed in listOf(sent.uppercase(), sent + "0", "", "not hex")) {
                assertEquals("SCP-CTX-2040", refusalCode { ChildParams.fromHex(malformed) })
            }
        }
    }

    /**
     * A parent refuses a child whose parents omit it (`SCP-CTX-2047`), one
     * whose ceiling its own does not cover (`SCP-CTX-2029`), and a threshold
     * of 0 (`SCP-CTX-2048`). The bridge's co-propose refuses text that is not
     * hexadecimal (`SCP-CTX-2040`) and bytes that fail §5.9.1 check 3
     * (`SCP-CTX-2048`), and the generic propose refuses a `CreateChildContext`
     * in any form (`SCP-CTX-2040`).
     */
    @Test
    fun `each refusal carries its code`() {
        runBlocking {
            val admin = scp.identityCreateInMemory()
            val context = parent(admin)
            val contextId = context.contextId()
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
                        child(listOf(contextId), listOf("messages:read", "outlet:register")),
                    )
                },
            )
            assertEquals(
                "SCP-CTX-2048",
                refusalCode {
                    scp.governanceProposeChild(context, did, child(listOf(contextId), operatorThreshold = 0u))
                },
            )
            assertEquals(
                "SCP-CTX-2040",
                refusalCode { scp.callNative { it.governanceCoProposeChild(context, did, "not hex") } },
            )
            assertEquals(
                "SCP-CTX-2048",
                refusalCode { scp.callNative { it.governanceCoProposeChild(context, did, "00") } },
            )

            val proposed = scp.governanceProposeChild(context, did, child(listOf(contextId)))
            for (action in listOf(
                """{"CreateChildContext":{"child_params":"${proposed.childParams.toHex()}"}}""",
                """{"CreateChildContext":{"match_hash":"${"00".repeat(32)}"}}""",
            )) {
                assertEquals("SCP-CTX-2040", refusalCode { scp.governancePropose(context, did, action) })
            }
        }
    }
}
