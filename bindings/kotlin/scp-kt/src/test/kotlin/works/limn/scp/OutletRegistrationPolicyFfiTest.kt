// OutletRegistrationPolicyFfiTest.kt — Real-FFI tests of the two create
// members no default fills: the outlet registration policy (spec 05 §5.4) and
// `epochRetention` (§5.16.2 item 11).
//
// The policy is a required field of the UniFFI `ContextParams` record, so a
// create call that omits it does not compile. These tests check what the
// compiler cannot: the bridge refuses a malformed policy and a zero retention
// with SCP-VALID-7000, and the Kotlin record for the shared fixture
// (`crates/scp-ffi/common/tests/fixtures/outlet_registration_policy.json`)
// passes the policy's own decoder.
//
// Provenance: RCTX-003 criterion 7, spec 05 §5.4 and §5.16.2.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletApproval
import uniffi.scp.OutletChange
import uniffi.scp.OutletField
import uniffi.scp.OutletKind
import uniffi.scp.OutletPriceFloor
import uniffi.scp.OutletReadArea
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.OutletRegistrationRule
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

/** The repository root: Gradle runs this module's tests in `bindings/kotlin/scp-kt`, three levels below it. */
private val repositoryRoot = File(System.getProperty("user.dir")).parentFile.parentFile.parentFile

/** The shared outlet registration policy fixture, relative to the repository root. */
private const val OUTLET_POLICY_FIXTURE = "crates/scp-ffi/common/tests/fixtures/outlet_registration_policy.json"

class OutletRegistrationPolicyFfiTest {
    companion object {
        private var nativeAvailable = false
        private var skipReason = ""

        private const val INVALID_PARAMS_CODE = "SCP-VALID-7000"

        @JvmStatic
        @BeforeAll
        fun probeNativeLibrary() {
            try {
                Class.forName("uniffi.scp.ScpKt")
                Class.forName("uniffi.scp.Scp\$Companion")
                nativeAvailable = true
            } catch (e: ClassNotFoundException) {
                skipReason = "UniFFI bindings not available: ${e.message}"
            } catch (e: UnsatisfiedLinkError) {
                skipReason = "Native library link error: ${e.message}"
            } catch (e: ExceptionInInitializerError) {
                skipReason = "Native library init error: ${e.cause?.message ?: e.message}"
            } catch (e: NoClassDefFoundError) {
                skipReason = "Native library class not found: ${e.message}"
            }
        }

        private val READ_AREA_BITS =
            mapOf(
                OutletReadArea.MESSAGES to 0x01,
                OutletReadArea.EVENT_LOG to 0x02,
                OutletReadArea.MEMBERSHIP to 0x04,
                OutletReadArea.OUTLET_REGISTRY to 0x08,
            )

        /** The fixture's two rules, written as the Kotlin record. */
        private val FIXTURE_POLICY =
            OutletRegistrationPolicy(
                rules =
                    listOf(
                        OutletRegistrationRule(
                            changes = listOf(OutletChange.REMOVE, OutletChange.UPDATE),
                            updatedFields = listOf(OutletField.COST, OutletField.OPERATOR),
                            kinds = emptyList(),
                            readsAny = emptyList(),
                            capabilitiesAny = listOf("messages:read"),
                            priceAbove = null,
                            payeeDiffers = false,
                            dynamicPrice = true,
                            operatorNotIn =
                                listOf(
                                    "scp:" + "a".repeat(52),
                                    "scp:" + "b".repeat(51) + "a",
                                ),
                            requires = OutletApproval.Role(roles = listOf("admin", "moderator")),
                        ),
                        OutletRegistrationRule(
                            changes = listOf(OutletChange.ADD),
                            updatedFields = emptyList(),
                            kinds = listOf(OutletKind.ACTION, OutletKind.QUERY),
                            readsAny = listOf(OutletReadArea.MESSAGES, OutletReadArea.MEMBERSHIP),
                            capabilitiesAny = emptyList(),
                            priceAbove = OutletPriceFloor(currency = "USD", amount = 1000uL),
                            payeeDiffers = true,
                            dynamicPrice = false,
                            operatorNotIn = null,
                            requires = OutletApproval.Vote,
                        ),
                    ),
            )

        private fun params(
            policy: OutletRegistrationPolicy,
            epochRetention: UInt = 8u,
        ): ContextParams =
            ContextParams(
                mode = ContextMode.ENCRYPTED,
                ceiling = listOf("messages:read"),
                ceilingPolicy = CeilingPolicy.IMMUTABLE,
                governance = GovernancePolicy.SingleAdmin,
                epochRetention = epochRetention,
                outletRegistrationPolicy = policy,
                memoryScope = MemoryScope.EPHEMERAL,
                ttlSeconds = 3600uL,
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

        /** Decodes one wire-form rule of the fixture into the Kotlin record. */
        private fun ruleFromWire(rule: JsonObject): OutletRegistrationRule {
            fun strings(key: String) = rule.getValue(key).jsonArray.map { it.jsonPrimitive.content }
            val requires = rule.getValue("requires")
            val floor = rule.getValue("price_above")
            val operators = rule.getValue("operator_not_in")
            val bits = rule.getValue("reads_any").jsonPrimitive.int
            return OutletRegistrationRule(
                changes = strings("changes").map { OutletChange.valueOf(it.uppercase()) },
                updatedFields =
                    strings("updated_fields").map { name ->
                        OutletField.entries.single { it.name.replace("_", "") == name.uppercase() }
                    },
                kinds = strings("kinds").map { OutletKind.valueOf(it.uppercase()) },
                readsAny = READ_AREA_BITS.filterValues { bits and it != 0 }.keys.toList(),
                capabilitiesAny = strings("capabilities_any"),
                priceAbove =
                    if (floor is JsonNull) {
                        null
                    } else {
                        OutletPriceFloor(
                            currency =
                                floor.jsonObject
                                    .getValue("currency")
                                    .jsonPrimitive.content,
                            amount =
                                floor.jsonObject
                                    .getValue("amount")
                                    .jsonPrimitive.content
                                    .toULong(),
                        )
                    },
                payeeDiffers = rule.getValue("payee_differs").jsonPrimitive.boolean,
                dynamicPrice = rule.getValue("dynamic_price").jsonPrimitive.boolean,
                operatorNotIn = if (operators is JsonNull) null else strings("operator_not_in"),
                requires =
                    if (requires is JsonObject) {
                        val roles = requires.getValue("Role").jsonArray
                        OutletApproval.Role(roles = roles.map { it.jsonPrimitive.content })
                    } else {
                        OutletApproval.Vote
                    },
            )
        }

        private fun fixtureFile(): File =
            repositoryRoot.resolve(OUTLET_POLICY_FIXTURE).also { file ->
                check(file.isFile) { "outlet_registration_policy.json is missing at ${file.path}" }
            }
    }

    private fun bridge(): CoroutineBridge =
        CoroutineBridge(
            nativeBindings = ConformanceStubBindings(),
            ioDispatcher = Dispatchers.IO,
            cpuDispatcher = Dispatchers.Default,
        )

    /**
     * RCTX-003 criterion 7. Omitting the policy is a compile error; a policy
     * whose rule repeats an entry and a retention of `0u` are refused with
     * SCP-VALID-7000, and the empty policy creates.
     */
    @Test
    fun createContextRequiresOutletRegistrationPolicy() {
        assumeTrue(nativeAvailable, skipReason)
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                val admin = scp.identityCreateInMemory()
                val repeated =
                    OutletRegistrationPolicy(
                        rules =
                            listOf(
                                FIXTURE_POLICY.rules[1].copy(changes = listOf(OutletChange.ADD, OutletChange.ADD)),
                            ),
                    )
                val refused =
                    mapOf(
                        "repeated change" to params(repeated),
                        "zero retention" to params(OutletRegistrationPolicy(rules = emptyList()), 0u),
                    )
                for ((case, candidate) in refused) {
                    val error = assertFailsWith<ScpException.Validation>(case) { scp.contextCreate(admin, candidate) }
                    assertEquals(INVALID_PARAMS_CODE, error.code, case)
                }
                scp.contextCreate(admin, params(OutletRegistrationPolicy(rules = emptyList())))
            } finally {
                scp.shutdown(bridge(), 1.seconds)
            }
        }
    }

    /**
     * The shared fixture, decoded into the Kotlin record, equals the record
     * written by hand, and the bridge creates a context from it through the
     * policy's own decoder.
     */
    @Test
    fun outletRegistrationPolicyRoundTripsTheSharedFixture() {
        assumeTrue(nativeAvailable, skipReason)
        val wire = Json.parseToJsonElement(fixtureFile().readText()).jsonObject
        assertEquals(setOf("rules"), wire.keys)
        val decoded =
            OutletRegistrationPolicy(rules = (wire.getValue("rules") as JsonArray).map { ruleFromWire(it.jsonObject) })
        assertEquals(FIXTURE_POLICY, decoded)
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                val admin = scp.identityCreateInMemory()
                scp.contextCreate(admin, params(decoded))
            } finally {
                scp.shutdown(bridge(), 1.seconds)
            }
        }
    }
}
