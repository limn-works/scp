// UcanCaveatsFfiTest.kt — Real-FFI test of the invocation caveats SCP.ucanMint
// and SCP.ucanDelegate sign into a token's `nb` (spec 07 §7.3.8,
// "Caller-supplied caveats at mint"; SCP-OUT-023).
//
// Requires the compiled UniFFI cdylib. A cdylib that is absent or fails to load
// throws `UnsatisfiedLinkError` from the first native call and fails the test.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextHandle
import uniffi.scp.ContextMode
import uniffi.scp.GovernancePolicy
import uniffi.scp.InvocationCaveats
import uniffi.scp.MemoryScope
import uniffi.scp.OutletKind
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.RateWindow
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

class UcanCaveatsFfiTest {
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

    private suspend fun outletContext(): Pair<ContextHandle, String> {
        val admin = scp.identityCreateInMemory()
        val handle =
            scp.contextCreate(
                admin,
                TypedContextParams(
                    mode = ContextMode.ENCRYPTED,
                    ceiling = listOf("messages:write", "outlet_call:*"),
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
        return handle to scp.identityCreateInMemory().did()
    }

    /** The `nb` object of the token's signed JWT payload. */
    private fun signedNb(encoded: String): JsonObject {
        val payload = String(Base64.getUrlDecoder().decode(encoded.split('.')[1]))
        return Json
            .parseToJsonElement(payload)
            .jsonObject
            .getValue("nb")
            .jsonObject
    }

    @Test
    fun `ucanMint signs the caveats into nb unchanged`() {
        runBlocking {
            val (handle, holder) = outletContext()
            val token =
                scp.ucanMint(
                    handle,
                    holder,
                    listOf("outlet_call:*"),
                    null,
                    InvocationCaveats(
                        amountMaxPerCall = 100uL,
                        amountMaxCumulative = ULong.MAX_VALUE,
                        hoursOfDay = 0x00FF_FFFFu,
                        daysOfWeek = 0x7Fu,
                        maxCalls = 50uL,
                        rateWindow = RateWindow(max = 10u, windowSecs = 60u),
                        allowedTargetDids = listOf(holder),
                        originKind = OutletKind.ACTION,
                    ),
                )
            val nb = signedNb(token.encoded())
            assertEquals(JsonPrimitive("100"), nb["amountMaxPerCall"])
            assertEquals(JsonPrimitive(ULong.MAX_VALUE.toString()), nb["amountMaxCumulative"])
            assertEquals(JsonPrimitive(0x00FF_FFFF), nb["hoursOfDay"])
            assertEquals(JsonPrimitive(0x7F), nb["daysOfWeek"])
            assertEquals(JsonPrimitive(50), nb["maxCalls"])
            assertEquals(
                Json.parseToJsonElement("""{"max":10,"windowSecs":60}"""),
                nb["rateWindow"],
            )
            assertEquals(Json.parseToJsonElement("""["$holder"]"""), nb["allowedTargetDids"])
            assertEquals(JsonPrimitive("Action"), nb["originKind"])
            assertEquals(8, nb.size)
        }
    }

    @Test
    fun `ucanDelegate narrows the parent caveats by the overlay`() {
        runBlocking {
            val (handle, holder) = outletContext()
            val parent =
                scp.ucanMint(handle, holder, listOf("outlet_call:*"), null, InvocationCaveats(maxCalls = 10uL))
            val delegatee = "did:dht:z6MkKotlinCaveatDelegatee"
            val child =
                scp.ucanDelegate(
                    handle,
                    holder,
                    delegatee,
                    parent.encoded(),
                    parent.capabilities(),
                    InvocationCaveats(maxCalls = 4uL),
                )
            assertEquals(JsonPrimitive(4), signedNb(child.encoded())["maxCalls"])

            assertFailsWith<ScpException.Permission> {
                scp.ucanDelegate(
                    handle,
                    holder,
                    delegatee,
                    parent.encoded(),
                    parent.capabilities(),
                    InvocationCaveats(maxCalls = 11uL),
                )
            }
        }
    }

    @Test
    fun `ucanMint refuses caveats it cannot sign unchanged`() {
        runBlocking {
            val (handle, holder) = outletContext()
            val mask =
                assertFailsWith<ScpException.Permission> {
                    scp.ucanMint(handle, holder, listOf("outlet_call:*"), null, InvocationCaveats(daysOfWeek = 0x80u))
                }
            assertEquals("SCP-OUTLET-6114", mask.code)
            val nonOutlet =
                assertFailsWith<ScpException.Permission> {
                    scp.ucanMint(handle, holder, listOf("messages:write"), null, InvocationCaveats(maxCalls = 1uL))
                }
            assertEquals("SCP-PERM-3001", nonOutlet.code)
        }
    }

    // daysOfWeek is a UInt, so a bit above the seven weekday bits reaches the
    // bridge, and the mask check refuses it with SCP-OUTLET-6114 instead of
    // the integer conversion truncating it.
    @Test
    fun `ucanMint refuses a daysOfWeek bit above the week`() {
        runBlocking {
            val (handle, holder) = outletContext()
            val mask =
                assertFailsWith<ScpException.Permission> {
                    scp.ucanMint(handle, holder, listOf("outlet_call:*"), null, InvocationCaveats(daysOfWeek = 0x0100u))
                }
            assertEquals("SCP-OUTLET-6114", mask.code)
        }
    }
}
