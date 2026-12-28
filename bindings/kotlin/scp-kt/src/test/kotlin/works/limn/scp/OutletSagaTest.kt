// OutletSagaTest.kt — SDK-wrapper tests for the §6.2.4 cross-context
// outlet-invocation saga (ADR-049 §3a, PR-6c slice 4/4).
//
// The Kotlin SDK surfaces the generated UniFFI types directly: the saga
// terminal is the generated `SagaResult` (faithful nullable), and the
// non-committed terminals are the generated `ScpException.Saga*` cases.
// Unlike the Python/TS SDKs (which wrap untyped bridge errors into dedicated
// SDK classes), there is no re-mapping layer here — the namespace verb
// `OutletNamespace.invokeCrossContextSaga` forwards to the UniFFI saga and the
// typed error propagates. The verb carries NO client-side guards: input is
// already a `String`, and the u64/u8 numeric bounds are enforced by
// `ULong`/`UByte`, so all validation lives in the Rust core.
//
// This suite exercises:
//   - the public type surface (SagaResult faithful pass-through incl. null;
//     the three typed ScpException.Saga* cases carrying their fields),
//   - the internal `OutletBridge.invokeCrossContextSaga` forwarder
//     (argument forwarding + BridgeException propagation), and
//   - the namespace verb against the real UniFFI bridge, including a target
//     context the SCP instance does not hold.
//
// Provenance: PR-6c slice 4/4. §6.2.4 / ADR-049 §3a. ADR-026/ADR-028.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletKind
import uniffi.scp.OutletMessageTemplate
import uniffi.scp.OutletReadArea
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.SagaResult
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.BridgeException
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalCoroutinesApi::class)
class OutletSagaTest {
    companion object {
        /** 32 hex chars = 16 bytes — a well-formed §6.2.4 asserted-nonce input. */
        private const val NONCE_HEX = "abababababababababababababababab"
    }

    private lateinit var stubBindings: ConformanceStubBindings
    private lateinit var bridge: CoroutineBridge
    private lateinit var testDispatcher: TestDispatcher

    @BeforeEach
    fun setUp() {
        stubBindings = ConformanceStubBindings()
        testDispatcher = StandardTestDispatcher()
        bridge =
            CoroutineBridge(
                nativeBindings = stubBindings,
                ioDispatcher = testDispatcher,
                cpuDispatcher = testDispatcher,
            )
    }

    // ── SagaResult: faithful nullable pass-through ────────────────────────

    /**
     * A committed terminal carries the supervisor-minted `sagaId` plus the
     * signed receipt and captured output bytes verbatim.
     */
    @Test
    fun `SagaResult carries receipt and output`() {
        val receipt = byteArrayOf(0x01, 0x02, 0x03)
        val output = byteArrayOf(0x04, 0x05)
        val result = SagaResult(sagaId = "saga-1", receipt = receipt, output = output)

        assertEquals("saga-1", result.sagaId)
        assertContentEquals(receipt, result.receipt)
        assertContentEquals(output, result.output)
    }

    /**
     * `receipt` and `output` are surfaced exactly as the bridge returns them —
     * `null` when absent, never synthesized.
     */
    @Test
    fun `SagaResult passes through null receipt and output`() {
        val result = SagaResult(sagaId = "saga-2", receipt = null, output = null)

        assertEquals("saga-2", result.sagaId)
        assertNull(result.receipt)
        assertNull(result.output)
    }

    // ── Typed terminals: ScpException.Saga* surfaced directly ─────────────

    /**
     * `SagaAborted` carries `msg`, `code`, and the rate-limit back-off hint
     * `retryAfterMs` — a concrete cooldown when one exists.
     */
    @Test
    fun `SagaAborted carries retryAfter`() {
        val error =
            ScpException.SagaAborted(
                msg = "[SCP-SAGA-13001] prepare rejected",
                code = "SCP-SAGA-13001",
                retryAfterMs = 1500uL,
            )

        assertEquals("[SCP-SAGA-13001] prepare rejected", error.msg)
        assertEquals("SCP-SAGA-13001", error.code)
        assertEquals(1500uL, error.retryAfterMs)
    }

    /**
     * `retryAfterMs` is `null` (never `0`) when no precise back-off instant
     * exists — `0` would read as "retry immediately" and re-trip the limit.
     */
    @Test
    fun `SagaAborted preserves null retryAfter`() {
        val error =
            ScpException.SagaAborted(
                msg = "[SCP-SAGA-13002] hard limit",
                code = "SCP-SAGA-13002",
                retryAfterMs = null,
            )

        assertNull(error.retryAfterMs)
    }

    /** `SagaNeedsRepair` carries the durable `sagaId` operator-repair handle. */
    @Test
    fun `SagaNeedsRepair carries sagaId`() {
        val error =
            ScpException.SagaNeedsRepair(
                msg = "[SCP-SAGA-13065] commit retries exhausted",
                code = "SCP-SAGA-13065",
                sagaId = "saga-repair-7",
            )

        assertEquals("[SCP-SAGA-13065] commit retries exhausted", error.msg)
        assertEquals("SCP-SAGA-13065", error.code)
        assertEquals("saga-repair-7", error.sagaId)
    }

    /** `SagaBusy` carries the contended context id that forced serialization. */
    @Test
    fun `SagaBusy carries contendedContext`() {
        val error =
            ScpException.SagaBusy(
                msg = "[SCP-SAGA-13066] participant set overlap",
                code = "SCP-SAGA-13066",
                contendedContext = "ctx-shared-42",
            )

        assertEquals("[SCP-SAGA-13066] participant set overlap", error.msg)
        assertEquals("SCP-SAGA-13066", error.code)
        assertEquals("ctx-shared-42", error.contendedContext)
    }

    // ── Internal OutletBridge.invokeCrossContextSaga forwarder ──────────────

    /**
     * The internal forwarder `OutletBridge.invokeCrossContextSaga` dispatches on IO
     * and forwards all nine arguments to the bridge verbatim, returning the
     * JSON result unchanged.
     */
    @Test
    fun `invokeCrossContextSaga forwards all arguments and returns result`() =
        runTest(testDispatcher) {
            stubBindings.outletInvokeCrossContextSagaResult = """{"saga_id":"saga-xyz"}"""
            val result =
                bridge.outlets.invokeCrossContextSaga(
                    sourceContextHandle = 1L,
                    targetContextId = "ctx-target",
                    callerDid = "did:key:zCaller",
                    outletRegistrationId = "reg-001",
                    inputJson = """{"city":"Berlin"}""",
                    assertedNonceHex = NONCE_HEX,
                    timestampMs = 1_700_000_000_000L,
                    chainDepth = 0,
                    ucanProofId = "proof-1",
                )

            assertEquals("""{"saga_id":"saga-xyz"}""", result)
            assertEquals(
                listOf(
                    "1",
                    "ctx-target",
                    "did:key:zCaller",
                    "reg-001",
                    """{"city":"Berlin"}""",
                    NONCE_HEX,
                    "1700000000000",
                    "0",
                    "proof-1",
                ),
                stubBindings.lastSagaArgs,
            )
        }

    /**
     * The optional `ucanProofId` is forwarded verbatim when absent: a `null`
     * proof reaches the bridge as `null` (recorded by the stub as the literal
     * `"null"` via `toString()`), never coerced to an empty or sentinel proof.
     * The other eight arguments still forward in order.
     */
    @Test
    fun `invokeCrossContextSaga forwards null ucanProofId`() =
        runTest(testDispatcher) {
            stubBindings.outletInvokeCrossContextSagaResult = """{"saga_id":"saga-xyz"}"""
            val result =
                bridge.outlets.invokeCrossContextSaga(
                    sourceContextHandle = 1L,
                    targetContextId = "ctx-target",
                    callerDid = "did:key:zCaller",
                    outletRegistrationId = "reg-001",
                    inputJson = """{"city":"Berlin"}""",
                    assertedNonceHex = NONCE_HEX,
                    timestampMs = 1_700_000_000_000L,
                    chainDepth = 0,
                    ucanProofId = null,
                )

            assertEquals("""{"saga_id":"saga-xyz"}""", result)
            assertEquals(
                listOf(
                    "1",
                    "ctx-target",
                    "did:key:zCaller",
                    "reg-001",
                    """{"city":"Berlin"}""",
                    NONCE_HEX,
                    "1700000000000",
                    "0",
                    "null",
                ),
                stubBindings.lastSagaArgs,
            )
        }

    /**
     * A configured bridge error propagates out of the internal forwarder as a
     * [BridgeException] carrying the typed `SCP-SAGA-13xxx` code.
     */
    @Test
    fun `invokeCrossContextSaga propagates configured BridgeException`() =
        runTest(testDispatcher) {
            stubBindings.outletInvokeCrossContextSagaError =
                BridgeException("participant set overlap", "SCP-SAGA-13066")
            try {
                bridge.outlets.invokeCrossContextSaga(
                    sourceContextHandle = 1L,
                    targetContextId = "ctx-target",
                    callerDid = "did:key:zCaller",
                    outletRegistrationId = "reg-001",
                    inputJson = "{}",
                    assertedNonceHex = NONCE_HEX,
                    timestampMs = 1_700_000_000_000L,
                    chainDepth = 0,
                )
                fail("expected BridgeException for a configured saga error")
            } catch (e: BridgeException) {
                assertEquals("SCP-SAGA-13066", e.code)
            }
        }

    // ── End-to-end argument forwarding through the real bridge ────────────

    /**
     * With an active source and target, the namespace verb forwards all
     * arguments into the real saga. Without bidirectional consent the supervisor reaches
     * a non-committed terminal, so the call surfaces a typed [ScpException] —
     * proving the nine arguments (source handle, target id, `callerDid`,
     * `outletRegistrationId`, `inputJson`, nonce, timestamp, depth, optional
     * proof) reach the real bridge.
     *
     * This is a bridge-linkage smoke test: it confirms the call reaches the
     * real bridge, but does not assert per-argument positional fidelity (a
     * same-typed swap would not be caught here — that assurance lives in the
     * Rust/integration tests, since asserting it at this wrapper unit layer
     * would require committed-saga bidirectional-consent setup).
     */
    @Test
    fun `invokeCrossContextSaga reaches the real saga and surfaces a typed ScpException`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                scp.configureLocalTransport(localDid = "did:key:z6MkKotlinSagaForwardTest")
                val identity = scp.identityCreateInMemory()
                val source = scp.contextCreate(identity = identity, params = makeParams())
                val target = scp.contextCreate(identity = identity, params = makeParams())
                // `outletRegister` throws `SCP-OUTLET-6036` until SCP-342 builds
                // the outlet Commit, so the saga names an outlet the target never
                // installed; the bridge still answers with a typed exception.
                val outletId = "outlet-weather"

                try {
                    val result =
                        scp.outlets(source, identity).invokeCrossContextSaga(
                            InvokeCrossContextSagaOptions(
                                target = target.id,
                                outletId = OutletId(outletId),
                                inputJson = """{"city":"Berlin","unit":"C"}""",
                                assertedNonceHex = NONCE_HEX,
                                timestampMs = System.currentTimeMillis().toULong(),
                                chainDepth = 0.toUByte(),
                            ),
                        )
                    // A committed terminal (unlikely without consent setup) is
                    // still a valid forwarding outcome: the bridge produced a
                    // SagaResult carrying a non-empty supervisor-minted sagaId.
                    assertTrue(
                        result.sagaId.isNotEmpty(),
                        "committed saga must carry a sagaId",
                    )
                } catch (e: ScpException) {
                    // Any typed ScpException (a Saga* terminal or a
                    // supervisor-side rejection) means the call reached the
                    // real bridge — the wrapper forwarded successfully.
                    assertTrue(
                        e.message!!.contains("code="),
                        "expected a typed ScpException carrying a code= detail",
                    )
                }
            } finally {
                val shutdownBridge =
                    CoroutineBridge(
                        nativeBindings = ConformanceStubBindings(),
                        ioDispatcher = Dispatchers.IO,
                        cpuDispatcher = Dispatchers.Default,
                    )
                scp.shutdown(shutdownBridge, 1.seconds)
            }
        }
    }

    /**
     * A target context id this SCP instance does not hold is refused by the
     * real bridge with `ScpException.Context` `SCP-OUTLET-6011`, the code
     * PyO3 raises for the same target. The id is well formed, so no
     * validation refusal can stand in for the lookup.
     */
    @Test
    fun `invokeCrossContextSaga refuses a target the instance does not hold with SCP-OUTLET-6011`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                scp.configureLocalTransport(localDid = "did:key:z6MkKotlinSagaUnheldTargetTest")
                val identity = scp.identityCreateInMemory()
                val source = scp.contextCreate(identity = identity, params = makeParams())
                val error =
                    assertFailsWith<ScpException.Context> {
                        scp.outlets(source, identity).invokeCrossContextSaga(
                            InvokeCrossContextSagaOptions(
                                target = ContextId("ab".repeat(32)),
                                outletId = OutletId("outlet-weather"),
                                inputJson = """{"city":"Berlin"}""",
                                assertedNonceHex = NONCE_HEX,
                                timestampMs = System.currentTimeMillis().toULong(),
                                chainDepth = 0.toUByte(),
                            ),
                        )
                    }
                assertEquals("SCP-OUTLET-6011", error.code)
            } finally {
                val shutdownBridge =
                    CoroutineBridge(
                        nativeBindings = ConformanceStubBindings(),
                        ioDispatcher = Dispatchers.IO,
                        cpuDispatcher = Dispatchers.Default,
                    )
                scp.shutdown(shutdownBridge, 1.seconds)
            }
        }
    }

    /**
     * The real bridge refuses a definition missing a signed term (spec section
     * 5.4.1) or naming an unknown read area with a validation code before its
     * `SCP-OUTLET-6036` refusal (SCP-342), so the refusal code shows the
     * generated record carried each term to the bridge.
     */
    @Test
    fun `outletRegister carries read areas, a capability and a two-entry catalog`() {
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                scp.configureLocalTransport(localDid = "did:key:z6MkKotlinOutletTermsTest")
                val identity = scp.identityCreateInMemory()
                val handle = scp.contextCreate(identity = identity, params = makeParams())
                val refusal =
                    runCatching {
                        scp.outletRegister(
                            handle = handle,
                            definition =
                                OutletDefinition(
                                    name = "summarizer",
                                    description = "Summarizes recent messages",
                                    kind = OutletKind.QUERY,
                                    readsContext = listOf(OutletReadArea.MESSAGES, OutletReadArea.MEMBERSHIP),
                                    declaredCapabilities = listOf("messages:read"),
                                    inputSchemaJson =
                                        """{"type":"object","properties":{"query":{"type":"string"},""" +
                                            """"limit":{"type":"integer"}}}""",
                                    outputSchemaJson =
                                        """{"type":"object","properties":{"summary":{"type":"string"}}}""",
                                    aggregateSchemaJson = null,
                                    operatorDid = identity.did(),
                                    testVectorsJson = null,
                                    implementationHash = ByteArray(32) { 0xCD.toByte() },
                                    cost = null,
                                    messageCatalog =
                                        listOf(
                                            OutletMessageTemplate(
                                                key = "summary.ready",
                                                template = "The summary is ready.",
                                            ),
                                            OutletMessageTemplate(
                                                key = "summary.empty",
                                                template = "No message matched.",
                                            ),
                                        ),
                                ),
                        )
                    }.exceptionOrNull()
                assertTrue(
                    refusal is ScpException && refusal.message!!.contains("SCP-OUTLET-6036"),
                    "outletRegister must throw SCP-OUTLET-6036 until SCP-342, got $refusal",
                )
            } finally {
                val shutdownBridge =
                    CoroutineBridge(
                        nativeBindings = ConformanceStubBindings(),
                        ioDispatcher = Dispatchers.IO,
                        cpuDispatcher = Dispatchers.Default,
                    )
                scp.shutdown(shutdownBridge, 1.seconds)
            }
        }
    }

    // ── Fixtures ──────────────────────────────────────────────────────────

    private fun makeParams(): ContextParams =
        ContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling =
                listOf(
                    "messages:read",
                    "messages:write",
                    "outlet:call:*",
                    "outlet:register",
                    "context:close",
                ),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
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
}
