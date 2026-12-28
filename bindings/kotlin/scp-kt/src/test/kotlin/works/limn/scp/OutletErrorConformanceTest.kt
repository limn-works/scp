// OutletErrorConformanceTest.kt — SCP-OUT-031 against the shared fixture file
// `tests/conformance/vectors/outlet_error_fixtures.json`: every `fixtures` and
// `supplementary` descriptor builds the OutletError child of its class and
// writes back field for field (source chains and cap boundaries included),
// every `malformed` and `malformed_descriptor` descriptor is refused with
// SCP-VALID-7005, every `bridge_messages` text goes through the production
// bridge mapping to the child and slug it names or stays the generic
// ScpException.Outlet, the developer-facing message of every outlet error and
// saga terminal is redacted, `Credit(0u)` raises InvalidGrant under
// OutletInputError, and CatalogKey accepts exactly what the Rust
// `CatalogKey::try_new` accepts.
//
// Provenance: spec 05 §5.4.4, SCP-OUT-031, `.docs/standards/sdk-common.md`
// (outlet error contract),
// `crates/scp-testing/tests/integration/outlet_error_conformance.rs`.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import uniffi.scp.ScpException
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/** Gradle runs this module's tests in `bindings/kotlin/scp-kt`, three levels below the repository root. */
private val repositoryRoot = File(System.getProperty("user.dir")).parentFile.parentFile.parentFile

private val errorFixturesFile: File = repositoryRoot.resolve("tests/conformance/vectors/outlet_error_fixtures.json")

private val ERROR_FIXTURES: JsonObject =
    run {
        check(errorFixturesFile.isFile) { "outlet_error_fixtures.json is missing at ${errorFixturesFile.path}" }
        Json.parseToJsonElement(errorFixturesFile.readText()).jsonObject
    }

private fun section(name: String): List<JsonObject> = ERROR_FIXTURES.getValue(name).jsonArray.map { it.jsonObject }

private val FIXTURE_MARKER_KEYS = setOf("name", "malformed", "supplementary")

private fun JsonObject.withoutMarkers(): JsonObject = JsonObject(filterKeys { it !in FIXTURE_MARKER_KEYS })

private fun JsonObject.text(key: String): String = getValue(key).jsonPrimitive.content

private fun JsonObject.with(
    key: String,
    value: JsonElement,
): JsonObject = JsonObject(this + (key to value))

private fun fixtureNamed(name: String): JsonObject = section("fixtures").single { it.text("name") == name }

private fun supplementaryEndingIn(suffix: String): JsonObject =
    section("supplementary").single {
        it.text("name").endsWith(suffix)
    }

private fun refusalOf(descriptor: JsonObject): MalformedOutletErrorDescriptor {
    val refusal =
        assertFailsWith<MalformedOutletErrorDescriptor>(descriptor.toString()) {
            OutletError.fromDescriptor(descriptor)
        }
    assertEquals("SCP-VALID-7005", refusal.code, descriptor.toString())
    assertTrue(refusal.message.orEmpty().startsWith("[SCP-VALID-7005] "), refusal.message)
    return refusal
}

/** 64 lowercase hex digits: a valid source-chain `context_id` built from one repeated byte. */
private fun contextIdOf(byte: String): String = byte.repeat(32)

/** A DID the redactor removes, as a 13013 saga refusal message carries the caller's DID. */
private const val CALLER_DID = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
private const val OWNER_EMAIL = "alice@example.com"

private fun JsonObject.withJson(
    key: String,
    json: String,
): JsonObject = with(key, Json.parseToJsonElement(json))

/** The bridge surface of the query-oracle collapse target, `SCP-OUTLET-6110` `authorization.denied`. */
private const val DENIED_SURFACE = "[SCP-OUTLET-6110] authorization: authorization.denied"

private fun isChildOf(
    error: OutletError,
    errorClass: OutletErrorClass,
): Boolean =
    when (errorClass) {
        OutletErrorClass.PROTOCOL -> error is OutletProtocolError
        OutletErrorClass.AUTHORIZATION -> error is OutletAuthorizationError
        OutletErrorClass.INPUT -> error is OutletInputError
        OutletErrorClass.EXECUTION -> error is OutletExecutionError
        OutletErrorClass.OUTPUT -> error is OutletOutputError
        OutletErrorClass.ECONOMIC -> error is OutletEconomicError
        OutletErrorClass.TRANSPORT -> error is OutletTransportError
        OutletErrorClass.GOVERNANCE -> error is OutletGovernanceError
    }

class OutletErrorDescriptorRoundTripTest {
    @Test
    fun `the fixture file holds the sections the story names`() {
        assertTrue(section("fixtures").size >= 30, "fewer than 30 fixtures")
        assertEquals(OutletErrorClass.entries.size, section("malformed").size)
        assertTrue(section("supplementary").isNotEmpty(), "no supplementary fixture")
    }

    @Test
    fun `every fixture and supplementary descriptor writes back field for field`() {
        for (descriptor in section("fixtures") + section("supplementary")) {
            val name = descriptor.text("name")
            val written = OutletError.fromDescriptor(descriptor).toDescriptor()
            assertEquals(descriptor.withoutMarkers(), written, name)
            // The text form reparses to the same object, so a u64 survives serialization too.
            assertEquals(descriptor.withoutMarkers(), Json.parseToJsonElement(written.toString()), name)
        }
    }

    @Test
    fun `every descriptor builds the child of its class with its code and slug`() {
        for (descriptor in section("fixtures") + section("supplementary")) {
            val name = descriptor.text("name")
            val expectedClass = assertNotNull(OutletErrorClass.fromWire(descriptor.text("class")), name)
            val error = OutletError.fromDescriptor(descriptor)
            assertEquals(expectedClass, error.errorClass, name)
            assertTrue(isChildOf(error, expectedClass), "$name built ${error.javaClass.simpleName}")
            assertEquals(descriptor.text("code"), error.code, name)
            assertEquals(descriptor.text("slug"), error.slug, name)
            assertTrue(expectedClass.ownsCode(error.code), name)
        }
    }

    @Test
    fun `typed fields decode from the descriptor`() {
        val large = OutletError.fromDescriptor(supplementaryEndingIn("large-u64"))
        assertEquals(OutletErrorDetail.ExecutionTimeout(9_007_199_254_740_993uL), large.detail)

        val panic = OutletError.fromDescriptor(supplementaryEndingIn("hash-bytes"))
        assertEquals(OutletErrorDetail.ExecutionPanic((0 until 32).map { it.toUByte() }), panic.detail)

        val backoff = OutletError.fromDescriptor(fixtureNamed("scp-outlet-6160--transport.relay-unavailable"))
        assertEquals(
            OutletRetryPolicy.WithBackoff(min = OutletRetryDelay(1uL, 0u), max = OutletRetryDelay(30uL, 0u)),
            backoff.retry,
        )
        assertEquals(OutletErrorDetail.TransportRelay(OutletRelayUrlKind.WSS), backoff.detail)
        // The fixture carries no source_chain, so the error reports none, not an empty default.
        assertNull(backoff.sourceChain)
    }

    @Test
    fun `every supplementary source chain decodes hop for hop and writes back`() {
        val chained = section("supplementary").filter { "source_chain" in it }
        assertEquals(setOf(1, 3, 16), chained.map { it.getValue("source_chain").jsonArray.size }.toSet())
        for (descriptor in chained) {
            val name = descriptor.text("name")
            val expected =
                descriptor.getValue("source_chain").jsonArray.map { element ->
                    val hop = element.jsonObject
                    OutletContextHop(
                        contextId = hop.text("context_id"),
                        hopIndex = hop.text("hop_index").toUShort(),
                        wrappedCode = hop.text("wrapped_code"),
                    )
                }
            val error = OutletError.fromDescriptor(descriptor)
            assertEquals(expected, error.sourceChain, name)
            assertEquals(descriptor.getValue("source_chain"), error.toDescriptor().getValue("source_chain"), name)
        }
    }

    @Test
    fun `the cap boundaries the supplementary section holds are accepted`() {
        val atCap = OutletError.fromDescriptor(supplementaryEndingIn("message-at-1024-bytes"))
        assertEquals(1024, atCap.message.encodeToByteArray().size)
        val equalBounds = OutletError.fromDescriptor(supplementaryEndingIn("backoff-min-equals-max"))
        assertEquals(
            OutletRetryPolicy.WithBackoff(min = OutletRetryDelay(1uL, 0u), max = OutletRetryDelay(1uL, 0u)),
            equalBounds.retry,
        )
    }

    @Test
    fun `a source chain and an after delay round-trip`() {
        val descriptor =
            fixtureNamed("scp-outlet-6160--transport.relay-unavailable")
                .withoutMarkers()
                .with(
                    "retry",
                    Json.parseToJsonElement("""{"policy":"after","delay":{"secs":18446744073709551615,"nanos":5}}"""),
                ).with(
                    "source_chain",
                    Json.parseToJsonElement(
                        """[{"context_id":"${contextIdOf("aa")}","hop_index":0,"wrapped_code":"SCP-OUTLET-6160"},""" +
                            """{"context_id":"${contextIdOf("bb")}","hop_index":1,"wrapped_code":"SCP-OUTLET-6199"}]""",
                    ),
                )
        val error = OutletError.fromDescriptor(descriptor)
        assertEquals(OutletRetryPolicy.After(OutletRetryDelay(ULong.MAX_VALUE, 5u)), error.retry)
        assertEquals(
            listOf(
                OutletContextHop(contextIdOf("aa"), 0u, "SCP-OUTLET-6160"),
                OutletContextHop(contextIdOf("bb"), 1u, "SCP-OUTLET-6199"),
            ),
            error.sourceChain,
        )
        assertEquals(descriptor, error.toDescriptor())
    }
}

class OutletErrorDescriptorRefusalTest {
    @Test
    fun `every malformed descriptor is refused at its detail shape`() {
        val refusedClasses = mutableSetOf<String>()
        for (descriptor in section("malformed")) {
            val name = descriptor.text("name")
            assertEquals("detail.shape", refusalOf(descriptor).field, name)
            refusedClasses += descriptor.text("class")
        }
        assertEquals(OutletErrorClass.entries.map { it.wire }.toSet(), refusedClasses)
    }

    @Test
    fun `every malformed_descriptor entry is refused with SCP-VALID-7005 at the field its rule names`() {
        val entries = section("malformed_descriptor")
        assertEquals(setOf("chain", "message", "detail", "retry"), entries.map { it.text("rule") }.toSet())
        for (descriptor in entries) {
            val name = descriptor.text("name")
            // `rule` labels the fixture's broken cap; it is not a descriptor key.
            val field = refusalOf(JsonObject(descriptor.filterKeys { it != "rule" })).field
            val expectedPrefix =
                when (val rule = descriptor.text("rule")) {
                    "chain" -> "source_chain"
                    "message" -> "message"
                    "detail" -> "detail."
                    "retry" -> "retry"
                    else -> error("$name names an unknown rule $rule")
                }
            assertTrue(field.startsWith(expectedPrefix), "$name was refused at $field, not under $expectedPrefix")
        }
    }

    @Test
    fun `the value types enforce the descriptor caps without a descriptor`() {
        val hop = OutletContextHop(contextIdOf("c1"), 0u, "SCP-OUTLET-6130")
        val cases: List<Pair<String, () -> Any>> =
            listOf(
                "source_chain.context_id" to { OutletContextHop(contextIdOf("C1"), 0u, "SCP-OUTLET-6130") },
                "source_chain.context_id" to { OutletContextHop("c1".repeat(31), 0u, "SCP-OUTLET-6130") },
                "source_chain.wrapped_code" to { OutletContextHop(contextIdOf("c1"), 0u, "SCP-OUTLET-6200") },
                "retry.min" to {
                    OutletRetryPolicy.WithBackoff(min = OutletRetryDelay(1uL, 1u), max = OutletRetryDelay(1uL, 0u))
                },
                "detail.rule" to { OutletErrorDetail.Protocol("r".repeat(1025)) },
                // 342 three-byte characters are 1026 UTF-8 bytes in 342 UTF-16 units.
                "detail.capability" to { OutletErrorDetail.Authorization("€".repeat(342)) },
                "detail.field_path" to { OutletErrorDetail.FieldViolation("p".repeat(1025), "type") },
                "detail.violation" to { OutletErrorDetail.FieldViolation("/x", "v".repeat(1025)) },
                "detail.currency" to { OutletErrorDetail.EconomicInsufficient(1uL, "c".repeat(1025)) },
                "detail.adapter_id" to { OutletErrorDetail.EconomicAdapter("a".repeat(1025)) },
                "detail.action" to { OutletErrorDetail.Governance("g".repeat(1025)) },
                "source_chain" to { chainFields(List(17) { hop.copy(hopIndex = it.toUShort()) }) },
                "source_chain[1].hop_index" to { chainFields(listOf(hop, hop)) },
                "message" to { chainFields(null, message = "€".repeat(342)) },
            )
        for ((field, build) in cases) {
            val refusal = assertFailsWith<MalformedOutletErrorDescriptor>(field) { build() }
            assertEquals(field, refusal.field)
            assertEquals("SCP-VALID-7005", refusal.code, field)
        }
        // Each cap admits its boundary.
        assertEquals(16, chainFields(List(16) { hop.copy(hopIndex = it.toUShort()) }).sourceChain?.size)
        assertEquals("€".repeat(341), OutletErrorDetail.Governance("€".repeat(341)).action)
    }

    private fun chainFields(
        chain: List<OutletContextHop>?,
        message: String = "handler timed out",
    ): OutletErrorFields =
        OutletErrorFields(
            code = "SCP-OUTLET-6130",
            slug = "execution.timeout",
            retry = OutletRetryPolicy.Never,
            detail = null,
            sourceChain = chain,
            unredactedMessage = message,
            envelope = null,
        )

    @Test
    fun `a class that does not own the code's range is refused for every class`() {
        val protocol = fixtureNamed("scp-outlet-6100--protocol.violation").withoutMarkers()
        for (errorClass in OutletErrorClass.entries.filter { it != OutletErrorClass.PROTOCOL }) {
            // Drop the Protocol-shaped detail, so the code range is the one rule the descriptor breaks.
            val descriptor = JsonObject(protocol - "detail").with("class", JsonPrimitive(errorClass.wire))
            assertEquals("class", refusalOf(descriptor).field, errorClass.wire)
        }
    }

    @Test
    fun `a code outside 6100 to 6179 is refused`() {
        val protocol = fixtureNamed("scp-outlet-6100--protocol.violation").withoutMarkers()
        for (code in listOf("SCP-OUTLET-6180", "SCP-OUTLET-6002", "SCP-OUTLET-x100")) {
            refusalOf(protocol.with("code", JsonPrimitive(code)))
        }
    }

    @Test
    fun `missing, mistyped and unknown fields are refused`() {
        val base = fixtureNamed("scp-outlet-6160--transport.relay-unavailable").withoutMarkers()
        val cases =
            listOf(
                "retry" to JsonObject(base - "retry"),
                "pad_nonce" to JsonObject(base - "pad_nonce"),
                "code" to base.with("code", JsonPrimitive(6160)),
                "unexpected" to base.with("unexpected", JsonPrimitive(true)),
                "class" to base.with("class", JsonPrimitive("network")),
                "slug" to base.with("slug", JsonPrimitive("Transport.Relay")),
                "pad_nonce" to base.with("pad_nonce", JsonPrimitive("B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0B0")),
                "registration_event_id" to base.with("registration_event_id", JsonPrimitive("00")),
                "retry.policy" to base.with("retry", Json.parseToJsonElement("""{"policy":"later"}""")),
                "retry" to base.with("retry", Json.parseToJsonElement("""{"policy":"never","extra":1}""")),
                "retry.min.nanos" to
                    base.with(
                        "retry",
                        Json.parseToJsonElement(
                            """{"policy":"with-backoff","min":{"secs":1,"nanos":1000000000},""" +
                                """"max":{"secs":30,"nanos":0}}""",
                        ),
                    ),
                "detail" to base.with("detail", Json.parseToJsonElement("""{"shape":"transport-relay"}""")),
                "detail.relay_url_kind" to
                    base.withJson("detail", """{"shape":"transport-relay","relay_url_kind":"tcp"}"""),
                "detail.shape" to base.with("detail", Json.parseToJsonElement("""{"shape":"free-form","text":"x"}""")),
            )
        for ((field, descriptor) in cases) {
            // A list, not a map: two cases refuse the same field.
            assertEquals(field, refusalOf(descriptor).field, descriptor.toString())
        }
    }

    @Test
    fun `a panic hash that is not 32 bytes is refused`() {
        val panic = supplementaryEndingIn("hash-bytes").withoutMarkers()
        val short = panic.withJson("detail", """{"shape":"execution-panic","panic_location_hash":[1,2]}""")
        assertEquals("detail.panic_location_hash", refusalOf(short).field)
        val wide = panic.withJson("detail", """{"shape":"execution-panic","panic_location_hash":[256]}""")
        assertEquals("detail.panic_location_hash[0]", refusalOf(wide).field)
    }
}

class OutletBridgeErrorMappingTest {
    @Test
    fun `every fixture's bridge surface maps to the child that owns its code`() {
        for (descriptor in section("fixtures")) {
            val name = descriptor.text("name")
            val code = descriptor.text("code")
            val surface = "[$code] ${descriptor.text("class")}: ${descriptor.text("slug")}"
            val generated = ScpException.Outlet(msg = surface, code = code)
            val mapped = assertNotNull(outletErrorFromBridge(generated), name)
            val expectedClass = assertNotNull(OutletErrorClass.fromWire(descriptor.text("class")), name)
            assertTrue(isChildOf(mapped, expectedClass), "$name mapped to ${mapped.javaClass.simpleName}")
            assertEquals(code, mapped.code, name)
            assertEquals(descriptor.text("slug"), mapped.slug, name)
            assertSame(generated, mapped.cause, name)
            assertNull(mapped.retry, name)
            assertNull(mapped.detail, name)
            assertNull(mapped.sourceChain, name)
            assertNull(mapped.fields.envelope, name)
        }
    }

    @Test
    fun `every bridge_messages text maps through the production bridge mapping as the fixture names`() {
        val entries = section("bridge_messages")
        assertTrue(entries.any { it.getValue("class") is JsonNull }, "no bridge message stays generic")
        assertTrue(entries.any { it.getValue("class") !is JsonNull }, "no bridge message maps to a child")
        for (entry in entries) {
            val name = entry.text("name")
            val code = entry.text("code")
            val generated = ScpException.Outlet(msg = entry.text("message"), code = code)
            // mapOutletBridgeErrors is the wrapper every outlet bridge call in the SDK runs through.
            val raised = assertFailsWith<Exception>(name) { mapOutletBridgeErrors { throw generated } }
            val classWire =
                entry
                    .getValue("class")
                    .takeUnless { it is JsonNull }
                    ?.jsonPrimitive
                    ?.content
            if (classWire == null) {
                // The generic error: its type carries a code and a message and no class, slug, retry,
                // detail, chain, pad nonce or registration event id.
                val generic = assertIs<ScpException.Outlet>(raised, name)
                assertEquals(code, generic.code, name)
                assertEquals(redactPii(entry.text("message")), generic.msg, name)
            } else {
                val expectedClass = assertNotNull(OutletErrorClass.fromWire(classWire), name)
                val child = assertIs<OutletError>(raised, name)
                assertTrue(isChildOf(child, expectedClass), "$name raised ${child.javaClass.simpleName}")
                assertEquals(code, child.code, name)
                assertEquals(entry.text("slug"), child.slug, name)
                assertNull(child.retry, name)
                assertNull(child.detail, name)
                assertNull(child.sourceChain, name)
                assertNull(child.fields.envelope, name)
                assertSame(generated, child.cause, name)
            }
        }
    }

    @Test
    fun `an outlet error no child owns keeps its generated type`() {
        val unmapped =
            listOf(
                ScpException.Outlet(msg = "[SCP-OUTLET-6002] protocol: protocol.violation", code = "SCP-OUTLET-6002"),
                ScpException.Outlet(msg = "[SCP-OUTLET-6180] governance: governance.x", code = "SCP-OUTLET-6180"),
                ScpException.Outlet(msg = DENIED_SURFACE.replace("6110", "6111"), code = "SCP-OUTLET-6110"),
                ScpException.Outlet(msg = "[SCP-OUTLET-6110] protocol: authorization.denied", code = "SCP-OUTLET-6110"),
                ScpException.Outlet(msg = "handler panic", code = "SCP-OUTLET-6130"),
            )
        for (generated in unmapped) {
            assertNull(outletErrorFromBridge(generated), generated.msg)
            val rebuilt = assertIs<ScpException.Outlet>(outletBridgeError(code = generated.code, msg = generated.msg))
            assertEquals(generated.code, rebuilt.code)
            assertEquals(generated.msg, rebuilt.msg)
            val rethrown = assertFailsWith<ScpException.Outlet> { mapOutletBridgeErrors { throw generated } }
            assertSame(generated, rethrown, generated.msg)
        }
    }

    @Test
    fun `mapOutletBridgeErrors rethrows a mapped outlet error and leaves other families alone`() {
        val surface = "[SCP-OUTLET-6170] governance: governance.outlet-suspended"
        val generated = ScpException.Outlet(msg = surface, code = "SCP-OUTLET-6170")
        val mapped = assertFailsWith<OutletGovernanceError> { mapOutletBridgeErrors { throw generated } }
        assertSame(generated, mapped.cause)

        val permission = ScpException.Permission(msg = DENIED_SURFACE, code = "SCP-PERM-3001")
        assertSame(permission, assertFailsWith<ScpException.Permission> { mapOutletBridgeErrors { throw permission } })
    }

    @Test
    fun `an outlet namespace call raises the bridge's 6110 refusal as OutletAuthorizationError`() {
        runTest {
            val failure = ScpException.Outlet(msg = DENIED_SURFACE, code = "SCP-OUTLET-6110")
            val bound = BoundNamespace(OutletRecordingNativeScp(failure = failure))

            val getError = assertFailsWith<OutletAuthorizationError> { bound.outlets.get(OutletId("outlet-1")) }
            assertEquals("authorization.denied", getError.slug)
            assertSame(failure, getError.cause)

            val handle = bound.outlets.invoke(OutletId("outlet-1"), "{}", "ucan-1")
            val streamError = assertFailsWith<OutletAuthorizationError> { handle.aggregate() }
            assertSame(failure, streamError.cause)
        }
    }

    @Test
    fun `a terminal Error chunk with the bridge surface raises the child of its class`() {
        val chunkError =
            outletBridgeError(code = "SCP-OUTLET-6133", msg = "[SCP-OUTLET-6133] execution: execution.credit-stall")
        assertEquals("execution.credit-stall", assertIs<OutletExecutionError>(chunkError).slug)
    }
}

class OutletErrorRedactionTest {
    private fun sagaOptions(): InvokeCrossContextSagaOptions =
        InvokeCrossContextSagaOptions(
            target = ContextId("ctx-target"),
            outletId = OutletId("outlet-1"),
            inputJson = "{}",
            assertedNonceHex = "00",
            timestampMs = 1UL,
            chainDepth = 0u,
        )

    /** The generated fields of [error], one of the four families this test feeds; the code comes first. */
    private fun generatedFields(error: Throwable): List<String> =
        when (error) {
            is ScpException.SagaAborted -> listOf(error.code, error.msg, error.retryAfterMs.toString())
            is ScpException.SagaNeedsRepair -> listOf(error.code, error.msg, error.sagaId)
            is ScpException.SagaBusy -> listOf(error.code, error.msg, error.contendedContext)
            is ScpException.Outlet -> listOf(error.code, error.msg)
            else -> emptyList()
        }

    /**
     * Every text a caller or a logger can read from [error]: each field,
     * message and `toString` of [error] and of every exception reachable
     * through its causes and suppressed exceptions, and the printed stack
     * trace, which prints all of them.
     */
    private fun publicSurfaces(error: Throwable): List<String> {
        val reachable = mutableListOf<Throwable>()
        val pending = ArrayDeque(listOf(error))
        while (pending.isNotEmpty()) {
            val link = pending.removeFirst()
            if (reachable.none { it === link }) {
                reachable += link
                link.cause?.let(pending::add)
                pending.addAll(link.suppressed)
            }
        }
        return reachable.flatMap { link ->
            generatedFields(link) + listOfNotNull(link.message, link.localizedMessage, link.toString())
        } + error.stackTraceToString()
    }

    @Test
    fun `a saga terminal whose message carries a DID holds no DID on any public surface`() {
        runTest {
            val message = "[SCP-SAGA-13013] proof re-bound to caller_did '$CALLER_DID' failed: owner $OWNER_EMAIL"
            val terminals: List<ScpException> =
                listOf(
                    ScpException.SagaAborted(msg = message, code = "SCP-SAGA-13013", retryAfterMs = 1500uL),
                    ScpException.SagaNeedsRepair(msg = message, code = "SCP-SAGA-13065", sagaId = "saga-7"),
                    ScpException.SagaBusy(msg = message, code = "SCP-SAGA-13066", contendedContext = "ctx-shared"),
                    ScpException.Outlet(
                        msg = "outlet stream closed for $CALLER_DID ($OWNER_EMAIL)",
                        code = "SCP-OUTLET-6100",
                    ),
                )
            for (terminal in terminals) {
                val bound = BoundNamespace(OutletRecordingNativeScp(failure = terminal))
                val raised =
                    assertFailsWith<ScpException>(terminal.javaClass.simpleName) {
                        bound.outlets.invokeCrossContextSaga(sagaOptions())
                    }
                assertEquals(terminal.javaClass, raised.javaClass)
                // The code and every field other than the message reach the caller unchanged.
                assertEquals(generatedFields(terminal).drop(2), generatedFields(raised).drop(2))
                assertEquals(generatedFields(terminal).first(), generatedFields(raised).first())
                // The bridge error, which holds the unredacted text, is neither
                // the cause nor a suppressed exception of the raised error.
                assertNull(raised.cause, terminal.javaClass.simpleName)
                assertTrue(raised.suppressed.isEmpty(), terminal.javaClass.simpleName)
                for (surface in publicSurfaces(raised)) {
                    assertFalse(surface.contains("did:"), "${terminal.javaClass.simpleName} printed $surface")
                    assertFalse(surface.contains(OWNER_EMAIL), "${terminal.javaClass.simpleName} printed $surface")
                }
                assertTrue(raised.message.orEmpty().contains(PII_REDACTED), raised.message)
            }
            val aborted = assertIs<ScpException.SagaAborted>(redactedBridgeError(terminals.first()))
            assertEquals(1500uL, aborted.retryAfterMs)
            assertEquals(
                "[SCP-SAGA-13013] proof re-bound to caller_did '[redacted]' failed: owner [redacted]",
                aborted.msg,
            )
        }
    }

    @Test
    fun `a terminal Error chunk whose message carries a DID raises the generic error redacted`() {
        val raised = outletBridgeError(code = "SCP-OUTLET-6130", msg = "handler for $CALLER_DID panicked")
        val generic = assertIs<ScpException.Outlet>(raised)
        assertEquals("handler for [redacted] panicked", generic.msg)
        assertNull(generic.cause)
    }

    @Test
    fun `a bridge error with nothing to redact keeps its identity`() {
        val busy = ScpException.SagaBusy(msg = "contended", code = "SCP-SAGA-13066", contendedContext = "ctx-target")
        assertSame(busy, redactedBridgeError(busy))
    }

    @Test
    fun `the fixture message prints with its email and DID redacted`() {
        val descriptor = fixtureNamed("scp-outlet-6110--authorization.denied")
        val raw = descriptor.text("message")
        assertTrue(raw.contains("alice@example.com") && raw.contains("did:key:"), "the fixture lost its PII stand-in")

        val error = OutletError.fromDescriptor(descriptor)
        assertEquals("Access denied for [redacted] acting as [redacted] on this outlet.", error.message)
        for (printed in listOf(error.message, error.toString(), error.fields.toString())) {
            assertFalse(printed.contains("alice@example.com"), printed)
            assertFalse(printed.contains("did:key:"), printed)
        }
        // The descriptor keeps the text the producer wrote, so the round trip holds.
        assertEquals(raw, error.toDescriptor().text("message"))
    }

    @Test
    fun `redactPii gives every fixture redaction result`() {
        val cases = section("redaction")
        assertTrue(cases.size > 20, "too few redaction cases")
        for (case in cases) {
            val text = case.text("text")
            assertEquals(case.text("redacted"), redactPii(text), text)
        }
    }

    @Test
    fun `redactPii is linear on a million percent signs`() {
        // A backtracking email pattern tries every start in the run, which is
        // quadratic: at this length the call would not return.
        val percents = "%".repeat(1_000_000)
        val elapsed =
            measureTime {
                assertEquals(percents, redactPii(percents))
                assertEquals("$percents@", redactPii("$percents@"))
            }
        assertTrue(elapsed < 5.seconds, "redacting a million percent signs took $elapsed")
    }

    @Test
    fun `redactPii replaces every email and every DID`() {
        assertEquals(
            "mail [redacted], then [redacted] and [redacted] end",
            redactPii("mail bob.smith+x@mail.example.org, then did:web:example.com:user%3A1 and did:plc:abc123 end"),
        )
        assertEquals("no personal data here", redactPii("no personal data here"))
        assertEquals("[redacted]", redactPii("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"))
    }
}

class OutletInvalidGrantAndCatalogKeyTest {
    @Test
    fun `Credit zero raises InvalidGrant, an OutletInputError coded 6120 input-invalid-grant`() {
        val refusal = assertFailsWith<InvalidGrant> { Credit(0u) }
        val asOutletError: OutletError = refusal
        assertIs<OutletInputError>(asOutletError)
        assertEquals(OutletErrorClass.INPUT, refusal.errorClass)
        assertEquals("SCP-OUTLET-6120", refusal.code)
        assertEquals("input.invalid-grant", refusal.slug)
        assertEquals(0u, refusal.grant)
        assertEquals(OutletRetryPolicy.Never, refusal.retry)
        val fixture = OutletError.fromDescriptor(fixtureNamed("scp-outlet-6120--input.invalid-grant"))
        assertEquals(fixture.detail, refusal.detail)
    }

    @Test
    fun `CatalogKey accepts what CatalogKey try_new accepts`() {
        val segment = "a" + "b".repeat(63)
        val exactly256 = listOf(segment, segment, segment, "c".repeat(61)).joinToString(".")
        assertEquals(256, exactly256.length)
        for (raw in listOf("a", "execution.timeout", "a-1.b2", "a-", segment, exactly256)) {
            assertEquals(raw, CatalogKey(raw).raw)
        }
    }

    @Test
    fun `CatalogKey refuses what CatalogKey try_new refuses`() {
        val segment = "a" + "b".repeat(63)
        val over256 = listOf(segment, segment, segment, "c".repeat(62)).joinToString(".")
        assertEquals(257, over256.length)
        val refused =
            listOf("", "A", "1a", "-a", "a.", ".a", "a..b", "a_b", "a.1b", "a b", "a\n", "é", segment + "b", over256)
        for (raw in refused) {
            assertEquals(raw, assertFailsWith<MalformedCatalogKey>(raw) { CatalogKey(raw) }.key)
        }
    }
}
