/*
 * Long-lived Kotlin JSON-RPC server for cross-bridge parity testing
 * (ADR-046). Mirrors `node_bridge_runner.ts` and `swift_bridge_runner`
 * one-to-one on the wire.
 *
 * Wire format (HTTP-style) — identical across all three runners:
 *
 *     Content-Length: N\r\n
 *     \r\n
 *     <N bytes of JSON>
 *
 * Request: `{id, op, args, bridgeMode}` — bridgeMode MUST be
 * "uniffi-kotlin" for this runner. Any other value is rejected.
 * Response: `{id, ok: true, result: {...}}` on success or
 *           `{id, ok: false, error: {type, code, message}}` on failure.
 *
 * ADR-048 / #1549 Phase 4 PR 4: every UniFFI bridge operation is now a
 * per-instance method on the `uniffi.scp.Scp` opaque class. Each op
 * constructs a fresh `Scp` via `Scp().use { ... }` so handles stay
 * scoped to the call and the native resource is released even on
 * exception. No free-function façade remains.
 *
 * Transport errors that prevent parsing or emitting a frame are logged
 * to stderr as JSON events (`event: bridge_parity_runner_*`) and cause
 * the runner to exit non-zero; they are NOT surfaced as bridge-level
 * errors in-band.
 */

@file:Suppress("TooManyFunctions") // JSON-RPC dispatch table is naturally wide.

package works.limn.scp.parity

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets

// ---------------------------------------------------------------------------
// JSON codec
// ---------------------------------------------------------------------------

private val JSON = Json {
    // Preserve nulls for parity with the Bun runner, where an explicit
    // `null` reply field may differ semantically from an absent one.
    explicitNulls = true
    // Accept unknown keys so the harness can evolve the request shape
    // without breaking the runner.
    ignoreUnknownKeys = true
}

// ---------------------------------------------------------------------------
// Frame I/O — length-prefixed, HTTP-style.
//
// Caps match runner_client.py's MAX_HEADER_BYTES / MAX_FRAME_BYTES so a
// misbehaving harness cannot OOM us any more than it can OOM itself.
// ---------------------------------------------------------------------------

private const val MAX_HEADER_BYTES = 4 * 1024
private const val MAX_FRAME_BYTES = 16 * 1024 * 1024
private val HEADER_TERMINATOR = byteArrayOf(13, 10, 13, 10)
private val HEADER_REGEX = Regex("""Content-Length:\s*(\d+)""", RegexOption.IGNORE_CASE)

private fun eprint(line: String) {
    System.err.println(line)
    System.err.flush()
}

/**
 * Read one length-prefixed frame from [input]. Returns the decoded
 * request or null on EOF (clean shutdown at frame boundary). Throws
 * [RunnerProtocolError] on malformed frames — the main loop emits an
 * error response and continues (except on EOF, which terminates).
 */
private fun readFrame(input: InputStream): RawRequest? {
    // Accumulate header bytes until the terminator or cap.
    val headerBuf = ByteArrayOutputStream()
    while (true) {
        val b = input.read()
        if (b == -1) {
            return if (headerBuf.size() == 0) null else throw RunnerProtocolError(
                "EOF mid-header (buffered=${headerBuf.size()})"
            )
        }
        headerBuf.write(b)
        val size = headerBuf.size()
        if (size > MAX_HEADER_BYTES) {
            throw RunnerProtocolError("header exceeded $MAX_HEADER_BYTES bytes")
        }
        if (size >= HEADER_TERMINATOR.size) {
            val buf = headerBuf.toByteArray()
            var match = true
            for (i in HEADER_TERMINATOR.indices) {
                if (buf[size - HEADER_TERMINATOR.size + i] != HEADER_TERMINATOR[i]) {
                    match = false; break
                }
            }
            if (match) break
        }
    }
    // Parse header, read body.
    val headerBytes = headerBuf.toByteArray()
    val headerText = String(
        headerBytes, 0, headerBytes.size - HEADER_TERMINATOR.size,
        StandardCharsets.UTF_8
    )
    val match = HEADER_REGEX.find(headerText)
        ?: throw RunnerProtocolError("missing Content-Length header: $headerText")
    val length = match.groupValues[1].toIntOrNull()
        ?: throw RunnerProtocolError("invalid Content-Length: $headerText")
    if (length < 0 || length > MAX_FRAME_BYTES) {
        throw RunnerProtocolError("Content-Length out of range: $length")
    }
    val body = ByteArray(length)
    var read = 0
    while (read < length) {
        val n = input.read(body, read, length - read)
        if (n == -1) throw RunnerProtocolError("EOF reading body ($read/$length)")
        read += n
    }
    val bodyText = String(body, StandardCharsets.UTF_8)
    return try {
        JSON.decodeFromString<RawRequest>(bodyText)
    } catch (e: Exception) {
        throw RunnerProtocolError("invalid request JSON: ${e.message}")
    }
}

private fun writeFrame(output: OutputStream, json: String) {
    val body = json.toByteArray(StandardCharsets.UTF_8)
    val header = "Content-Length: ${body.size}\r\n\r\n".toByteArray(StandardCharsets.UTF_8)
    output.write(header)
    output.write(body)
    output.flush()
}

private class RunnerProtocolError(message: String) : RuntimeException(message)

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

@Serializable
private data class RawRequest(
    val id: Int = 0,
    val op: String,
    val args: JsonObject = buildJsonObject { },
    val bridgeMode: String = ""
)

private fun okResponse(id: Int, result: JsonObject): String {
    val obj = buildJsonObject {
        put("id", JsonPrimitive(id))
        put("ok", JsonPrimitive(true))
        put("result", result)
    }
    return JSON.encodeToString(JsonElement.serializer(), obj)
}

private fun errResponse(id: Int, type: String, code: String, message: String): String {
    val obj = buildJsonObject {
        put("id", JsonPrimitive(id))
        put("ok", JsonPrimitive(false))
        put(
            "error",
            buildJsonObject {
                put("type", JsonPrimitive(type))
                put("code", JsonPrimitive(code))
                put("message", JsonPrimitive(message))
            }
        )
    }
    return JSON.encodeToString(JsonElement.serializer(), obj)
}

private val SCP_CODE_REGEX = Regex("""SCP-[A-Z]+-\d+""")

private fun extractScpCode(message: String): String =
    SCP_CODE_REGEX.find(message)?.value ?: "UNKNOWN"

// ---------------------------------------------------------------------------
// Op implementations — construct a fresh `uniffi.scp.Scp` per op and
// dispatch per-instance methods on it (ADR-048). Parity is what we want
// to test, so we do NOT go through the scp-kt SDK wrappers.
// ---------------------------------------------------------------------------

private fun buildContextParams(
    ceiling: List<String> = listOf("messages:read", "messages:write"),
    nodeListJson: String? = null
): uniffi.scp.ContextParams =
    uniffi.scp.ContextParams(
        mode = uniffi.scp.ContextMode.ENCRYPTED,
        ceiling = ceiling,
        ceilingPolicy = uniffi.scp.CeilingPolicy.IMMUTABLE,
        governance = uniffi.scp.GovernancePolicy.SingleAdmin,
        epochRetention = 8u,
        outletRegistrationPolicy = uniffi.scp.OutletRegistrationPolicy(rules = emptyList()),
        memoryScope = uniffi.scp.MemoryScope.EPHEMERAL,
        ttlSeconds = 0uL,
        promotable = false,
        minProtocolVersion = 0u,
        maxChainDepth = null,
        maxNestingDepth = null,
        sessionCap = null,
        economicPolicy = null,
        consequenceRulesJson = null,
        allowAutomaticAccessRevocation = false,
        capabilityRequirementsJson = null,
        pseudonymRotation = null,
        nodeListJson = nodeListJson
    )

/**
 * The `nodeList` a node-list op carries (spec 05 §5.12.3.5), as the JSON text
 * the UniFFI member `nodeListJson` takes.
 */
private fun nodeListJsonFromArgs(args: JsonObject): String =
    (args["nodeList"] ?: kotlinx.serialization.json.JsonNull).toString()

private suspend fun opContextCreateWithNodeList(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams(nodeListJson = nodeListJsonFromArgs(args)))
        kotlinx.serialization.json.Json.parseToJsonElement(scp.contextNodeList(handle)).jsonObject
    }

private suspend fun opContextCreateNodeListRefused(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val identity = scp.identityCreate("in_memory", null)
        val (type, code, message) =
            try {
                scp.contextCreate(identity, buildContextParams(nodeListJson = nodeListJsonFromArgs(args)))
                Triple("none", "NONE", "no error raised")
            } catch (e: uniffi.scp.ScpException.Validation) {
                Triple("Validation", e.code, e.msg)
            } catch (e: Throwable) {
                val text = e.message ?: e.toString()
                Triple(e::class.simpleName ?: "Exception", extractScpCode(text), text)
            }
        buildJsonObject {
            put(
                "error",
                buildJsonObject {
                    put("type", JsonPrimitive(type))
                    put("code", JsonPrimitive(code))
                    put("message", JsonPrimitive(message))
                }
            )
        }
    }

private fun ceilingFromArgs(
    args: JsonObject,
    default: List<String>
): List<String> {
    val raw = args["ceiling"] ?: return default
    val array = raw as? kotlinx.serialization.json.JsonArray ?: return default
    return array.map { it.jsonPrimitive.content }
}

/**
 * Decode a 64-char hex string into a 32-byte `ByteArray` seed for
 * `scp.identityCreate(custody, testingSeed)`. Matches
 * `node_bridge_runner.ts::seedFromHex` — the parity harness passes a
 * `seed_hex` arg so every bridge derives byte-identical key material
 * from the same 32 bytes (ADR-046).
 */
private fun seedFromHex(hex: String): ByteArray {
    require(hex.length == 64) {
        "seed_hex must be 64 chars (32 bytes), got ${hex.length}"
    }
    val bytes = ByteArray(32)
    for (i in 0 until 32) {
        val hi = Character.digit(hex[i * 2], 16)
        val lo = Character.digit(hex[i * 2 + 1], 16)
        require(hi >= 0 && lo >= 0) {
            "seed_hex contains non-hex character at index ${i * 2}"
        }
        bytes[i] = ((hi shl 4) or lo).toByte()
    }
    return bytes
}

private suspend fun opIdentityCreate(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val custody = args["custody"]?.jsonPrimitive?.content ?: "in_memory"
        val seed = args["seed_hex"]?.jsonPrimitive?.content?.let { seedFromHex(it) }
        val identity = scp.identityCreate(custody, seed)
        buildJsonObject {
            put("did", JsonPrimitive(identity.did()))
            put("custody", JsonPrimitive(custody))
            val verifyingKeyHex = identity.verifyingKey()
            if (verifyingKeyHex != null) {
                put("verifying_key", JsonPrimitive(verifyingKeyHex))
            }
        }
    }

private suspend fun opContextCreate(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val paramsArg = args["params"]?.jsonObject ?: buildJsonObject { }
        val mode = paramsArg["mode"]?.jsonPrimitive?.content ?: "encrypted"
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams())
        buildJsonObject {
            put("context_id", JsonPrimitive(handle.contextId()))
            put("creator_did", JsonPrimitive(identity.did()))
            put("mode", JsonPrimitive(mode))
        }
    }

@Suppress("UnusedParameter")
private suspend fun opInvalidCapability(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        // UniFFI `scpidSign` takes an opaque `Identity` handle (not a DID
        // string), so feed a real identity a malformed challenge: shape
        // validation rejects with SCP-IDENT-1038 before any DID lookup.
        // Matches the other runners.
        val badChallenge =
            """{"protocol":"scpid/1","nonce":"00","audience":"x","issued_at":0,"expires_at":0}"""
        try {
            val identity = scp.identityCreate("in_memory", null)
            scp.scpidSign(identity, "#active", badChallenge, null)
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive("none"))
                        put("code", JsonPrimitive("NONE"))
                        put("message", JsonPrimitive("no error raised"))
                    }
                )
            }
        } catch (e: Throwable) {
            val message = e.message ?: e.toString()
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive(e::class.simpleName ?: "Exception"))
                        put("code", JsonPrimitive(extractScpCode(message)))
                        put("message", JsonPrimitive(message))
                    }
                )
            }
        }
    }

@Suppress("UnusedParameter")
private suspend fun opEventLogAppend(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams())
        val events = scp.eventLogQuery(handle, null)
        val first = events.firstOrNull()
        buildJsonObject {
            if (first == null) {
                put("event_count", JsonPrimitive(0))
                put("first_event_type", JsonPrimitive(""))
                put("first_sequence", JsonPrimitive(0))
            } else {
                put("event_count", JsonPrimitive(events.size))
                put("first_event_type", JsonPrimitive(first.eventType))
                put("first_sequence", JsonPrimitive(first.sequence.toLong()))
            }
        }
    }

// -- ops 6-10 ------------------------------------------------------------

private const val PARITY_OUTLET_NAME = "parity_probe"
private val PARITY_OUTLET_CEILING = listOf(
    "messages:read",
    "messages:write",
    "outlet:register",
    "outlet_call:*"
)

@Suppress("UnusedParameter")
private suspend fun opOutletRegister(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val ceiling = ceilingFromArgs(args, PARITY_OUTLET_CEILING)
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams(ceiling))
        val inputSchema =
            """{"type":"object","properties":{"x":{"type":"integer"},"label":{"type":"string"}}}"""
        val outputSchema =
            """{"type":"object","properties":{"y":{"type":"integer"},"status":{"type":"string"}}}"""
        // No bridge builds the outlet Commit yet (SCP-342), so a valid
        // registration refuses with SCP-OUTLET-6036; the op reports that error.
        try {
            scp.outletRegister(
                handle,
                uniffi.scp.OutletDefinition(
                    name = PARITY_OUTLET_NAME,
                    description = "parity harness probe outlet",
                    kind = uniffi.scp.OutletKind.ACTION,
                    readsContext = emptyList(),
                    declaredCapabilities = emptyList(),
                    inputSchemaJson = inputSchema,
                    outputSchemaJson = outputSchema,
                    aggregateSchemaJson = null,
                    operatorDid = identity.did(),
                    testVectorsJson = null,
                    implementationHash = ByteArray(32) { 0xAB.toByte() },
                    cost = null,
                    messageCatalog = emptyList()
                )
            )
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive("none"))
                        put("code", JsonPrimitive("NONE"))
                    }
                )
            }
        } catch (e: Throwable) {
            val message = e.message ?: e.toString()
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive(e::class.simpleName ?: "Exception"))
                        put("code", JsonPrimitive(extractScpCode(message)))
                    }
                )
            }
        }
    }

private suspend fun opUcanMint(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val memberDid = args["member_did"]?.jsonPrimitive?.content
            ?: "did:dht:zparitymemberparitymemberparitymemberparitymember"
        val capabilities = (args["capabilities"] as? kotlinx.serialization.json.JsonArray)
            ?.map { it.jsonPrimitive.content }
            ?: listOf("messages:read")
        val ceiling = ceilingFromArgs(args, listOf("messages:read", "messages:write"))
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams(ceiling))
        val token = scp.ucanMint(handle, memberDid, capabilities, null, null)
        buildJsonObject {
            put("issuer", JsonPrimitive(token.issuer()))
            put("audience", JsonPrimitive(token.audience()))
            put("capability_count", JsonPrimitive(token.capabilities().size))
        }
    }

private suspend fun opUcanValidateMalformed(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        // UniFFI wraps parse_ucan errors with SCP-PERM-3002 (diverges from
        // PyO3/NAPI SCP-PERM-3001). The seed_operations.py OpSpec xfails
        // uniffi-kotlin for this op until the codes are aligned upstream.
        val ceiling = ceilingFromArgs(args, listOf("messages:read", "messages:write"))
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams(ceiling))
        try {
            scp.ucanValidate(
                handle,
                "not.a.jwt",
                "scp:ctx:any/messages:read",
                // Fail-closed presenting-agent gate: supply one so the malformed
                // JWT is rejected at PARSE (the behavior under test).
                identity.did(),
                null
            )
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive("none"))
                        put("code", JsonPrimitive("NONE"))
                    }
                )
            }
        } catch (e: Throwable) {
            val message = e.message ?: e.toString()
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive(e::class.simpleName ?: "Exception"))
                        put("code", JsonPrimitive(extractScpCode(message)))
                    }
                )
            }
        }
    }

private suspend fun opUcanEvaluateMalformed(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        // ucan_evaluate is the structured read-only counterpart to ucan_validate.
        // A malformed JWT fails the FFI token validator before reaching the
        // pipeline, surfacing as a thrown error whose code aligns across bridges
        // (canonical SCP-PERM-3001 via the shared From<UcanError> mapping).
        val ceiling = ceilingFromArgs(args, listOf("messages:read", "messages:write"))
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams(ceiling))
        try {
            scp.ucanEvaluate(
                handle,
                "not.a.jwt",
                "scp:ctx:any/messages:read",
                // Fail-closed presenting-agent gate: supply one so the malformed
                // JWT is rejected at PARSE (the behavior under test).
                identity.did(),
                null
            )
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive("none"))
                        put("code", JsonPrimitive("NONE"))
                    }
                )
            }
        } catch (e: Throwable) {
            val message = e.message ?: e.toString()
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive(e::class.simpleName ?: "Exception"))
                        put("code", JsonPrimitive(extractScpCode(message)))
                    }
                )
            }
        }
    }

private suspend fun opUcanEvaluateStructured(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        // Mint a VALID root token granting `messages:read`, then evaluate it
        // requiring `messages:write` (a capability the token does NOT grant).
        // Core evaluate_ucan short-circuits at grant-match and returns the
        // partial-false struct WITHOUT throwing — the no-throw counterpart to
        // opUcanEvaluateMalformed. All six booleans are compared across bridges.
        val memberDid = args["member_did"]?.jsonPrimitive?.content
            ?: "did:dht:zparitymemberparitymemberparitymemberparitymember"
        val capabilities = (args["capabilities"] as? kotlinx.serialization.json.JsonArray)
            ?.map { it.jsonPrimitive.content }
            ?: listOf("messages:read")
        val requiredCap = args["required_capability"]?.jsonPrimitive?.content ?: "messages:write"
        val ceiling = ceilingFromArgs(args, listOf("messages:read", "messages:write"))
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams(ceiling))
        val token = scp.ucanMint(handle, memberDid, capabilities, null, null)
        val required = "scp:ctx:${handle.contextId()}/$requiredCap"
        val result = scp.ucanEvaluate(handle, token.encoded(), required, memberDid, null)
        buildJsonObject {
            put("tokens_valid", JsonPrimitive(result.tokensValid))
            put("signatures_valid", JsonPrimitive(result.signaturesValid))
            put("within_ceiling", JsonPrimitive(result.withinCeiling))
            put("nonce_valid", JsonPrimitive(result.nonceValid))
            put("not_revoked", JsonPrimitive(result.notRevoked))
            put("time_bounds_valid", JsonPrimitive(result.timeBoundsValid))
        }
    }

@Suppress("UnusedParameter")
private suspend fun opTransportStatus(args: JsonObject): JsonObject =
    // ADR-048 §7a: UniFFI now exposes a handleless `transportManagerStatus()`
    // alongside the handle-taking `transportStatus(manager)`, matching the
    // PyO3 / NAPI probe contract. The parity harness drives the
    // handleless path so no relay fixture is needed on the UniFFI runners.
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val status = scp.transportManagerStatus()
        buildJsonObject {
            put("connected", JsonPrimitive(status.connected))
            put(
                "relay_url",
                status.relayUrl?.let { JsonPrimitive(it) } ?: kotlinx.serialization.json.JsonNull
            )
            put(
                "latency_ms",
                status.latencyMs?.let { JsonPrimitive(it) } ?: kotlinx.serialization.json.JsonNull
            )
        }
    }

// Shape-valid `did:dht:z…` DID guaranteed NOT to be in any bridge's
// identity registry. Mirrors `seed_operations.py::FAKE_UNREGISTERED_DID`.
private const val FAKE_UNREGISTERED_DID =
    "did:dht:znever1never1never1never1never1never1never1never1never1never1neva"

@Suppress("UnusedParameter")
private suspend fun opUnregisteredDidRejected(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use {
        // UniFFI `scpidSign` takes an opaque `Identity` handle rather
        // than a DID string, so the bridge-local registry lookup path
        // the PyO3/NAPI bridges exercise is not reachable. Instead,
        // we exercise the SAME error code via `identityResolve` on the
        // fake DID: its 64-char zbase32 suffix decodes to 40 bytes (not
        // the 32 required by did:dht), so `DidDht::extract_public_key`
        // returns `IdentityError::InvalidDidFormat` locally (no DHT
        // round-trip). The bridge's blanket `From<IdentityError>`
        // mapping surfaces it as SCP-IDENT-1001 — the committed code
        // every bridge agrees on. `identityResolve` is a module-level free
        // function (ADR-048 §1), so it is called on `uniffi.scp`, not the
        // instance.
        try {
            uniffi.scp.identityResolve(FAKE_UNREGISTERED_DID)
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive("none"))
                        put("code", JsonPrimitive("NONE"))
                    }
                )
            }
        } catch (e: Throwable) {
            val message = e.message ?: e.toString()
            buildJsonObject {
                put(
                    "error",
                    buildJsonObject {
                        put("type", JsonPrimitive(e::class.simpleName ?: "Exception"))
                        put("code", JsonPrimitive(extractScpCode(message)))
                    }
                )
            }
        }
    }

@Suppress("UnusedParameter")
private suspend fun opEventLogQueryFiltered(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val filter = args["filter"]?.jsonObject ?: buildJsonObject {
            put("event_type", JsonPrimitive("ContextCreated"))
        }
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams())
        val events = scp.eventLogQuery(
            handle,
            JSON.encodeToString(JsonElement.serializer(), filter)
        )
        val first = events.firstOrNull()
        buildJsonObject {
            put("event_count", JsonPrimitive(events.size))
            put("first_event_type", JsonPrimitive(first?.eventType ?: ""))
        }
    }

/** The most compact MessagePack encoding of a non-negative integer. */
private fun mpUint(value: Long): ByteArray {
    fun be(prefix: Int, width: Int) =
        byteArrayOf(prefix.toByte()) + ByteArray(width) { ((value ushr (8 * (width - 1 - it))) and 0xFF).toByte() }
    return when {
        value < 0x80 -> byteArrayOf(value.toByte())
        value < 0x100 -> be(0xCC, 1)
        value < 0x10000 -> be(0xCD, 2)
        value < 0x1_0000_0000L -> be(0xCE, 4)
        else -> be(0xCF, 8)
    }
}

private fun mpStr(text: String): ByteArray {
    val raw = text.toByteArray(StandardCharsets.UTF_8)
    return when {
        raw.size < 32 -> byteArrayOf((0xA0 or raw.size).toByte()) + raw
        raw.size < 0x100 -> byteArrayOf(0xD9.toByte(), raw.size.toByte()) + raw
        else -> byteArrayOf(0xDA.toByte(), (raw.size shr 8).toByte(), (raw.size and 0xFF).toByte()) + raw
    }
}

/**
 * `rmp_serde(Event)` of a `ContextCreated` event at `sequence` 0: an empty
 * payload, a zero `prev_hash`, an empty signature. Mirrors
 * `seed_operations.py::_context_created_bytes`.
 */
private fun contextCreatedBytes(actorDid: String, timestamp: Long, sequence: ByteArray = byteArrayOf(0)): ByteArray =
    byteArrayOf(0x97.toByte()) + mpStr("ContextCreated") + mpStr(actorDid) + mpUint(timestamp) + sequence +
        byteArrayOf(0x91.toByte(), 0xC4.toByte(), 0x00, 0xDC.toByte(), 0x00, 0x20) + ByteArray(32) +
        byteArrayOf(0xC4.toByte(), 0x00)

private fun sha256(bytes: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)

private fun hexEncode(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

private fun hexDecode(hex: String): ByteArray = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

/** The RFC 6962 Merkle tree hash of `leaves` (leaf hashes). */
private fun rfc6962Root(leaves: List<ByteArray>): ByteArray {
    if (leaves.isEmpty()) return sha256(ByteArray(0))
    if (leaves.size == 1) return leaves[0]
    var split = 1
    while (split * 2 < leaves.size) split *= 2
    return sha256(byteArrayOf(0x01) + rfc6962Root(leaves.subList(0, split)) + rfc6962Root(leaves.subList(split, leaves.size)))
}

private const val FOREIGN_ROOT = "abababababababababababababababababababababababababababababababab"

/**
 * Answers the seven claims of `seed_operations.py::_py_event_log_verify`
 * through the UniFFI `eventLogVerify` export, at a head this runner computes
 * from the bridge's own event-log query.
 */
@Suppress("UnusedParameter", "LongMethod")
private suspend fun opEventLogVerify(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams())
        val events = scp.eventLogQuery(handle, null).sortedBy { it.sequence }
        val created = events.filter { it.eventType == "ContextCreated" }
        check(created.size == 1) { "expected one ContextCreated event, got ${created.size}" }
        val first = created.first()
        fun leafHash(payloadJson: String): String =
            JSON.parseToJsonElement(payloadJson).jsonObject.getValue("hash").jsonPrimitive.content
        val treeSize = events.size.toLong()
        val root = hexEncode(rfc6962Root(events.map { hexDecode(leafHash(it.payloadJson)) }))
        val leafIndex = first.sequence.toLong()
        val timestamp = first.timestamp.toLong()
        val present = contextCreatedBytes(first.actorDid, timestamp)
        fun inclusionClaim(size: Long, claimRoot: String) =
            """{"type":"inclusion","leaf_index":$leafIndex,"tree_size":$size,"root":"$claimRoot"}"""
        fun absenceClaim(event: ByteArray, claimRoot: String) =
            """{"type":"absence","event":"${hexEncode(event)}","tree_size":$treeSize,"root":"$claimRoot"}"""
        suspend fun verifyError(claim: String): JsonObject {
            val error = try {
                scp.eventLogVerify(handle, claim)
                buildJsonObject {
                    put("type", JsonPrimitive("none"))
                    put("code", JsonPrimitive("NONE"))
                }
            } catch (e: Throwable) {
                buildJsonObject {
                    put("type", JsonPrimitive(e::class.simpleName ?: "Exception"))
                    put("code", JsonPrimitive(extractScpCode(e.message ?: e.toString())))
                }
            }
            return buildJsonObject { put("error", error) }
        }

        val proof = scp.eventLogVerify(handle, inclusionClaim(treeSize, root))
        val details = JSON.parseToJsonElement(proof.detailsJson).jsonObject
        val foreign = scp.eventLogVerify(handle, inclusionClaim(treeSize, FOREIGN_ROOT))
        val absent = contextCreatedBytes(first.actorDid, timestamp + 1)
        val honest = scp.eventLogVerify(handle, absenceClaim(absent, root))
        val honestDetails = JSON.parseToJsonElement(honest.detailsJson).jsonObject
        val occupant = honestDetails.getValue("occupant").jsonObject
        val absenceForeign = scp.eventLogVerify(handle, absenceClaim(absent, FOREIGN_ROOT))
        val nonCanonical = contextCreatedBytes(first.actorDid, timestamp, byteArrayOf(0xCC.toByte(), 0x00))
        buildJsonObject {
            put("leaf_index_claimed", JsonPrimitive(leafIndex))
            put("tree_size", JsonPrimitive(treeSize))
            put(
                "event_bytes_match_leaf",
                JsonPrimitive(hexEncode(sha256(byteArrayOf(0x00) + present)) == leafHash(first.payloadJson))
            )
            put(
                "inclusion",
                buildJsonObject {
                    put("proof_type", JsonPrimitive(proof.proofType))
                    put("verified", JsonPrimitive(proof.verified))
                    put("leaf_index", details.getValue("leaf_index"))
                    put("tree_size", details.getValue("tree_size"))
                    put("path_length", JsonPrimitive(details.getValue("path").jsonArray.size))
                    put(
                        "leaf_hash_hex_length",
                        JsonPrimitive(details.getValue("leaf_hash").jsonPrimitive.content.length)
                    )
                    put("detail_keys", JsonArray(details.keys.sorted().map { JsonPrimitive(it) }))
                }
            )
            put("inclusion_foreign_root_verified", JsonPrimitive(foreign.verified))
            put("inclusion_beyond_log", verifyError(inclusionClaim(treeSize + 1, root)))
            put("absence_present", verifyError(absenceClaim(present, root)))
            put(
                "absence_honest",
                buildJsonObject {
                    put("proof_type", JsonPrimitive(honest.proofType))
                    put("verified", JsonPrimitive(honest.verified))
                    put("sequence", honestDetails.getValue("sequence"))
                    put("tree_size", honestDetails.getValue("tree_size"))
                    put("occupant_leaf_index", occupant.getValue("leaf_index"))
                    put("detail_keys", JsonArray(honestDetails.keys.sorted().map { JsonPrimitive(it) }))
                }
            )
            put("absence_foreign_root_verified", JsonPrimitive(absenceForeign.verified))
            put("absence_non_canonical", verifyError(absenceClaim(nonCanonical, root)))
        }
    }

/**
 * Lists the outlets and outlet interfaces of a new context and reads an
 * outlet it does not hold, through the UniFFI `outletList`,
 * `outletInterfaceList` and `outletGet` exports; then closes the context
 * through `contextClose` and makes the same three reads again, each of which
 * must refuse because the context is not active. Mirrors
 * `seed_operations.py::_py_outlet_registry_read`.
 */
private suspend fun opOutletRegistryRead(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val outletId = args.getValue("outlet_id").jsonPrimitive.content
        val identity = scp.identityCreate("in_memory", null)
        val handle = scp.contextCreate(identity, buildContextParams(ceiling = listOf("messages:read", "messages:write", "context:close")))
        val outlets = scp.outletList(handle)
        val interfaces = scp.outletInterfaceList(handle)
        val absent = refusalOf { scp.outletGet(handle, outletId) }
        scp.contextClose(handle, identity)
        val closedList = refusalOf { scp.outletList(handle) }
        val closedGet = refusalOf { scp.outletGet(handle, outletId) }
        val closedInterfaces = refusalOf { scp.outletInterfaceList(handle) }
        buildJsonObject {
            put("outlet_count", JsonPrimitive(outlets.size))
            put("interface_count", JsonPrimitive(interfaces.size))
            put("absent_get", buildJsonObject { put("error", absent) })
            put("closed_list", buildJsonObject { put("error", closedList) })
            put("closed_get", buildJsonObject { put("error", closedGet) })
            put("closed_interfaces", buildJsonObject { put("error", closedInterfaces) })
        }
    }

/**
 * Runs [call] and returns its refusal as `{"type": <class name>, "code":
 * <SCP code>}`, or `{"type": "none", "code": "NONE"}` when it returns, so a
 * read that should refuse and does not fails the parity comparison.
 */
private suspend fun refusalOf(call: suspend () -> Any?): JsonObject =
    try {
        call()
        buildJsonObject {
            put("type", JsonPrimitive("none"))
            put("code", JsonPrimitive("NONE"))
        }
    } catch (e: Throwable) {
        buildJsonObject {
            put("type", JsonPrimitive(e::class.simpleName ?: "Exception"))
            put("code", JsonPrimitive(extractScpCode(e.message ?: e.toString())))
        }
    }

// Fixed 32-byte nonce used when `signed_at_override` pins the SCPID
// response. Must match
// `bindings/python/tests/bridge_parity/seed_operations.py::PARITY_NONCE_HEX`.
private const val PARITY_NONCE_HEX =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// Year-2286 timestamp — far enough in the future that wall-clock expiry
// cannot trip the SCPID expiry check. Must match the Python harness's
// `PARITY_CHALLENGE_EXPIRES_AT_MS`.
private const val PARITY_CHALLENGE_EXPIRES_AT_MS = 9_999_999_999_000L

/**
 * When `signed_at_override` is supplied, REPLACE the bridge-issued
 * challenge with a pinned fixture so every bridge feeds `scpidSign` the
 * same canonical hash inputs. Mirrors
 * `node_bridge_runner.ts::patchChallengeForOverride`.
 */
private fun patchChallengeForOverride(
    challengeJson: String,
    signedAtOverride: Long?
): String {
    if (signedAtOverride == null) return challengeJson
    val pinned = buildJsonObject {
        put("protocol", JsonPrimitive("scpid/1.0"))
        put("nonce", JsonPrimitive(PARITY_NONCE_HEX))
        put("audience", JsonPrimitive("https://parity-test.example.com"))
        put("issued_at", JsonPrimitive(signedAtOverride))
        put("expires_at", JsonPrimitive(PARITY_CHALLENGE_EXPIRES_AT_MS))
    }
    return JSON.encodeToString(JsonElement.serializer(), pinned)
}

private suspend fun opSignMessage(args: JsonObject): JsonObject =
    uniffi.scp.Scp.withStorage(uniffi.scp.StorageConfig.InMemory).use { scp ->
        val audience = args["audience"]?.jsonPrimitive?.content
            ?: "https://parity-test.example.com"
        val ttl = args["ttl_seconds"]?.jsonPrimitive?.longOrNull?.toULong() ?: 60uL
        val seed = args["seed_hex"]?.jsonPrimitive?.content?.let { seedFromHex(it) }
        val signedAtOverride = args["signed_at_override"]?.jsonPrimitive?.longOrNull
        val identity = scp.identityCreate("in_memory", seed)
        // `scpidChallenge` is a stateless helper — remains a free function
        // in `uniffi.scp`.
        val challenge = uniffi.scp.scpidChallenge(audience, ttl)
        val patched = patchChallengeForOverride(challenge, signedAtOverride)
        val responseJson = scp.scpidSign(
            identity,
            "#active",
            patched,
            signedAtOverride?.toULong()
        )
        val parsed = JSON.parseToJsonElement(responseJson).jsonObject
        buildJsonObject {
            put("protocol", JsonPrimitive(parsed["protocol"]?.jsonPrimitive?.content ?: ""))
            put("did", JsonPrimitive(parsed["did"]?.jsonPrimitive?.content ?: ""))
            put(
                "signing_key_id",
                JsonPrimitive(parsed["signing_key_id"]?.jsonPrimitive?.content ?: "")
            )
            put("signature", JsonPrimitive(parsed["signature"]?.jsonPrimitive?.content ?: ""))
        }
    }

/**
 * Answers the §5.4.2.1 parse-fixture probes through the UniFFI
 * scoped-capability check (`uniffi.scp.sandboxCheckCapability`): each probe is
 * a granted list and a required string, and the answer is "grant" or "deny".
 * Mirrors `seed_operations.py::_py_outlet_capability_parse`, which builds the
 * probes and the verdicts they must yield.
 */
private fun opOutletCapabilityParse(args: JsonObject): JsonObject {
    val probes = args["probes"] as? kotlinx.serialization.json.JsonArray
        ?: throw IllegalArgumentException("outlet_capability_parse: args.probes must be an array")
    val verdicts = probes.map { element ->
        val probe = element as? JsonObject
            ?: throw IllegalArgumentException("outlet_capability_parse: every probe must be an object")
        val granted = (probe["granted"] as? kotlinx.serialization.json.JsonArray)?.map { value ->
            (value as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw IllegalArgumentException("outlet_capability_parse: granted holds strings only")
        } ?: throw IllegalArgumentException("outlet_capability_parse: probe.granted must be an array")
        val required = (probe["required"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw IllegalArgumentException("outlet_capability_parse: probe.required must be a string")
        val allowed = uniffi.scp.sandboxCheckCapability(
            grantedCapabilities = granted,
            requiredCapability = required
        )
        JsonPrimitive(if (allowed) "grant" else "deny")
    }
    return buildJsonObject {
        put("verdicts", kotlinx.serialization.json.JsonArray(verdicts))
    }
}

private suspend fun dispatch(req: RawRequest): String {
    return try {
        val result = when (req.op) {
            "identity_create" -> opIdentityCreate(req.args)
            "context_create" -> opContextCreate(req.args)
            "context_create_with_node_list" -> opContextCreateWithNodeList(req.args)
            "context_create_node_list_refused" -> opContextCreateNodeListRefused(req.args)
            "invalid_capability_rejected" -> opInvalidCapability(req.args)
            "event_log_append" -> opEventLogAppend(req.args)
            "sign_message" -> opSignMessage(req.args)
            "outlet_register" -> opOutletRegister(req.args)
            "ucan_mint" -> opUcanMint(req.args)
            "ucan_validate_malformed" -> opUcanValidateMalformed(req.args)
            "ucan_evaluate_malformed" -> opUcanEvaluateMalformed(req.args)
            "ucan_evaluate_structured" -> opUcanEvaluateStructured(req.args)
            "transport_status" -> opTransportStatus(req.args)
            "event_log_query_filtered" -> opEventLogQueryFiltered(req.args)
            "event_log_verify" -> opEventLogVerify(req.args)
            "outlet_registry_read" -> opOutletRegistryRead(req.args)
            "unregistered_did_rejected" -> opUnregisteredDidRejected(req.args)
            "outlet_capability_parse" -> opOutletCapabilityParse(req.args)
            else -> return errResponse(
                req.id,
                type = "UnknownOp",
                code = "TEST-PARITY-1001",
                message = "unknown op: ${req.op}"
            )
        }
        okResponse(req.id, result)
    } catch (e: Throwable) {
        val message = e.message ?: e.toString()
        errResponse(
            req.id,
            type = e::class.simpleName ?: "Exception",
            code = extractScpCode(message),
            message = message
        )
    }
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

fun main() {
    // Emit a startup diagnostic in the same shape as the Bun runner.
    eprint("""{"event":"bridge_parity_runner_loaded","runner":"kotlin","bridge":"uniffi-kotlin"}""")

    val input = BufferedInputStream(System.`in`)
    val output = BufferedOutputStream(System.out)

    runBlocking {
        while (true) {
            val req = try {
                readFrame(input) ?: break // clean EOF
            } catch (e: RunnerProtocolError) {
                writeFrame(
                    output,
                    errResponse(
                        id = 0,
                        type = "FrameError",
                        code = "TEST-PARITY-1000",
                        message = e.message ?: "frame error"
                    )
                )
                continue
            }

            when (req.op) {
                "shutdown" -> {
                    writeFrame(output, okResponse(req.id, buildJsonObject { }))
                    return@runBlocking
                }
                "reset" -> {
                    // Per-op `Scp()` instances mean there are no module-level
                    // runner caches to clear. Respond ok for harness parity.
                    writeFrame(output, okResponse(req.id, buildJsonObject { }))
                    continue
                }
                else -> {
                    if (req.bridgeMode != "uniffi-kotlin") {
                        writeFrame(
                            output,
                            errResponse(
                                req.id,
                                type = "ProtocolError",
                                code = "TEST-PARITY-1003",
                                message = "kotlin runner only accepts bridgeMode=uniffi-kotlin, got: ${req.bridgeMode}"
                            )
                        )
                        continue
                    }
                    writeFrame(output, dispatch(req))
                }
            }
        }
    }
}
