// OutletErrorDescriptor.kt — reads and writes an [OutletError] as one
// descriptor of `tests/conformance/vectors/outlet_error_fixtures.json`
// (SCP-OUT-031): a JSON object with `code`, `slug`, `class`, `message`,
// `retry`, `detail`, `source_chain`, `pad_nonce` and `registration_event_id`.
//
// The descriptor is the fixture contract, not the §5.4.4 MessagePack envelope:
// its `message` is the developer-facing text the SDK reconstructs from the
// outlet's message catalog, where the wire carries an HMAC. A retry delay is a
// Rust `Duration` as serde writes it, `{secs, nanos}`, and a `detail` is a
// `DetailBody` tagged by `shape`. Every number keeps its full `u64` precision,
// because the decoder reads a number's decimal text and the encoder writes it
// back unquoted.
//
// Provenance: spec 05 §5.4.4, `crates/scp-protocol/src/context/outlets/errors.rs`,
// `crates/scp-testing/tests/integration/outlet_error_conformance.rs` (the Rust
// reading of the same descriptors), SCP-OUT-031.

@file:OptIn(ExperimentalSerializationApi::class)

package works.limn.scp

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.JsonUnquotedLiteral
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** The descriptor keys that carry an [OutletError] field. */
private val DESCRIPTOR_FIELD_KEYS =
    setOf(
        "code",
        "slug",
        "class",
        "message",
        "retry",
        "detail",
        "source_chain",
        "pad_nonce",
        "registration_event_id",
    )

/** The fixture marker keys a descriptor may carry and the decoder ignores. */
private val DESCRIPTOR_MARKER_KEYS = setOf("name", "malformed", "supplementary")

private val HOP_KEYS = setOf("context_id", "hop_index", "wrapped_code")
private val DELAY_KEYS = setOf("secs", "nanos")
private const val U8_MAX: ULong = 0xFFu
private const val U16_MAX: ULong = 0xFFFFu
private const val U32_MAX: ULong = 0xFFFF_FFFFu
private const val NANOS_MAX: ULong = 999_999_999u

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

internal fun decodeOutletErrorDescriptor(descriptor: JsonObject): OutletError {
    val unknown = (descriptor.keys - DESCRIPTOR_FIELD_KEYS - DESCRIPTOR_MARKER_KEYS).sorted()
    if (unknown.isNotEmpty()) {
        rejectOutletErrorField(unknown.first(), "not a descriptor key")
    }
    val classWire = descriptor.string("class", "class")
    val errorClass =
        OutletErrorClass.fromWire(classWire)
            ?: rejectOutletErrorField("class", "\"$classWire\" is not one of the eight §5.4.4 classes")
    val detail = descriptor["detail"]?.takeUnless { it is JsonNull }?.let { decodeDetail(it.asObject("detail")) }
    val fields =
        OutletErrorFields(
            code = descriptor.string("code", "code"),
            slug = descriptor.string("slug", "slug"),
            retry = decodeRetry(descriptor.required("retry", "retry").asObject("retry")),
            detail = detail,
            sourceChain = descriptor["source_chain"]?.let(::decodeSourceChain),
            unredactedMessage = descriptor.string("message", "message"),
            envelope =
                OutletEnvelopeIds(
                    padNonce = descriptor.string("pad_nonce", "pad_nonce"),
                    registrationEventId = descriptor.string("registration_event_id", "registration_event_id"),
                ),
        )
    return OutletError.of(errorClass, fields)
}

private fun decodeRetry(retry: JsonObject): OutletRetryPolicy {
    val policy = retry.string("policy", "retry.policy")
    return when (policy) {
        "never" -> {
            retry.exactly("retry", setOf("policy")).let { OutletRetryPolicy.Never }
        }

        "immediate" -> {
            retry.exactly("retry", setOf("policy")).let { OutletRetryPolicy.Immediate }
        }

        "after" -> {
            retry.exactly("retry", setOf("policy", "delay")).let {
                OutletRetryPolicy.After(decodeDelay(retry, "delay"))
            }
        }

        "with-backoff" -> {
            retry.exactly("retry", setOf("policy", "min", "max")).let {
                OutletRetryPolicy.WithBackoff(min = decodeDelay(retry, "min"), max = decodeDelay(retry, "max"))
            }
        }

        else -> {
            rejectOutletErrorField("retry.policy", "\"$policy\" is not never, immediate, after or with-backoff")
        }
    }
}

private fun decodeDelay(
    retry: JsonObject,
    key: String,
): OutletRetryDelay {
    val path = "retry.$key"
    val delay = retry.required(key, path).asObject(path).exactly(path, DELAY_KEYS)
    return OutletRetryDelay(
        secs = delay.unsigned("secs", "$path.secs", ULong.MAX_VALUE),
        nanos = delay.unsigned("nanos", "$path.nanos", NANOS_MAX).toUInt(),
    )
}

private fun decodeDetail(detail: JsonObject): OutletErrorDetail {
    val wire = detail.string("shape", "detail.shape")
    val shape =
        OutletErrorDetailShape.fromWire(wire)
            ?: rejectOutletErrorField("detail.shape", "\"$wire\" is not a §5.4.4 detail shape")
    return when (shape) {
        OutletErrorDetailShape.PROTOCOL -> {
            OutletErrorDetail.Protocol(detail.only("rule").string("rule", "detail.rule"))
        }

        OutletErrorDetailShape.AUTHORIZATION -> {
            OutletErrorDetail.Authorization(detail.only("capability").string("capability", "detail.capability"))
        }

        OutletErrorDetailShape.FIELD_VIOLATION -> {
            detail.only("field_path", "violation").let {
                OutletErrorDetail.FieldViolation(
                    fieldPath = it.string("field_path", "detail.field_path"),
                    violation = it.string("violation", "detail.violation"),
                )
            }
        }

        OutletErrorDetailShape.EXECUTION_TIMEOUT -> {
            OutletErrorDetail.ExecutionTimeout(
                detail.only("elapsed_ms").unsigned("elapsed_ms", "detail.elapsed_ms", ULong.MAX_VALUE),
            )
        }

        OutletErrorDetailShape.EXECUTION_PANIC -> {
            decodePanic(detail.only("panic_location_hash"))
        }

        OutletErrorDetailShape.ECONOMIC_INSUFFICIENT -> {
            detail.only("needed", "currency").let {
                OutletErrorDetail.EconomicInsufficient(
                    needed = it.unsigned("needed", "detail.needed", ULong.MAX_VALUE),
                    currency = it.string("currency", "detail.currency"),
                )
            }
        }

        OutletErrorDetailShape.ECONOMIC_ADAPTER -> {
            OutletErrorDetail.EconomicAdapter(detail.only("adapter_id").string("adapter_id", "detail.adapter_id"))
        }

        OutletErrorDetailShape.TRANSPORT_RATE_LIMIT -> {
            detail.only("retry_after_secs").let {
                OutletErrorDetail.TransportRateLimit(
                    it.unsigned("retry_after_secs", "detail.retry_after_secs", U32_MAX).toUInt(),
                )
            }
        }

        OutletErrorDetailShape.TRANSPORT_RELAY -> {
            decodeRelay(detail.only("relay_url_kind"))
        }

        OutletErrorDetailShape.GOVERNANCE -> {
            OutletErrorDetail.Governance(detail.only("action").string("action", "detail.action"))
        }
    }
}

private fun decodePanic(detail: JsonObject): OutletErrorDetail.ExecutionPanic {
    val path = "detail.panic_location_hash"
    val bytes =
        detail.required("panic_location_hash", path) as? JsonArray
            ?: rejectOutletErrorField(path, "expected an array")
    return OutletErrorDetail.ExecutionPanic(
        bytes.mapIndexed { index, byte -> byte.unsignedValue("$path[$index]", U8_MAX).toUByte() },
    )
}

private fun decodeRelay(detail: JsonObject): OutletErrorDetail.TransportRelay {
    val wire = detail.string("relay_url_kind", "detail.relay_url_kind")
    val kind =
        OutletRelayUrlKind.fromWire(wire)
            ?: rejectOutletErrorField("detail.relay_url_kind", "\"$wire\" is not wss, ws-loopback or unknown")
    return OutletErrorDetail.TransportRelay(kind)
}

/**
 * Reads `source_chain`. Each [OutletContextHop] checks its `context_id` and
 * `wrapped_code`, and [OutletErrorFields] checks the hop cap and that each
 * `hop_index` is its slot.
 */
private fun decodeSourceChain(chain: JsonElement): List<OutletContextHop> {
    val hops = chain as? JsonArray ?: rejectOutletErrorField("source_chain", "expected an array")
    if (hops.size > OUTLET_SOURCE_CHAIN_MAX_HOPS) {
        // Refused before any hop is built, so an oversized chain costs no allocation per hop.
        rejectOutletErrorField("source_chain", "expected at most $OUTLET_SOURCE_CHAIN_MAX_HOPS hops, got ${hops.size}")
    }
    return hops.mapIndexed { index, element ->
        val path = "source_chain[$index]"
        val hop = element.asObject(path).exactly(path, HOP_KEYS)
        OutletContextHop(
            contextId = hop.string("context_id", "$path.context_id"),
            hopIndex = hop.unsigned("hop_index", "$path.hop_index", U16_MAX).toUShort(),
            wrappedCode = hop.string("wrapped_code", "$path.wrapped_code"),
        )
    }
}

private fun JsonElement.asObject(path: String): JsonObject =
    this as? JsonObject ?: rejectOutletErrorField(path, "expected an object")

private fun JsonObject.required(
    key: String,
    path: String,
): JsonElement = this[key] ?: rejectOutletErrorField(path, "missing")

/** Refuses this object unless its keys are exactly [keys]. */
private fun JsonObject.exactly(
    path: String,
    keys: Set<String>,
): JsonObject {
    if (this.keys != keys) {
        rejectOutletErrorField(path, "expected exactly the keys ${keys.sorted()}, got ${this.keys.sorted()}")
    }
    return this
}

/** Refuses this `detail` unless its keys are exactly `shape` and [keys]. */
private fun JsonObject.only(vararg keys: String): JsonObject = exactly("detail", setOf("shape", *keys))

private fun JsonObject.string(
    key: String,
    path: String,
): String {
    val value = required(key, path) as? JsonPrimitive
    if (value == null || !value.isString) {
        rejectOutletErrorField(path, "expected a string")
    }
    return value.content
}

private fun JsonObject.unsigned(
    key: String,
    path: String,
    max: ULong,
): ULong = required(key, path).unsignedValue(path, max)

/** Reads a JSON number that is a decimal integer in `0..max`, from its text so a `u64` keeps every digit. */
private fun JsonElement.unsignedValue(
    path: String,
    max: ULong,
): ULong {
    val primitive = this as? JsonPrimitive
    val value = primitive?.takeUnless { it.isString || it is JsonNull }?.content?.toULongOrNull()
    if (value == null || value > max) {
        rejectOutletErrorField(path, "expected an unsigned integer no greater than $max")
    }
    return value
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

internal fun encodeOutletErrorDescriptor(error: OutletError): JsonObject {
    val fields = error.fields
    return buildJsonObject {
        put("code", fields.code)
        put("slug", fields.slug)
        put("class", error.errorClass.wire)
        put("message", fields.unredactedMessage)
        fields.retry?.let { put("retry", encodeRetry(it)) }
        fields.detail?.let { put("detail", encodeDetail(it)) }
        fields.sourceChain?.let { put("source_chain", JsonArray(it.map(::encodeHop))) }
        fields.envelope?.let {
            put("pad_nonce", it.padNonce)
            put("registration_event_id", it.registrationEventId)
        }
    }
}

/** A `u64` as an unquoted JSON number, written from its decimal text so no digit is lost. */
private fun unsignedJson(value: ULong): JsonPrimitive = JsonUnquotedLiteral(value.toString())

private fun encodeDelay(delay: OutletRetryDelay): JsonObject =
    buildJsonObject {
        put("secs", unsignedJson(delay.secs))
        put("nanos", unsignedJson(delay.nanos.toULong()))
    }

private fun encodeRetry(retry: OutletRetryPolicy): JsonObject =
    buildJsonObject {
        when (retry) {
            OutletRetryPolicy.Never -> {
                put("policy", "never")
            }

            OutletRetryPolicy.Immediate -> {
                put("policy", "immediate")
            }

            is OutletRetryPolicy.After -> {
                put("policy", "after")
                put("delay", encodeDelay(retry.delay))
            }

            is OutletRetryPolicy.WithBackoff -> {
                put("policy", "with-backoff")
                put("min", encodeDelay(retry.min))
                put("max", encodeDelay(retry.max))
            }
        }
    }

private fun encodeDetail(detail: OutletErrorDetail): JsonObject =
    buildJsonObject {
        put("shape", detail.shape.wire)
        when (detail) {
            is OutletErrorDetail.Protocol -> {
                put("rule", detail.rule)
            }

            is OutletErrorDetail.Authorization -> {
                put("capability", detail.capability)
            }

            is OutletErrorDetail.FieldViolation -> {
                put("field_path", detail.fieldPath)
                put("violation", detail.violation)
            }

            is OutletErrorDetail.ExecutionTimeout -> {
                put("elapsed_ms", unsignedJson(detail.elapsedMs))
            }

            is OutletErrorDetail.ExecutionPanic -> {
                put("panic_location_hash", JsonArray(detail.panicLocationHash.map { unsignedJson(it.toULong()) }))
            }

            is OutletErrorDetail.EconomicInsufficient -> {
                put("needed", unsignedJson(detail.needed))
                put("currency", detail.currency)
            }

            is OutletErrorDetail.EconomicAdapter -> {
                put("adapter_id", detail.adapterId)
            }

            is OutletErrorDetail.TransportRateLimit -> {
                put("retry_after_secs", unsignedJson(detail.retryAfterSecs.toULong()))
            }

            is OutletErrorDetail.TransportRelay -> {
                put("relay_url_kind", detail.relayUrlKind.wire)
            }

            is OutletErrorDetail.Governance -> {
                put("action", detail.action)
            }
        }
    }

private fun encodeHop(hop: OutletContextHop): JsonObject =
    buildJsonObject {
        put("context_id", hop.contextId)
        put("hop_index", unsignedJson(hop.hopIndex.toULong()))
        put("wrapped_code", hop.wrappedCode)
    }
