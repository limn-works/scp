// Errors.kt — the spec 05 §5.4.4 outlet error taxonomy for the Kotlin SDK
// (SCP-OUT-031): the sealed `OutletError` with one child per §5.4.4 class, the
// typed retry policy, per-class detail and cross-context hop, the PII redactor
// that produces every outlet error's developer-facing message, the
// `CatalogKey` newtype, and the mapper that turns a UniFFI outlet error into
// the child whose class owns its code.
//
// The descriptor codec (the JSON object form of
// `tests/conformance/vectors/outlet_error_fixtures.json`) lives in
// OutletErrorDescriptor.kt.
//
// Provenance: spec 05 §5.4.4 "Outlet Error Taxonomy" (class table, code ranges,
// slugs, per-class detail, retry guidance, cross-context wrapping),
// `crates/scp-protocol/src/context/outlets/errors.rs` (`OutletErrorClass`,
// `RetryPolicy`, `ContextHop`, `DetailBody`, `CatalogKey::try_new`),
// SCP-OUT-031, ADR-028 (Kotlin SDK).

package works.limn.scp

import kotlinx.serialization.json.JsonObject
import uniffi.scp.ScpException

/** The §5.4.4 outlet code form, `SCP-OUTLET-` followed by four decimal digits. */
private val OUTLET_CODE = Regex("SCP-OUTLET-([0-9]{4})")

/** The §5.4.4 catalog-key and slug regex; [isCatalogKey] adds the byte cap. */
private val CATALOG_KEY = Regex("[a-z][a-z0-9-]{0,63}(\\.[a-z][a-z0-9-]{0,63})*")

/** A 16-byte `pad_nonce` as lowercase hex. */
private val PAD_NONCE_HEX = Regex("[0-9a-f]{32}")

/** 32 bytes as lowercase hex: a `registration_event_id`, and a source-chain hop's `context_id`. */
private val HEX_32_BYTES = Regex("[0-9a-f]{64}")

/** A source-chain hop's `wrapped_code`: a §5.4.4 code of the `SCP-OUTLET-6100..6199` sub-block. */
private val HOP_WRAPPED_CODE = Regex("SCP-OUTLET-(61[0-9]{2})")

/**
 * The 15 allocated §5.4.4 codes, `ALL_CODES` in
 * `crates/scp-protocol/src/context/outlets/error_codes.rs`. A bridge text
 * becomes one of the eight children only for a code in this set.
 */
private val ALLOCATED_OUTLET_CODES =
    setOf(
        "SCP-OUTLET-6100",
        "SCP-OUTLET-6101",
        "SCP-OUTLET-6110",
        "SCP-OUTLET-6114",
        "SCP-OUTLET-6115",
        "SCP-OUTLET-6120",
        "SCP-OUTLET-6130",
        "SCP-OUTLET-6131",
        "SCP-OUTLET-6132",
        "SCP-OUTLET-6133",
        "SCP-OUTLET-6135",
        "SCP-OUTLET-6140",
        "SCP-OUTLET-6150",
        "SCP-OUTLET-6160",
        "SCP-OUTLET-6170",
    )

/**
 * A DID, `did:<method>:<method-specific id>`, the SCP-OUT-031 identifier
 * redaction pattern. Linear in the text: a match starts only at a `did:`
 * literal, the method run holds no `:` so it ends before the next `did:`
 * begins, and a match consumes its id run.
 */
private val DID = Regex("did:[a-z0-9]+:[A-Za-z0-9._:%-]+")

/** `[A-Za-z]`. */
private fun isAsciiLetter(c: Char): Boolean = c in 'A'..'Z' || c in 'a'..'z'

/** `[A-Za-z0-9.-]`, a character of an email's domain. */
private fun isEmailDomainChar(c: Char): Boolean = isAsciiLetter(c) || c in '0'..'9' || c == '.' || c == '-'

/** `[A-Za-z0-9._%+-]`, a character of an email's local part. */
private fun isEmailLocalChar(c: Char): Boolean = isEmailDomainChar(c) || c == '_' || c == '%' || c == '+'

/**
 * The end of the email whose domain starts at [start] (just after its `@`),
 * or `-1`. The domain is the longest `[A-Za-z0-9.-]+\.[A-Za-z]{2,}` prefix of
 * the run of domain characters at [start]: the run's last `.` that has a
 * character before it in the run and two letters after it, then every letter
 * that follows. One backward pass over the run.
 */
private fun emailDomainEnd(
    text: String,
    start: Int,
): Int {
    var run = start
    while (run < text.length && isEmailDomainChar(text[run])) {
        run++
    }
    val dot =
        (run - 3 downTo start + 1).firstOrNull {
            text[it] == '.' && isAsciiLetter(text[it + 1]) && isAsciiLetter(text[it + 2])
        } ?: return -1
    var end = dot + 1
    while (end < run && isAsciiLetter(text[end])) {
        end++
    }
    return end
}

/**
 * [text] with every match of the SCP-OUT-031 email pattern
 * `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}` replaced by [PII_REDACTED],
 * leftmost first, as the regular expression replaces them. One forward pass,
 * so the time is linear in the length of [text]: the regular expression itself
 * backtracks over every start in a long run of local-part characters.
 */
private fun redactEmails(text: String): String {
    val out = StringBuilder(text.length)
    var kept = 0
    var i = 0
    while (i < text.length) {
        if (!isEmailLocalChar(text[i])) {
            i++
            continue
        }
        val localStart = i
        while (i < text.length && isEmailLocalChar(text[i])) {
            i++
        }
        val end = if (i < text.length && text[i] == '@') emailDomainEnd(text, i + 1) else -1
        if (end >= 0) {
            out.append(text, kept, localStart).append(PII_REDACTED)
            kept = end
            i = end
        }
    }
    return out.append(text, kept, text.length).toString()
}

/**
 * The surface every bridge gives an outlet error, the display of the Rust
 * `ContextError::Outlet`: `[<code>] <class>: <slug>`. It is matched against
 * the whole text (`matchEntire`), and [isCatalogKey] then checks the slug
 * group, so text before or after the surface yields the generic error.
 */
private val BRIDGE_OUTLET_SURFACE = Regex("\\[(SCP-OUTLET-[0-9]{4})] ([a-z]+): (.+)")

/** What [redactPii] writes in place of an email or a DID. */
public const val PII_REDACTED: String = "[redacted]"

/** The byte cap on a [CatalogKey] (and on a slug), `CATALOG_KEY_MAX_BYTES` in errors.rs. */
public const val CATALOG_KEY_MAX_BYTES: Int = 256

/** The most hops a §5.4.4 source chain holds, `MAX_TRAIL_PAD_DEPTH` in errors.rs. */
public const val OUTLET_SOURCE_CHAIN_MAX_HOPS: Int = 16

/** The UTF-8 byte cap on an outlet error's message and on each string of its detail. */
public const val OUTLET_TEXT_MAX_BYTES: Int = 1024

/** The validation code every [MalformedOutletErrorDescriptor] carries (`.docs/standards/sdk-common.md`). */
public const val OUTLET_DESCRIPTOR_REFUSAL_CODE: String = "SCP-VALID-7005"

private const val CODE_PROTOCOL_VIOLATION = "SCP-OUTLET-6100"
private const val CODE_PROTOCOL_SESSION = "SCP-OUTLET-6101"
private const val CODE_INPUT_VIOLATION = "SCP-OUTLET-6120"
private const val CODE_EXECUTION_CREDIT = "SCP-OUTLET-6131"
private const val NANOS_PER_SECOND = 1_000_000_000u
private const val PANIC_LOCATION_HASH_LEN = 32

/**
 * Replaces every email address and every DID in [text] with [PII_REDACTED].
 *
 * Every [OutletError]'s [OutletError.message] and `toString()` pass through
 * this function, so a log line that prints an outlet error prints no email and
 * no identifier. The SCP-OUT-031 patterns: an email matches
 * `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`, and a DID matches
 * `did:[a-z0-9]+:[A-Za-z0-9._:%-]+`.
 */
public fun redactPii(text: String): String = DID.replace(redactEmails(text), PII_REDACTED)

/** `true` when [raw] matches the §5.4.4 catalog-key regex and is at most [CATALOG_KEY_MAX_BYTES] bytes. */
internal fun isCatalogKey(raw: String): Boolean {
    // A string of more than 256 UTF-16 units is more than 256 UTF-8 bytes, and a
    // string the regex accepts is ASCII, so its unit count is its byte count.
    return raw.length <= CATALOG_KEY_MAX_BYTES && CATALOG_KEY.matches(raw)
}

private fun outletCodeNumber(code: String): Int? =
    OUTLET_CODE
        .matchEntire(code)
        ?.groupValues
        ?.get(1)
        ?.toInt()

/** Throws [MalformedOutletErrorDescriptor] for [field]; one throw site keeps every caller's throw count at zero. */
internal fun rejectOutletErrorField(
    field: String,
    reason: String,
): Nothing = throw MalformedOutletErrorDescriptor(field, reason)

/**
 * `true` when [text] is more than [OUTLET_TEXT_MAX_BYTES] UTF-8 bytes. A string
 * of more UTF-16 units than the cap is over it, since every unit encodes to at
 * least one byte, so a long string is refused without being encoded.
 */
private fun exceedsTextCap(text: String): Boolean =
    text.length > OUTLET_TEXT_MAX_BYTES || text.encodeToByteArray().size > OUTLET_TEXT_MAX_BYTES

/** Refuses [text], the value at [field], when it exceeds [OUTLET_TEXT_MAX_BYTES] UTF-8 bytes. */
private fun requireBoundedText(
    field: String,
    text: String,
) {
    if (exceedsTextCap(text)) {
        rejectOutletErrorField(field, "expected at most $OUTLET_TEXT_MAX_BYTES UTF-8 bytes")
    }
}

/** The rule [chain] breaks: more than [OUTLET_SOURCE_CHAIN_MAX_HOPS] hops, or a hop whose index is not its slot. */
private fun sourceChainProblem(chain: List<OutletContextHop>): Pair<String, String>? {
    if (chain.size > OUTLET_SOURCE_CHAIN_MAX_HOPS) {
        return "source_chain" to "expected at most $OUTLET_SOURCE_CHAIN_MAX_HOPS hops, got ${chain.size}"
    }
    val misplaced = chain.withIndex().firstOrNull { (slot, hop) -> hop.hopIndex.toInt() != slot } ?: return null
    return "source_chain[${misplaced.index}].hop_index" to
        "expected the hop's slot ${misplaced.index}, got ${misplaced.value.hopIndex}"
}

// ---------------------------------------------------------------------------
// Typed refusals
// ---------------------------------------------------------------------------

/**
 * An outlet error value that breaks a §5.4.4 rule: a malformed code or slug, a
 * class that does not own the code's range, a `detail` whose shape the class
 * does not take, a malformed retry delay, `pad_nonce` or
 * `registration_event_id`, or a descriptor key that is missing, mistyped or
 * unknown.
 *
 * It also covers the descriptor caps of `.docs/standards/sdk-common.md`: a
 * source chain over [OUTLET_SOURCE_CHAIN_MAX_HOPS] hops, a hop whose
 * `hop_index` is not its slot, a `wrapped_code` outside `SCP-OUTLET-6100..6199`, a
 * `context_id` that is not 64 lowercase hex digits, a message or detail string
 * over [OUTLET_TEXT_MAX_BYTES] UTF-8 bytes, and a backoff whose `min` exceeds
 * its `max`.
 *
 * [OutletError.fromDescriptor] raises it, and so does every constructor of the
 * outlet error types, so no instance that breaks a rule exists. Every refusal
 * carries [code], [OUTLET_DESCRIPTOR_REFUSAL_CODE].
 */
public class MalformedOutletErrorDescriptor(
    /** The descriptor path of the rejected value, for example `detail.shape`. */
    public val field: String,
    /** Which rule the value broke. */
    public val reason: String,
) : Exception("[$OUTLET_DESCRIPTOR_REFUSAL_CODE] outlet error field '$field' rejected: $reason") {
    /** The validation code, always [OUTLET_DESCRIPTOR_REFUSAL_CODE]. */
    public val code: String get() = OUTLET_DESCRIPTOR_REFUSAL_CODE
}

/**
 * A string that [CatalogKey] refuses: it fails the §5.4.4 regex
 * `^[a-z][a-z0-9-]{0,63}(\.[a-z][a-z0-9-]{0,63})*$` or exceeds
 * [CATALOG_KEY_MAX_BYTES] bytes. The Kotlin form of the Rust
 * `CatalogKeyError::Malformed`.
 */
public class MalformedCatalogKey(
    /** The refused string. */
    public val key: String,
) : Exception(
        "malformed catalog key \"$key\": it must match ^[a-z][a-z0-9-]{0,63}(\\.[a-z][a-z0-9-]{0,63})*\$ " +
            "and be at most $CATALOG_KEY_MAX_BYTES bytes",
    )

/**
 * A §5.4.1 message-catalog key, validated exactly as the Rust
 * `CatalogKey::try_new` validates it. The constructor is the validating
 * factory: `CatalogKey("execution.timeout")` returns the key, and a string the
 * Rust constructor refuses raises [MalformedCatalogKey], so no unvalidated
 * `CatalogKey` exists.
 */
@JvmInline
public value class CatalogKey(
    /** The validated key. */
    public val raw: String,
) {
    init {
        if (!isCatalogKey(raw)) {
            throw MalformedCatalogKey(raw)
        }
    }
}

// ---------------------------------------------------------------------------
// Class, detail, retry, hop
// ---------------------------------------------------------------------------

/**
 * The `shape` tag of a §5.4.4 per-class `detail` ([OutletErrorDetail.shape]),
 * as `DetailBody` in errors.rs tags it on the wire.
 */
public enum class OutletErrorDetailShape(
    /** The wire tag. */
    public val wire: String,
) {
    PROTOCOL("protocol"),
    AUTHORIZATION("authorization"),
    FIELD_VIOLATION("field-violation"),
    EXECUTION_TIMEOUT("execution-timeout"),
    EXECUTION_PANIC("execution-panic"),
    ECONOMIC_INSUFFICIENT("economic-insufficient"),
    ECONOMIC_ADAPTER("economic-adapter"),
    TRANSPORT_RATE_LIMIT("transport-rate-limit"),
    TRANSPORT_RELAY("transport-relay"),
    GOVERNANCE("governance"),
    ;

    public companion object {
        /** The shape whose wire tag is [wire], or `null` for an unknown tag. */
        public fun fromWire(wire: String): OutletErrorDetailShape? = entries.firstOrNull { it.wire == wire }
    }
}

/**
 * The eight §5.4.4 root classes of an outlet error. Each owns ten codes of the
 * `SCP-OUTLET-6100..6179` block, starting at [codeFloor], and takes the detail
 * shapes in [allowedDetailShapes] (`OutletErrorClass::expected_detail` in
 * errors.rs). On the wire a class is its [wire] name.
 */
public enum class OutletErrorClass(
    /** The lowercase wire name. */
    public val wire: String,
    /** The lowest code number the class owns; it owns `codeFloor..codeFloor + 9`. */
    public val codeFloor: Int,
    /** The `detail` shapes the §5.4.4 per-class table gives the class. */
    public val allowedDetailShapes: Set<OutletErrorDetailShape>,
) {
    PROTOCOL("protocol", 6100, setOf(OutletErrorDetailShape.PROTOCOL)),
    AUTHORIZATION("authorization", 6110, setOf(OutletErrorDetailShape.AUTHORIZATION)),
    INPUT("input", 6120, setOf(OutletErrorDetailShape.FIELD_VIOLATION)),
    EXECUTION(
        "execution",
        6130,
        setOf(OutletErrorDetailShape.EXECUTION_TIMEOUT, OutletErrorDetailShape.EXECUTION_PANIC),
    ),
    OUTPUT("output", 6140, setOf(OutletErrorDetailShape.FIELD_VIOLATION)),
    ECONOMIC(
        "economic",
        6150,
        setOf(OutletErrorDetailShape.ECONOMIC_INSUFFICIENT, OutletErrorDetailShape.ECONOMIC_ADAPTER),
    ),
    TRANSPORT(
        "transport",
        6160,
        setOf(OutletErrorDetailShape.TRANSPORT_RATE_LIMIT, OutletErrorDetailShape.TRANSPORT_RELAY),
    ),
    GOVERNANCE("governance", 6170, setOf(OutletErrorDetailShape.GOVERNANCE)),
    ;

    /** `true` when [code] is a well-formed `SCP-OUTLET-NNNN` code inside this class's ten-code range. */
    public fun ownsCode(code: String): Boolean = outletCodeNumber(code)?.let { it - codeFloor in 0..9 } ?: false

    public companion object {
        /** The class whose wire name is [wire], or `null` for any other string. */
        public fun fromWire(wire: String): OutletErrorClass? = entries.firstOrNull { it.wire == wire }

        /** The class that owns [code], or `null` for a malformed code or one outside `SCP-OUTLET-6100..6179`. */
        public fun forCode(code: String): OutletErrorClass? = entries.firstOrNull { it.ownsCode(code) }
    }
}

/** The relay URL category of a Transport-class detail; §5.4.4 never carries the raw URL. */
public enum class OutletRelayUrlKind(
    /** The wire name. */
    public val wire: String,
) {
    WSS("wss"),
    WS_LOOPBACK("ws-loopback"),
    UNKNOWN("unknown"),
    ;

    public companion object {
        /** The kind whose wire name is [wire], or `null` for any other string. */
        public fun fromWire(wire: String): OutletRelayUrlKind? = entries.firstOrNull { it.wire == wire }
    }
}

/**
 * The typed §5.4.4 per-class `detail` of an outlet error, one child per
 * `DetailBody` variant in errors.rs. The set is closed, so no free-form detail
 * exists. [OutletError] refuses a detail whose [shape] its class does not take.
 */
public sealed class OutletErrorDetail {
    /** The wire `shape` tag of this detail. */
    public abstract val shape: OutletErrorDetailShape

    /** Protocol class: the violated rule. */
    public data class Protocol(
        public val rule: String,
    ) : OutletErrorDetail() {
        init {
            requireBoundedText("detail.rule", rule)
        }

        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.PROTOCOL
    }

    /** Authorization class: the denied capability. */
    public data class Authorization(
        public val capability: String,
    ) : OutletErrorDetail() {
        init {
            requireBoundedText("detail.capability", capability)
        }

        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.AUTHORIZATION
    }

    /** Input and Output classes: a JSON Pointer into the payload and the violation tag. */
    public data class FieldViolation(
        public val fieldPath: String,
        public val violation: String,
    ) : OutletErrorDetail() {
        init {
            requireBoundedText("detail.field_path", fieldPath)
            requireBoundedText("detail.violation", violation)
        }

        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.FIELD_VIOLATION
    }

    /** Execution class, timeouts: the elapsed milliseconds, a `u64`. */
    public data class ExecutionTimeout(
        public val elapsedMs: ULong,
    ) : OutletErrorDetail() {
        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.EXECUTION_TIMEOUT
    }

    /**
     * Execution class, handler panics: the 32-byte SHA-256 of a stable
     * panic-location identifier.
     *
     * @throws MalformedOutletErrorDescriptor when [panicLocationHash] does not hold 32 bytes.
     */
    public data class ExecutionPanic(
        public val panicLocationHash: List<UByte>,
    ) : OutletErrorDetail() {
        init {
            if (panicLocationHash.size != PANIC_LOCATION_HASH_LEN) {
                rejectOutletErrorField("detail.panic_location_hash", "expected 32 bytes, got ${panicLocationHash.size}")
            }
        }

        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.EXECUTION_PANIC
    }

    /** Economic class, insufficient funds: the amount needed, a `u64`, and its currency. */
    public data class EconomicInsufficient(
        public val needed: ULong,
        public val currency: String,
    ) : OutletErrorDetail() {
        init {
            requireBoundedText("detail.currency", currency)
        }

        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.ECONOMIC_INSUFFICIENT
    }

    /** Economic class, adapter failures: the failing payment adapter's id. */
    public data class EconomicAdapter(
        public val adapterId: String,
    ) : OutletErrorDetail() {
        init {
            requireBoundedText("detail.adapter_id", adapterId)
        }

        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.ECONOMIC_ADAPTER
    }

    /** Transport class, rate limits: the seconds until a call would be accepted, a `u32`. */
    public data class TransportRateLimit(
        public val retryAfterSecs: UInt,
    ) : OutletErrorDetail() {
        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.TRANSPORT_RATE_LIMIT
    }

    /** Transport class, relay failures: the relay URL category. */
    public data class TransportRelay(
        public val relayUrlKind: OutletRelayUrlKind,
    ) : OutletErrorDetail() {
        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.TRANSPORT_RELAY
    }

    /** Governance class: the governance action. */
    public data class Governance(
        public val action: String,
    ) : OutletErrorDetail() {
        init {
            requireBoundedText("detail.action", action)
        }

        override val shape: OutletErrorDetailShape get() = OutletErrorDetailShape.GOVERNANCE
    }
}

/**
 * A retry delay as the Rust `Duration` serializes it: whole seconds (a `u64`)
 * and the nanoseconds below one second.
 *
 * @throws MalformedOutletErrorDescriptor when [nanos] is one second or more.
 */
public data class OutletRetryDelay(
    public val secs: ULong,
    public val nanos: UInt,
) {
    init {
        if (nanos >= NANOS_PER_SECOND) {
            rejectOutletErrorField("retry.nanos", "expected fewer than 1000000000 nanoseconds, got $nanos")
        }
    }
}

/** The §5.4.4 retry guidance an outlet error carries, `RetryPolicy` in errors.rs. */
public sealed class OutletRetryPolicy {
    /** Permanent failure: retrying the same request reproduces the error. */
    public data object Never : OutletRetryPolicy()

    /** The operation is idempotent and the failure transient: retry at once. */
    public data object Immediate : OutletRetryPolicy()

    /** Retry after [delay]. */
    public data class After(
        public val delay: OutletRetryDelay,
    ) : OutletRetryPolicy()

    /**
     * Retry with a backoff curve the caller chooses between [min] and [max].
     *
     * @throws MalformedOutletErrorDescriptor when [min] is longer than [max].
     */
    public data class WithBackoff(
        public val min: OutletRetryDelay,
        public val max: OutletRetryDelay,
    ) : OutletRetryPolicy() {
        init {
            if (compareValuesBy(min, max, { it.secs }, { it.nanos }) > 0) {
                rejectOutletErrorField("retry.min", "expected a min no longer than the max")
            }
        }
    }
}

/**
 * One entry of an outlet error's §5.4.4 cross-context source chain (tag 8),
 * `ContextHop` in errors.rs: the context whose caller wrapped the error (32
 * bytes as 64 lowercase hex digits), the entry's slot (`0` is the outermost
 * caller's own context; [OutletErrorFields] checks that it equals the hop's
 * position), and the `SCP-OUTLET-6100..6199` code the error carried at that hop.
 *
 * @throws MalformedOutletErrorDescriptor when [contextId] is not 64 lowercase
 *   hex digits or [wrappedCode] is not `SCP-OUTLET-6100..6199`.
 */
public data class OutletContextHop(
    public val contextId: String,
    public val hopIndex: UShort,
    public val wrappedCode: String,
) {
    init {
        if (!HEX_32_BYTES.matches(contextId)) {
            rejectOutletErrorField("source_chain.context_id", "expected 64 lowercase hex digits")
        }
        if (!HOP_WRAPPED_CODE.matches(wrappedCode)) {
            rejectOutletErrorField("source_chain.wrapped_code", "expected a code in SCP-OUTLET-6100..6199")
        }
    }
}

/**
 * The field values of one outlet error, shared by every [OutletError] child.
 *
 * [unredactedMessage] is the developer-facing text as the producer wrote it.
 * It is internal: only the SDK's descriptor export, itself internal, writes it
 * back, and [OutletError.message] and every `toString()` print it through
 * [redactPii]. [retry], [sourceChain] and [envelope] are `null` when the
 * producer did not carry them: an error the bridge raised carries only its code
 * and the `[code] class: slug` text, and an error the SDK raised carries no
 * envelope nonce or registration id.
 *
 * @throws MalformedOutletErrorDescriptor when [code] is not `SCP-OUTLET-NNNN`,
 *   [slug] fails the §5.4.4 slug regex or byte cap, the message exceeds
 *   [OUTLET_TEXT_MAX_BYTES] UTF-8 bytes, or [sourceChain] holds more than
 *   [OUTLET_SOURCE_CHAIN_MAX_HOPS] hops or a hop whose index is not its slot.
 */
public data class OutletErrorFields(
    public val code: String,
    public val slug: String,
    public val retry: OutletRetryPolicy?,
    public val detail: OutletErrorDetail?,
    public val sourceChain: List<OutletContextHop>?,
    internal val unredactedMessage: String,
    public val envelope: OutletEnvelopeIds?,
) {
    init {
        val problem =
            when {
                outletCodeNumber(code) == null -> "code" to "expected SCP-OUTLET- and four digits, got \"$code\""
                !isCatalogKey(slug) -> "slug" to "\"$slug\" fails the §5.4.4 slug regex or the 256-byte cap"
                exceedsTextCap(unredactedMessage) -> "message" to "expected at most $OUTLET_TEXT_MAX_BYTES UTF-8 bytes"
                else -> sourceChain?.let(::sourceChainProblem)
            }
        problem?.let { (field, reason) -> rejectOutletErrorField(field, reason) }
    }

    /** Prints [unredactedMessage] through [redactPii]. */
    override fun toString(): String =
        "OutletErrorFields(code=$code, slug=$slug, retry=$retry, detail=$detail, sourceChain=$sourceChain, " +
            "message=${redactPii(unredactedMessage)}, envelope=$envelope)"
}

/**
 * The two identifiers a §5.4.4 wire envelope carries: [padNonce] (tag 11, 32
 * lowercase hex digits) and [registrationEventId] (the outlet registration's
 * event id, 64 lowercase hex digits).
 *
 * @throws MalformedOutletErrorDescriptor when either is not lowercase hex of
 *   its length.
 */
public data class OutletEnvelopeIds(
    public val padNonce: String,
    public val registrationEventId: String,
) {
    init {
        if (!PAD_NONCE_HEX.matches(padNonce)) {
            rejectOutletErrorField("pad_nonce", "expected 32 lowercase hex digits")
        }
        if (!HEX_32_BYTES.matches(registrationEventId)) {
            rejectOutletErrorField("registration_event_id", "expected 64 lowercase hex digits")
        }
    }
}

// ---------------------------------------------------------------------------
// The sealed hierarchy
// ---------------------------------------------------------------------------

/**
 * An outlet failure (spec 05 §5.4.4): exactly one of eight children, one per
 * [OutletErrorClass], each `Outlet`-prefixed so a `catch` never binds an
 * unrelated top-level transport or governance error.
 *
 * [message] (and `toString()`) is [OutletErrorFields.unredactedMessage] passed
 * through [redactPii]. Two outlet errors are equal when they are the same
 * child type and carry equal [fields].
 *
 * Build one from a descriptor with [fromDescriptor], or from a class and
 * fields with [of]; the SDK raises the child whose class owns the code when a
 * bridge call fails with an outlet error coded `SCP-OUTLET-6100..6179`.
 *
 * @throws MalformedOutletErrorDescriptor from every constructor when the class
 *   does not own [OutletErrorFields.code]'s range or the class does not take
 *   the detail's shape.
 */
public sealed class OutletError(
    /** The §5.4.4 class; fixed by the child type. */
    public val errorClass: OutletErrorClass,
    fields: OutletErrorFields,
) : Exception() {
    /** The error's field values. */
    public abstract val fields: OutletErrorFields

    init {
        val detailShape = fields.detail?.shape
        val floor = errorClass.codeFloor
        val problem =
            when {
                !errorClass.ownsCode(fields.code) -> {
                    "class" to "${errorClass.wire} owns SCP-OUTLET-$floor..${floor + 9}, not ${fields.code}"
                }

                detailShape != null && detailShape !in errorClass.allowedDetailShapes -> {
                    "detail.shape" to "${errorClass.wire} takes ${errorClass.allowedDetailShapes.map { it.wire }}, " +
                        "not ${detailShape.wire}"
                }

                else -> {
                    null
                }
            }
        problem?.let { (field, reason) -> rejectOutletErrorField(field, reason) }
    }

    /** The developer-facing message with every email and DID replaced by [PII_REDACTED]. */
    final override val message: String = redactPii(fields.unredactedMessage)

    /** The `SCP-OUTLET-NNNN` code. */
    public val code: String get() = fields.code

    /** The §5.4.4 slug. */
    public val slug: String get() = fields.slug

    /** The retry guidance, or `null` when the producer carried none. */
    public val retry: OutletRetryPolicy? get() = fields.retry

    /** The typed per-class detail, or `null` when the error carries none. */
    public val detail: OutletErrorDetail? get() = fields.detail

    /**
     * The cross-context source chain, outermost caller first: empty for an
     * error that crossed no context, and `null` when the producer carried no
     * chain, as the bridge text does not.
     */
    public val sourceChain: List<OutletContextHop>? get() = fields.sourceChain

    /**
     * Writes the error back as a descriptor in the `outlet_error_fixtures.json`
     * object form. Internal to the SDK and its tests, because the descriptor
     * holds the unredacted message.
     */
    internal fun toDescriptor(): JsonObject = encodeOutletErrorDescriptor(this)

    final override fun toString(): String = "${javaClass.simpleName}(code=$code, slug=$slug, message=$message)"

    final override fun equals(other: Any?): Boolean =
        other is OutletError && other.javaClass == javaClass && other.fields == fields

    final override fun hashCode(): Int = 31 * javaClass.hashCode() + fields.hashCode()

    public companion object {
        /**
         * Builds an outlet error from one descriptor in the
         * `outlet_error_fixtures.json` object form. The keys `name`,
         * `malformed` and `supplementary` are fixture markers and are ignored.
         *
         * @throws MalformedOutletErrorDescriptor for a missing, mistyped or
         *   unknown key, a class that does not own the code's range, or a
         *   detail shape the class does not take.
         */
        public fun fromDescriptor(descriptor: JsonObject): OutletError = decodeOutletErrorDescriptor(descriptor)

        /** Builds the child of [errorClass] carrying [fields]. */
        public fun of(
            errorClass: OutletErrorClass,
            fields: OutletErrorFields,
        ): OutletError =
            when (errorClass) {
                OutletErrorClass.PROTOCOL -> OutletProtocolError(fields)
                OutletErrorClass.AUTHORIZATION -> OutletAuthorizationError(fields)
                OutletErrorClass.INPUT -> OutletInputError(fields)
                OutletErrorClass.EXECUTION -> OutletExecutionError(fields)
                OutletErrorClass.OUTPUT -> OutletOutputError(fields)
                OutletErrorClass.ECONOMIC -> OutletEconomicError(fields)
                OutletErrorClass.TRANSPORT -> OutletTransportError(fields)
                OutletErrorClass.GOVERNANCE -> OutletGovernanceError(fields)
            }
    }
}

/**
 * A Protocol-class outlet failure (`SCP-OUTLET-6100..6109`).
 *
 * An open class, not a data class, because Kotlin forbids extending a data
 * class and [StreamAlreadyClosed] extends this one; [OutletError]'s final
 * `equals` and `hashCode` give it the value equality the data-class children
 * have.
 */
public open class OutletProtocolError(
    final override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.PROTOCOL, fields)

/** An Authorization-class outlet failure (`SCP-OUTLET-6110..6119`). */
public data class OutletAuthorizationError(
    override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.AUTHORIZATION, fields)

/**
 * An Input-class outlet failure (`SCP-OUTLET-6120..6129`).
 *
 * An open class, not a data class, because Kotlin forbids extending a data
 * class and [InvalidGrant] extends this one; [OutletError]'s final `equals`
 * and `hashCode` give it the value equality the data-class children have.
 */
public open class OutletInputError(
    final override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.INPUT, fields)

/**
 * An Execution-class outlet failure (`SCP-OUTLET-6130..6139`).
 *
 * An open class, not a data class, because Kotlin forbids extending a data
 * class and [StreamGap] extends this one; [OutletError]'s final `equals` and
 * `hashCode` give it the value equality the data-class children have.
 */
public open class OutletExecutionError(
    final override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.EXECUTION, fields)

/** An Output-class outlet failure (`SCP-OUTLET-6140..6149`). */
public data class OutletOutputError(
    override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.OUTPUT, fields)

/** An Economic-class outlet failure (`SCP-OUTLET-6150..6159`). */
public data class OutletEconomicError(
    override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.ECONOMIC, fields)

/** A Transport-class outlet failure (`SCP-OUTLET-6160..6169`). */
public data class OutletTransportError(
    override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.TRANSPORT, fields)

/** A Governance-class outlet failure (`SCP-OUTLET-6170..6179`). */
public data class OutletGovernanceError(
    override val fields: OutletErrorFields,
) : OutletError(OutletErrorClass.GOVERNANCE, fields)

// ---------------------------------------------------------------------------
// The errors the SDK raises itself
// ---------------------------------------------------------------------------

/** The fields of an error the SDK raises itself: no detail, no source chain, no envelope nonce or registration id. */
internal fun sdkOutletErrorFields(
    code: String,
    slug: String,
    retry: OutletRetryPolicy,
    message: String,
    detail: OutletErrorDetail? = null,
): OutletErrorFields =
    OutletErrorFields(
        code = code,
        slug = slug,
        retry = retry,
        detail = detail,
        sourceChain = emptyList(),
        unredactedMessage = message,
        envelope = null,
    )

/**
 * A §5.4.4 `protocol.violation` (`SCP-OUTLET-6100`) the SDK's stream drain
 * raises: two concurrent drivers of one handle, or a stream that closed without
 * an `End` chunk.
 */
internal fun sdkProtocolViolation(message: String): OutletProtocolError =
    OutletProtocolError(
        sdkOutletErrorFields(CODE_PROTOCOL_VIOLATION, "protocol.violation", OutletRetryPolicy.Never, message),
    )

/**
 * A stream-credit grant outside the non-zero `u32` range, raised by [Credit]:
 * code `SCP-OUTLET-6120`, slug `input.invalid-grant` (spec 05 §5.4.4, an Input
 * range violation on a caller-supplied scalar).
 *
 * [grant] is a Kotlin [UInt], which already excludes negatives and values of
 * `2^32` or more, so `0` is the one value [Credit] refuses.
 */
public class InvalidGrant(
    /** The refused grant. */
    public val grant: UInt,
) : OutletInputError(
        sdkOutletErrorFields(
            code = CODE_INPUT_VIOLATION,
            slug = "input.invalid-grant",
            retry = OutletRetryPolicy.Never,
            message = "Credit must be a non-zero u32 in [1, 2^32), got $grant",
            detail = OutletErrorDetail.FieldViolation(fieldPath = "/grant", violation = "range"),
        ),
    )

/**
 * A control-plane call ([InvocationHandle.grantCredit] or
 * [InvocationHandle.cancel]) on a handle whose stream already reached a
 * terminal chunk (spec 05 §5.4.5, SCP-OUT-038): code `SCP-OUTLET-6101`, slug
 * `protocol.stream-already-closed`, the code the registry files that slug under.
 */
public class StreamAlreadyClosed(
    message: String,
) : OutletProtocolError(
        sdkOutletErrorFields(
            code = CODE_PROTOCOL_SESSION,
            slug = "protocol.stream-already-closed",
            retry = OutletRetryPolicy.Never,
            message = message,
        ),
    )

/**
 * A gap or regression in a stream's chunk sequence (spec 05 §5.4.5 "Ordering
 * and gaps"): code `SCP-OUTLET-6131`, slug `execution.stream-gap`, retry
 * `Immediate`, because §5.4.4 gives the receiver's cancel-and-rerun mitigation
 * the credit band's `Immediate` default.
 *
 * The [InvocationHandle] drain tracks the next expected sequence; on a chunk
 * that breaks it, the drain signs an `OutletCancel` through the bridge and
 * throws this error. A same-context stream flows over a lossless ordered
 * channel, so a production stream never gaps, and the check is defense in depth.
 */
public class StreamGap(
    message: String,
) : OutletExecutionError(
        sdkOutletErrorFields(
            code = CODE_EXECUTION_CREDIT,
            slug = "execution.stream-gap",
            retry = OutletRetryPolicy.Immediate,
            message = message,
        ),
    )

// ---------------------------------------------------------------------------
// Bridge error mapping
// ---------------------------------------------------------------------------

/**
 * The [OutletError] child for an outlet error a bridge raised, or `null` when
 * [error] stays the generic [ScpException.Outlet].
 *
 * A child exists only when the whole message is `[<code>] <class>: <slug>`
 * (`.docs/standards/sdk-common.md`, outlet error contract): the code equals
 * [error]'s code and is one of the 15 allocated codes, the class is the wire
 * name of the class that owns that code, and the slug matches the §5.4.4 slug
 * regex. The child carries that code and slug, [error] as its cause, and no
 * retry, detail, source chain or envelope ids, because the bridge text carries
 * none. Any other text yields `null`: the SDK reads no slug it cannot see.
 */
internal fun outletErrorFromBridge(error: ScpException.Outlet): OutletError? {
    val errorClass =
        OutletErrorClass.forCode(error.code)?.takeIf { error.code in ALLOCATED_OUTLET_CODES } ?: return null
    val (code, classWire, slug) = BRIDGE_OUTLET_SURFACE.matchEntire(error.msg)?.destructured ?: return null
    if (code != error.code || classWire != errorClass.wire || !isCatalogKey(slug)) {
        return null
    }
    val fields =
        OutletErrorFields(
            code = code,
            slug = slug,
            retry = null,
            detail = null,
            sourceChain = null,
            unredactedMessage = error.msg,
            envelope = null,
        )
    return OutletError.of(errorClass, fields).also { it.initCause(error) }
}

/**
 * [error] with its message passed through [redactPii], for the generic outlet
 * error and the three saga terminals; every other family is returned as is.
 *
 * When redaction changes the text, the generated exception is rebuilt with the
 * redacted message and the original stack trace, and the original, which holds
 * the unredacted text, is not attached as the cause. When it changes nothing,
 * [error] itself is returned.
 */
internal fun redactedBridgeError(error: ScpException): ScpException {
    val rebuilt =
        when (error) {
            is ScpException.Outlet -> {
                redactedOrNull(error.msg)?.let { ScpException.Outlet(msg = it, code = error.code) }
            }

            is ScpException.SagaAborted -> {
                redactedOrNull(error.msg)?.let {
                    ScpException.SagaAborted(msg = it, code = error.code, retryAfterMs = error.retryAfterMs)
                }
            }

            is ScpException.SagaNeedsRepair -> {
                redactedOrNull(error.msg)?.let {
                    ScpException.SagaNeedsRepair(msg = it, code = error.code, sagaId = error.sagaId)
                }
            }

            is ScpException.SagaBusy -> {
                redactedOrNull(error.msg)?.let {
                    ScpException.SagaBusy(msg = it, code = error.code, contendedContext = error.contendedContext)
                }
            }

            else -> {
                null
            }
        } ?: return error
    rebuilt.stackTrace = error.stackTrace
    return rebuilt
}

/** [text] through [redactPii], or `null` when it holds no email and no DID. */
private fun redactedOrNull(text: String): String? = redactPii(text).takeUnless { it == text }

/**
 * The exception the SDK raises for [error], a bridge failure: the [OutletError]
 * child [outletErrorFromBridge] maps an outlet error to, otherwise
 * [redactedBridgeError].
 */
internal fun translateBridgeError(error: ScpException): Exception =
    (error as? ScpException.Outlet)?.let(::outletErrorFromBridge) ?: redactedBridgeError(error)

/**
 * The exception the SDK raises for an outlet error coded [code] with message
 * [msg], as a stream's terminal `Error` chunk reports it: [translateBridgeError]
 * of the generated [ScpException.Outlet].
 */
internal fun outletBridgeError(
    code: String,
    msg: String,
): Exception = translateBridgeError(ScpException.Outlet(msg = msg, code = code))

/**
 * Runs [block], a bridge call, and rethrows an [ScpException] it raises through
 * [translateBridgeError]: an outlet error becomes its [OutletError] child or the
 * redacted generic [ScpException.Outlet], a saga terminal is redacted, and every
 * other exception propagates unchanged.
 */
internal inline fun <T> mapOutletBridgeErrors(block: () -> T): T =
    try {
        block()
    } catch (e: ScpException) {
        throw translateBridgeError(e)
    }
