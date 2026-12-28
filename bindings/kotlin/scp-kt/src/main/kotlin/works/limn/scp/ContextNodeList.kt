// ContextNodeList.kt — The node list a context founds with, and the read of
// it (spec 05 §5.12.3.5, §5.13.3; spec 09 §9.6.3). The UniFFI record carries
// the list as the JSON text `nodeListJson`, and the read returns JSON text;
// this file holds the SDK types and both encodings.

package works.limn.scp

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import uniffi.scp.ScpException

/**
 * A value no caller can construct. [ContextNodeList] takes a `vararg` of it
 * first, and Kotlin binds every parameter after a `vararg` by name only, so
 * `entries` and `bootstrap` cannot change places.
 */
class NamedArgumentsOnly private constructor()

/**
 * A node list: its entries and bootstrap URLs (spec 05 §5.12.3.5), the genesis
 * member `node_list` a context founded with it publishes. Both lists are passed
 * by name: `ContextNodeList(entries = ..., bootstrap = ...)`.
 *
 * [TypedContextParams] encodes it to `nodeListJson`. The create refuses a list
 * that breaks a rule of spec 09 §9.6.3 "The record" with
 * `ScpException.Validation` and the rule's code:
 *
 * - `entries` holds 3 to 16 URLs and `bootstrap` 1 to 15 (`SCP-VALID-7160`);
 * - a URL is at most 128 bytes long (`SCP-VALID-7161`);
 * - a URL is a node URL: scheme `ws` or `wss`, a path that ends in `/scp/v1`,
 *   and for `ws` a host that is an address literal (`SCP-VALID-7162`);
 * - a URL is written in its canonical form (spec 09 §9.18.2), such as a
 *   lowercase host and no default port (`SCP-VALID-7163`);
 * - an entry's host is no local address literal, such as `127.0.0.1`
 *   (`SCP-VALID-7164`);
 * - a bootstrap URL's host is a public address literal, never a host name
 *   (`SCP-VALID-7165`) and never a local address literal (`SCP-VALID-7166`);
 * - each list is in strictly ascending byte order, so no URL repeats
 *   (`SCP-VALID-7167` for a repeat, `SCP-VALID-7168` for the order);
 * - no two URLs of one list name one node: equal port, equal path and one
 *   host, such as `wss://8.8.8.8/scp/v1` and `ws://8.8.8.8:443/scp/v1`
 *   (`SCP-VALID-7169`).
 *
 * A URL holding a lone surrogate is refused with `SCP-VALID-7000`. The UniFFI
 * create names no template, so no template fixes the list here.
 *
 * A list that passes every rule:
 *
 * ```kotlin
 * val nodeList = ContextNodeList(
 *     entries = listOf(
 *         "wss://node00.example.com/scp/v1",
 *         "wss://node01.example.com/scp/v1",
 *         "wss://node02.example.com/scp/v1",
 *     ),
 *     bootstrap = listOf("ws://8.8.8.1/scp/v1"),
 * )
 * ```
 *
 * @property entries The entries, 3 to 16 node URLs.
 * @property bootstrap The bootstrap URLs, 1 to 15 node URLs whose host is a
 *   public address literal.
 */
class ContextNodeList(
    vararg namedArgumentsOnly: NamedArgumentsOnly,
    val entries: List<String>,
    val bootstrap: List<String>,
) {
    init {
        require(namedArgumentsOnly.isEmpty()) { "ContextNodeList takes entries and bootstrap by name only" }
    }

    override fun equals(other: Any?): Boolean {
        if (other !is ContextNodeList) return false
        return entries == other.entries && bootstrap == other.bootstrap
    }

    override fun hashCode(): Int = 31 * entries.hashCode() + bootstrap.hashCode()

    override fun toString(): String = "ContextNodeList(entries=$entries, bootstrap=$bootstrap)"

    /**
     * The JSON text of the object of `entries` and `bootstrap` the UniFFI
     * member `nodeListJson` carries. Every surrogate code unit is written as a
     * `\uXXXX` escape, so a lone surrogate reaches the bridge as an escape it
     * refuses with `SCP-VALID-7000` instead of a replacement character.
     */
    internal fun jsonText(): String =
        buildString {
            append("{\"bootstrap\":")
            appendJsonStrings(bootstrap)
            append(",\"entries\":")
            appendJsonStrings(entries)
            append('}')
        }
}

/** What [SCP.contextNodeList] reads for one context. */
data class ContextNodeLists(
    /** The genesis member `node_list` decoded from the context's `c`, or `null`. */
    val genesis: ContextNodeList?,
    /** The governance state's `node_list`, the list in force, or `null`. */
    val inForce: ContextNodeList?,
    /** `params_hash`, SHA-256 of `c`, as lowercase hexadecimal. */
    val paramsHash: String,
) {
    internal companion object {
        /**
         * Decodes the JSON text the bridge's `contextNodeList` returns.
         *
         * @throws ScpException.Validation with `SCP-VALID-7000` when the text
         *   is not that JSON.
         */
        fun fromBridge(json: String): ContextNodeLists {
            val body =
                try {
                    Json.parseToJsonElement(json) as? JsonObject
                } catch (_: SerializationException) {
                    null
                } ?: throw unreadableRead("is not a JSON object")
            val hash =
                (body["params_hash"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?: throw unreadableRead("has no string params_hash")
            return ContextNodeLists(
                genesis = listFrom(body["genesis"], "genesis"),
                inForce = listFrom(body["in_force"], "in_force"),
                paramsHash = hash,
            )
        }

        private fun listFrom(
            value: JsonElement?,
            name: String,
        ): ContextNodeList? {
            if (value == null || value is JsonNull) return null
            val list = value as? JsonObject ?: throw unreadableRead("member $name is not an object")

            fun urls(key: String): List<String> =
                (list[key] as? JsonArray)?.map { url ->
                    (url as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?: throw unreadableRead("member $name.$key holds a non-string")
                } ?: throw unreadableRead("member $name has no array $key")
            return ContextNodeList(entries = urls("entries"), bootstrap = urls("bootstrap"))
        }

        private fun unreadableRead(why: String): ScpException.Validation =
            ScpException.Validation(msg = "the contextNodeList JSON $why", code = "SCP-VALID-7000")
    }
}

private const val HEX = 16

private fun StringBuilder.appendJsonStrings(values: List<String>) {
    append('[')
    values.forEachIndexed { index, value ->
        if (index > 0) append(',')
        append('"')
        for (unit in value) {
            when {
                unit == '"' -> {
                    append("\\\"")
                }

                unit == '\\' -> {
                    append("\\\\")
                }

                unit < ' ' || Character.isSurrogate(unit) -> {
                    append("\\u").append(unit.code.toString(HEX).padStart(4, '0'))
                }

                else -> {
                    append(unit)
                }
            }
        }
        append('"')
    }
    append(']')
}
