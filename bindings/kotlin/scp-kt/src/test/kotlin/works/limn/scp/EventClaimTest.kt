// Provenance: 07-trust-validation-and-capabilities.md §7.3.1; ADR-011
// criteria 3 to 5. The typed claim encodes to the bridge's claim JSON, with
// the head the caller supplies and u64 fields as JSON numbers.

package works.limn.scp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class EventClaimTest {
    private val root = "ab".repeat(32)

    @Test
    fun `an inclusion claim encodes its index and the caller's head`() {
        val json = Json.parseToJsonElement(EventClaim.Inclusion(3u, 7u, root).toJson()) as JsonObject
        assertEquals(
            mapOf(
                "type" to JsonPrimitive("inclusion"),
                "leaf_index" to JsonPrimitive(3),
                "tree_size" to JsonPrimitive(7),
                "root" to JsonPrimitive(root),
            ),
            json.toMap(),
        )
    }

    @Test
    fun `an absence claim encodes the event bytes and a u64 head above Long range`() {
        val size = ULong.MAX_VALUE
        val json = EventClaim.Absence("99c0", size, root).toJson()
        assertEquals(
            """{"type":"absence","event":"99c0","tree_size":18446744073709551615,"root":"$root"}""",
            json,
        )
    }
}
