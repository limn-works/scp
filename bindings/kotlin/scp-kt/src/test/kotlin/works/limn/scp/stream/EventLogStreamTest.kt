// EventLogStreamTest.kt — JUnit 5 tests for the cold event-log flow's paging loop (SCP-116)
// Provenance: SCP-116 criterion 1, ADR-028 (Kotlin SDK)
//
// The query function stands in for the bridge's `event_log_query`, which is the far side of the
// boundary; EventLogStreamFfiTest drives the same flow against the real bridge.

package works.limn.scp.stream

import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Test
import uniffi.scp.Event
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class EventLogStreamTest {
    /** A log of [count] events with sequences 0 until [count], answered the way the bridge filters. */
    private class FakeLog(
        count: Int,
    ) {
        val events = (0 until count).map { event(it.toULong()) }
        val filters = mutableListOf<JsonObject>()

        suspend fun query(filterJson: String): List<Event> {
            val filter = Json.parseToJsonElement(filterJson).jsonObject
            filters += filter
            val after = filter["after_sequence"]?.jsonPrimitive?.content?.toULong()
            val limit =
                filter
                    .getValue("limit")
                    .jsonPrimitive.content
                    .toInt()
            return events.filter { after == null || it.sequence > after }.take(limit)
        }
    }

    @Test
    fun `the flow walks every page by after_sequence and ends after a short page`() {
        runTest {
            val log = FakeLog(count = 5)

            val got = pagedEventLog(EventLogStreamFilter(), pageSize = 2, query = log::query).toList()

            assertEquals(log.events, got)
            assertEquals(listOf(null, "1", "3"), log.filters.map { it["after_sequence"]?.jsonPrimitive?.content })
            assertEquals(listOf("2", "2", "2"), log.filters.map { it.getValue("limit").jsonPrimitive.content })
        }
    }

    @Test
    fun `a full last page costs one more query that returns nothing`() {
        runTest {
            val log = FakeLog(count = 4)

            val got = pagedEventLog(EventLogStreamFilter(), pageSize = 2, query = log::query).toList()

            assertEquals(log.events, got)
            assertEquals(3, log.filters.size)
        }
    }

    @Test
    fun `a page that does not move past the cursor ends the flow`() {
        runTest {
            // The bridge's fallback answers every query with one LogSummary event whatever
            // after_sequence says; a loop that trusted the page would ask again forever.
            val summary = event(sequence = 3uL, type = "LogSummary")
            var queries = 0

            val got =
                pagedEventLog(EventLogStreamFilter(), pageSize = 1) {
                    queries++
                    listOf(summary)
                }.toList()

            assertEquals(listOf(summary), got)
            assertEquals(2, queries)
        }
    }

    // The bridge's fallback answers a filtered query that matches no stored event with one
    // LogSummary event; the flow emitted it although the filter excludes it.
    @Test
    fun `the flow emits no LogSummary event the caller's filter excludes`() {
        runTest {
            val summary = event(sequence = 3uL, type = "LogSummary")
            val excluding =
                listOf(
                    EventLogStreamFilter(eventType = "MemberJoined"),
                    EventLogStreamFilter(actorDid = "did:dht:alice"),
                    EventLogStreamFilter(beforeSequence = 3uL),
                )
            for (filter in excluding) {
                val got = pagedEventLog(filter, pageSize = 1) { listOf(summary.copy(actorDid = "")) }.toList()
                assertEquals(emptyList(), got, "$filter")
            }
        }
    }

    @Test
    fun `the caller's filter fields reach every page and the walk starts after afterSequence`() {
        runTest {
            val log = FakeLog(count = 6)
            val filter =
                EventLogStreamFilter(
                    eventType = "MemberJoined",
                    actorDid = "did:dht:alice",
                    afterSequence = 2uL,
                    beforeSequence = 18446744073709551615uL,
                )

            val got = pagedEventLog(filter, pageSize = 10, query = log::query).toList()

            assertEquals(log.events.drop(3), got)
            val sent = log.filters.single()
            assertEquals("MemberJoined", sent.getValue("event_type").jsonPrimitive.content)
            assertEquals("did:dht:alice", sent.getValue("actor_did").jsonPrimitive.content)
            assertEquals("2", sent.getValue("after_sequence").jsonPrimitive.content)
            // The full u64 maximum crosses as an unquoted integer, never as a negative Long.
            assertEquals(
                """"before_sequence":18446744073709551615""",
                Regex(""""before_sequence":[^,}]*""").find(eventLogPageFilterJson(filter, null, 10))?.value,
            )
        }
    }

    @Test
    fun `the flow queries nothing until collected and nothing after its collector stops`() {
        runTest {
            val log = FakeLog(count = 10)
            val flow = pagedEventLog(EventLogStreamFilter(), pageSize = 2, query = log::query)

            assertEquals(0, log.filters.size)

            val got = flow.take(3).toList()

            assertEquals(log.events.take(3), got)
            assertEquals(2, log.filters.size)
        }
    }

    @Test
    fun `a page size below one is refused at the call`() {
        assertFailsWith<IllegalArgumentException> {
            pagedEventLog(EventLogStreamFilter(), pageSize = 0) { emptyList() }
        }
    }
}

private fun event(
    sequence: ULong,
    type: String = "MemberJoined",
): Event =
    Event(
        eventType = type,
        actorDid = "did:dht:alice",
        timestamp = 1_700_000_000uL + sequence,
        payloadJson = "{}",
        sequence = sequence,
    )
