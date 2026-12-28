// OutletNamespaceTest.kt — the registry verbs of `scp.outlets(handle, identity)`
// (SCP-OUT-006 criterion 23, SCP-OUT-017 criteria 5 and 8): each reaches its
// bridge call with the real arguments, `get` and `list` decode the terms JSON
// into `RegisteredOutlet` and refuse a malformed one, `registered_at` follows
// the one decimal-string rule and reaches `terms` as the parsed integer, and `update` and `deregister` make exactly one
// bridge call, the stub export that refuses with `SCP-OUTLET-6036`. The engine
// is OutletRecordingNativeScp, so the real SCP forwarders run and no native
// library is loaded.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import uniffi.scp.OutletKind
import uniffi.scp.ScpException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

class OutletNamespaceTest {
    @Test
    fun `register forwards the definition with its required kind to outletRegister`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())
            val definition = outletDefinition(name = "weather", kind = OutletKind.QUERY)

            val outletId: OutletId = bound.outlets.register(definition)

            assertEquals(OutletId(OutletRecordingNativeScp.REGISTERED_ID), outletId)
            assertEquals(OutletKind.QUERY, definition.kind)
            assertEquals(listOf(NativeCall("outletRegister", listOf(bound.handle, definition))), bound.engine.calls)
        }
    }

    @Test
    fun `register refuses an empty bridge outlet id with SCP-OUTLET-6100`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp(returnedId = ""))

            val error =
                assertFailsWith<OutletProtocolError> {
                    bound.outlets.register(outletDefinition(name = "weather", kind = OutletKind.QUERY))
                }

            assertEquals("SCP-OUTLET-6100", error.code)
        }
    }

    @Test
    fun `get decodes the terms JSON into a RegisteredOutlet`() {
        runTest {
            val terms = termsObject(outletId = "outlet-1", kind = "Action")
            val bound = BoundNamespace(OutletRecordingNativeScp(registered = mapOf("outlet-1" to terms.toString())))

            val outlet = bound.outlets.get(OutletId("outlet-1"))

            assertEquals(OutletId("outlet-1"), outlet.outletId)
            assertEquals(OutletKind.ACTION, outlet.kind)
            assertEquals("weather", outlet.name)
            assertEquals("Weather for a city", outlet.description)
            assertEquals("did:dht:operator", outlet.operatorDid)
            assertEquals(1_700_000_000_000UL, outlet.registeredAt)
            assertEquals(JsonObject(terms + ("registered_at" to JsonPrimitive(1_700_000_000_000L))), outlet.terms)
            assertEquals(listOf(NativeCall("outletGet", listOf(bound.handle, "outlet-1"))), bound.engine.calls)
        }
    }

    @Test
    fun `get refuses terms with a missing field, an unknown kind, a numeric time, an empty id or a non-object root`() {
        runTest {
            val malformed =
                mapOf(
                    "no-name" to JsonObject(termsObject(outletId = "no-name") - "name").toString(),
                    "bad-kind" to termsObject(outletId = "bad-kind", kind = "Stream").toString(),
                    "numeric-time" to
                        JsonObject(
                            termsObject(outletId = "numeric-time") + ("registered_at" to JsonPrimitive(1700)),
                        ).toString(),
                    "empty-id" to termsObject(outletId = "").toString(),
                    "array-root" to "[]",
                )
            val bound = BoundNamespace(OutletRecordingNativeScp(registered = malformed))

            for (outletId in malformed.keys) {
                val error = assertFailsWith<OutletProtocolError> { bound.outlets.get(OutletId(outletId)) }
                assertEquals("SCP-OUTLET-6100", error.code, outletId)
            }
        }
    }

    @Test
    fun `registered_at accepts only a decimal string of at most 2^64 - 1`() {
        assertEquals(0UL, RegisteredOutlet.parseRegisteredAt("0"))
        assertEquals(ULong.MAX_VALUE, RegisteredOutlet.parseRegisteredAt("18446744073709551615"))
        val refused = listOf("", "-1", "+1", "01", "00", "1.5", "1e3", " 1", "1 ", "18446744073709551616", "\u0661")
        for (value in refused) {
            val error = assertFailsWith<OutletProtocolError>(value) { RegisteredOutlet.parseRegisteredAt(value) }
            assertEquals("SCP-OUTLET-6100", error.code, value)
        }
    }

    @Test
    fun `terms carry registered_at as the same parsed integer as registeredAt, up to 2^64 - 1`() {
        runTest {
            val maxTime = "registered_at" to JsonPrimitive("18446744073709551615")
            val terms = JsonObject(termsObject(outletId = "outlet-max") + maxTime)
            val bound = BoundNamespace(OutletRecordingNativeScp(registered = mapOf("outlet-max" to terms.toString())))

            val outlet = bound.outlets.get(OutletId("outlet-max"))
            val inTerms = outlet.terms["registered_at"] as JsonPrimitive

            assertEquals(ULong.MAX_VALUE, outlet.registeredAt)
            assertFalse(inTerms.isString)
            assertEquals(outlet.registeredAt.toString(), inTerms.content)
        }
    }

    @Test
    fun `list decodes every terms object the bridge returns`() {
        runTest {
            val first = termsObject(outletId = "outlet-1")
            val second = termsObject(outletId = "outlet-2", kind = "Action")
            val bound = BoundNamespace(OutletRecordingNativeScp(listed = listOf(first.toString(), second.toString())))

            val outlets = bound.outlets.list()

            assertEquals(listOf(OutletId("outlet-1"), OutletId("outlet-2")), outlets.map { it.outletId })
            assertEquals(listOf(OutletKind.QUERY, OutletKind.ACTION), outlets.map { it.kind })
            val decodedTime = "registered_at" to JsonPrimitive(1_700_000_000_000L)
            assertEquals(
                listOf(JsonObject(first + decodedTime), JsonObject(second + decodedTime)),
                outlets.map { it.terms },
            )
            assertEquals(listOf(NativeCall("outletList", listOf(bound.handle))), bound.engine.calls)
        }
    }

    @Test
    fun `list refuses a malformed terms object`() {
        runTest {
            val bound =
                BoundNamespace(OutletRecordingNativeScp(listed = listOf(termsObject("outlet-1").toString(), "{}")))

            val error = assertFailsWith<OutletProtocolError> { bound.outlets.list() }

            assertEquals("SCP-OUTLET-6100", error.code)
        }
    }

    @Test
    fun `verify forwards to outletVerify`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val result = bound.outlets.verify(OutletId("outlet-1"))

            assertEquals("outlet-1", result.outletId)
            assertEquals(listOf(NativeCall("outletVerify", listOf(bound.handle, "outlet-1"))), bound.engine.calls)
        }
    }

    @Test
    fun `update makes one outletUpdate call and surfaces its SCP-OUTLET-6036`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())
            val definition = outletDefinition(name = "weather", kind = OutletKind.ACTION)

            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.update(definition) }

            assertEquals("SCP-OUTLET-6036", error.code)
            assertEquals(listOf(NativeCall("outletUpdate", listOf(bound.handle, definition))), bound.engine.calls)
        }
    }

    @Test
    fun `deregister makes one outletDeregister call and surfaces its SCP-OUTLET-6036`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.deregister(OutletId("outlet-1")) }

            assertEquals("SCP-OUTLET-6036", error.code)
            assertEquals(listOf(NativeCall("outletDeregister", listOf(bound.handle, "outlet-1"))), bound.engine.calls)
        }
    }
}
