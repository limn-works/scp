// OutletNamespaceTest.kt — the registry verbs of `scp.outlets(handle, identity)`
// (SCP-OUT-006 criterion 23, SCP-OUT-017 criteria 5 and 8): each reaches its
// bridge call with the real arguments, `get` and `list` decode the terms JSON
// into `RegisteredOutlet` and refuse a malformed one, and `update` and
// `deregister` read the outlet first. The engine is OutletRecordingNativeScp,
// so the real SCP forwarders run and no native library is loaded.

package works.limn.scp

import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import uniffi.scp.OutletKind
import uniffi.scp.ScpException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class OutletNamespaceTest {
    @Test
    fun `register forwards the definition with its required kind to outletRegister`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())
            val definition = outletDefinition(name = "weather", kind = OutletKind.QUERY)

            val outletId = bound.outlets.register(definition)

            assertEquals(OutletRecordingNativeScp.REGISTERED_ID, outletId)
            assertEquals(OutletKind.QUERY, definition.kind)
            assertEquals(listOf(NativeCall("outletRegister", listOf(bound.handle, definition))), bound.engine.calls)
        }
    }

    @Test
    fun `get decodes the terms JSON into a RegisteredOutlet`() {
        runTest {
            val terms = termsObject(outletId = "outlet-1", kind = "Action")
            val bound = BoundNamespace(OutletRecordingNativeScp(registered = mapOf("outlet-1" to terms.toString())))

            val outlet = bound.outlets.get("outlet-1")

            assertEquals("outlet-1", outlet.outletId)
            assertEquals(OutletKind.ACTION, outlet.kind)
            assertEquals("weather", outlet.name)
            assertEquals("Weather for a city", outlet.description)
            assertEquals("did:dht:operator", outlet.operatorDid)
            assertEquals(1_700_000_000_000UL, outlet.registeredAt)
            assertEquals(terms, outlet.terms)
            assertEquals(listOf(NativeCall("outletGet", listOf(bound.handle, "outlet-1"))), bound.engine.calls)
        }
    }

    @Test
    fun `get refuses terms with a missing field, an unknown kind or a non-object root`() {
        runTest {
            val malformed =
                mapOf(
                    "no-name" to JsonObject(termsObject(outletId = "no-name") - "name").toString(),
                    "bad-kind" to termsObject(outletId = "bad-kind", kind = "Stream").toString(),
                    "string-time" to
                        JsonObject(
                            termsObject(outletId = "string-time") + ("registered_at" to JsonPrimitive("1700")),
                        ).toString(),
                    "array-root" to "[]",
                )
            val bound = BoundNamespace(OutletRecordingNativeScp(registered = malformed))

            for (outletId in malformed.keys) {
                val error = assertFailsWith<ScpException.Outlet> { bound.outlets.get(outletId) }
                assertEquals("SCP-OUTLET-6100", error.code, outletId)
            }
        }
    }

    @Test
    fun `list decodes every terms object the bridge returns`() {
        runTest {
            val first = termsObject(outletId = "outlet-1")
            val second = termsObject(outletId = "outlet-2", kind = "Action")
            val bound = BoundNamespace(OutletRecordingNativeScp(listed = listOf(first.toString(), second.toString())))

            val outlets = bound.outlets.list()

            assertEquals(listOf("outlet-1", "outlet-2"), outlets.map { it.outletId })
            assertEquals(listOf(OutletKind.QUERY, OutletKind.ACTION), outlets.map { it.kind })
            assertEquals(listOf(first, second), outlets.map { it.terms })
            assertEquals(listOf(NativeCall("outletList", listOf(bound.handle))), bound.engine.calls)
        }
    }

    @Test
    fun `list refuses a malformed terms object`() {
        runTest {
            val bound =
                BoundNamespace(OutletRecordingNativeScp(listed = listOf(termsObject("outlet-1").toString(), "{}")))

            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.list() }

            assertEquals("SCP-OUTLET-6100", error.code)
        }
    }

    @Test
    fun `verify forwards to outletVerify`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val result = bound.outlets.verify("outlet-1")

            assertEquals("outlet-1", result.outletId)
            assertEquals(listOf(NativeCall("outletVerify", listOf(bound.handle, "outlet-1"))), bound.engine.calls)
        }
    }

    @Test
    fun `update finds the listed outlet by name and then registers the definition`() {
        runTest {
            val listed = listOf(termsObject(outletId = "outlet-weather").toString())
            val bound = BoundNamespace(OutletRecordingNativeScp(listed = listed))
            val definition = outletDefinition(name = "weather", kind = OutletKind.ACTION)

            val outletId = bound.outlets.update(definition)

            assertEquals(OutletRecordingNativeScp.REGISTERED_ID, outletId)
            assertEquals(
                listOf(
                    NativeCall("outletList", listOf(bound.handle)),
                    NativeCall("outletRegister", listOf(bound.handle, definition)),
                ),
                bound.engine.calls,
            )
        }
    }

    @Test
    fun `update refuses a name no listed outlet carries with SCP-OUTLET-6002 and registers nothing`() {
        runTest {
            val other = JsonObject(termsObject(outletId = "outlet-other") + ("name" to JsonPrimitive("other")))
            val listed = listOf(other.toString())
            val bound = BoundNamespace(OutletRecordingNativeScp(listed = listed))

            val error =
                assertFailsWith<ScpException.Outlet> {
                    bound.outlets.update(outletDefinition(name = "weather", kind = OutletKind.QUERY))
                }

            assertEquals("SCP-OUTLET-6002", error.code)
            assertEquals(listOf(NativeCall("outletList", listOf(bound.handle))), bound.engine.calls)
        }
    }

    @Test
    fun `deregister refuses an unregistered outlet with SCP-OUTLET-6002`() {
        runTest {
            val bound = BoundNamespace(OutletRecordingNativeScp())

            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.deregister("outlet-1") }

            assertEquals("SCP-OUTLET-6002", error.code)
            assertEquals(listOf(NativeCall("outletGet", listOf(bound.handle, "outlet-1"))), bound.engine.calls)
        }
    }

    @Test
    fun `deregister refuses a registered outlet with SCP-OUTLET-6036 after get and makes no other call`() {
        runTest {
            val registered = mapOf("outlet-1" to termsObject(outletId = "outlet-1").toString())
            val bound = BoundNamespace(OutletRecordingNativeScp(registered = registered))

            val error = assertFailsWith<ScpException.Outlet> { bound.outlets.deregister("outlet-1") }

            assertEquals("SCP-OUTLET-6036", error.code)
            assertTrue(error.msg.contains("outlet-1"))
            assertEquals(listOf(NativeCall("outletGet", listOf(bound.handle, "outlet-1"))), bound.engine.calls)
        }
    }
}
