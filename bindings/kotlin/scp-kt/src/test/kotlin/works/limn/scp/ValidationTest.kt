// Client-side ContentPath, MimeType and deploy_id validation (SCP-297).
//
// The Kotlin SDK refuses an invalid content path, MIME type or deploy ID
// before any bridge call, with the verdict every SDK and `scp-protocol`'s
// server-side validators give each case of
// `tests/conformance/vectors/broadcast_content_inputs.json` (spec §18.11.9).
//
// The SCP-wrapper tests require the compiled UniFFI cdylib. A cdylib that is
// absent or fails to load throws `UnsatisfiedLinkError` and fails the test.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import uniffi.scp.AssetEntry
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.BridgeException
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import java.io.File
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds

/** The repository root: Gradle runs this module's tests in `bindings/kotlin/scp-kt`, three levels below it. */
private val repositoryRoot = File(System.getProperty("user.dir")).parentFile.parentFile.parentFile

private val TABLE: JsonObject =
    repositoryRoot.resolve("tests/conformance/vectors/broadcast_content_inputs.json").let { file ->
        check(file.isFile) { "broadcast_content_inputs.json is missing at ${file.path}" }
        Json.parseToJsonElement(file.readText()).jsonObject
    }

/** One field of the shared table: its validator, its code and the name its refusals carry. */
private class Field(
    val key: String,
    val validate: (String) -> Unit,
    val code: String,
    val name: String,
)

private val FIELDS =
    listOf(
        Field("content_path", ::validateContentPath, CONTENT_PATH_ERROR_CODE, "ContentPath"),
        Field("mime_type", ::validateMimeType, MIME_TYPE_ERROR_CODE, "MimeType"),
        Field("deploy_id", ::validateDeployId, DEPLOY_ID_ERROR_CODE, "deploy_id"),
    )

class ValidationTest {
    @Test
    fun `the table names the SDK codes and holds valid and invalid cases for every field`() {
        val codes = TABLE.getValue("codes").jsonObject
        for (field in FIELDS) {
            assertEquals(field.code, codes.getValue(field.key).jsonPrimitive.content)
            val verdicts =
                TABLE.getValue(field.key).jsonArray.map {
                    it.jsonObject
                        .getValue("valid")
                        .jsonPrimitive.boolean
                }
            assertEquals(setOf(true, false), verdicts.toSet(), field.key)
        }
    }

    @Test
    fun `every case of the shared table gets the verdict the node gives it`() {
        for (field in FIELDS) {
            TABLE.getValue(field.key).jsonArray.forEachIndexed { index, element ->
                val case = element.jsonObject
                val input = case.getValue("input").jsonPrimitive.content
                val label = "${field.key} case $index"
                val refusal = runCatching { field.validate(input) }.exceptionOrNull()
                if (case.getValue("valid").jsonPrimitive.boolean) {
                    assertNull(refusal, "$label was refused: ${refusal?.message}")
                } else {
                    val error =
                        refusal as? BridgeException ?: error("$label was not refused with a BridgeException: $refusal")
                    assertEquals(field.code, error.code, label)
                    assertContains(error.message.orEmpty(), field.name, message = label)
                }
            }
        }
    }

    @Test
    fun `a lone surrogate is refused with the field's code`() {
        for (field in FIELDS) {
            val value = if (field.key == "content_path") "/a\uD800b" else "a\uD800b"
            val error = assertThrows<BridgeException> { field.validate(value) }
            assertEquals(field.code, error.code, field.key)
            assertContains(error.message.orEmpty(), field.name)
            assertContains(error.message.orEmpty(), "U+D800")
        }
    }

    @Test
    fun `a surrogate pair is not a lone surrogate`() {
        validateContentPath("/a\uD83D\uDE00b")
        for (field in FIELDS.drop(1)) {
            val error = assertThrows<BridgeException> { field.validate("a\uD83D\uDE00b") }
            assertEquals(false, error.message.orEmpty().contains("surrogate"), field.key)
        }
    }

    @Test
    fun `SCP asset publishes refuse invalid input before any bridge call`() {
        val scp = SCP(StorageConfig.InMemory)
        try {
            runBlocking {
                val author = scp.identityCreateInMemory()
                val handle = scp.contextCreate(author, contextParams())
                val refused =
                    listOf(
                        Triple(AssetEntry("/a/../b", "text/html", ByteArray(0)), null, CONTENT_PATH_ERROR_CODE),
                        Triple(AssetEntry("/a", "text/html\r\nX: 1", ByteArray(0)), null, MIME_TYPE_ERROR_CODE),
                        Triple(AssetEntry("/a", "text/html", ByteArray(0)), "bad id", DEPLOY_ID_ERROR_CODE),
                    )
                for ((asset, deployId, code) in refused) {
                    val one =
                        runCatching { scp.broadcastPublishAsset(handle, author, asset, deployId) }.exceptionOrNull()
                    assertEquals(code, (one as? ScpException.Validation)?.code, "broadcastPublishAsset: $one")
                    val batch =
                        runCatching {
                            scp.broadcastPublishAssets(handle, author, listOf(asset), deployId)
                        }.exceptionOrNull()
                    assertEquals(code, (batch as? ScpException.Validation)?.code, "broadcastPublishAssets: $batch")
                }
            }
        } finally {
            runBlocking {
                scp.shutdown(
                    CoroutineBridge(
                        nativeBindings = ConformanceStubBindings(),
                        ioDispatcher = Dispatchers.IO,
                        cpuDispatcher = Dispatchers.Default,
                    ),
                    1.seconds,
                )
            }
        }
    }

    /**
     * An encrypted context: the publishes under test refuse before the bridge
     * reads the handle, so the context's mode does not reach the outcome. A
     * call that reached the bridge would fail with a code other than the
     * validator's, and the assertion would name it.
     */
    private fun contextParams(): TypedContextParams =
        TypedContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling = listOf("messages:read"),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
            memoryScope = MemoryScope.EPHEMERAL,
            ttlSeconds = 3600uL,
            promotable = false,
            consequenceRules = null,
            allowAutomaticAccessRevocation = false,
            capabilityRequirements = emptyList(),
        )
}
