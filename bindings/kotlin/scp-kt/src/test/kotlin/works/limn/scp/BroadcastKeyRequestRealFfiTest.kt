// BroadcastKeyRequestRealFfiTest.kt — real-FFI coverage for the requester
// wrapping key of a broadcast key request (spec §5.14.2, §9.5).
//
// The wrapping key is a 1,665-byte MLKEM1024-P384 public key. Any other value is a
// caller-input error that every SDK reports as the same validation class with
// code SCP-VALID-7007. This suite calls `SCP.broadcastHandleKeyRequest` against
// the compiled UniFFI cdylib, with no stub binding, so a bridge that mapped the
// error to another class or code fails here.
//
// Provenance: SCP-307, spec §5.14.2 and §9.5, .docs/standards/sdk-common.md
// (error codes).

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.time.Duration.Companion.seconds

class BroadcastKeyRequestRealFfiTest {
    companion object {
        private var nativeAvailable = false
        private var skipReason = ""

        @JvmStatic
        @BeforeAll
        fun probeNativeLibrary() {
            try {
                Class.forName("uniffi.scp.ScpKt")
                Class.forName("uniffi.scp.Scp\$Companion")
                nativeAvailable = true
            } catch (e: ClassNotFoundException) {
                skipReason = "UniFFI bindings not available: ${e.message}"
            } catch (e: UnsatisfiedLinkError) {
                skipReason = "Native library link error: ${e.message}"
            } catch (e: ExceptionInInitializerError) {
                skipReason = "Native library init error: ${e.cause?.message ?: e.message}"
            } catch (e: NoClassDefFoundError) {
                skipReason = "Native library class not found: ${e.message}"
            }
        }

        /** The length of an MLKEM1024-P384 public key (spec §9.5). */
        private const val PUBLIC_KEY_BYTES = 1665

        /** The offset of the public key's P-384 part, whose first byte is the tag `0x04`. */
        private const val POINT_OFFSET = 1568

        private const val INVALID_FORMAT_CODE = "SCP-VALID-7007"
    }

    private fun broadcastParams(): ContextParams =
        ContextParams(
            mode = ContextMode.BROADCAST,
            ceiling = listOf("messages:read"),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
            memoryScope = MemoryScope.FULL,
            ttlSeconds = 3600uL,
            promotable = false,
            minProtocolVersion = 0.toUShort(),
            maxChainDepth = null,
            maxNestingDepth = null,
            sessionCap = null,
            economicPolicy = null,
            consequenceRulesJson = null,
            allowAutomaticAccessRevocation = false,
            capabilityRequirementsJson = null,
            pseudonymRotation = null,
        )

    private fun shutdownBridge(): CoroutineBridge =
        CoroutineBridge(
            nativeBindings = ConformanceStubBindings(),
            ioDispatcher = Dispatchers.IO,
            cpuDispatcher = Dispatchers.Default,
        )

    @Test
    fun `wrapping key that is not an MLKEM1024-P384 public key is a Validation error with SCP-VALID-7007`() {
        assumeTrue(nativeAvailable, skipReason)
        runBlocking {
            val scp = SCP(StorageConfig.InMemory)
            try {
                val author = scp.identityCreateInMemory()
                val subscriber = scp.identityCreateInMemory()
                val handle = scp.contextCreate(author, broadcastParams())
                scp.broadcastSubscribe(handle, subscriber.did())

                // Derived from a fixed seed after the native check, so a missing library skips.
                val valid = uniffi.scp.mlkem1024p384PublicKey(ByteArray(32) { 0x5A })
                assertEquals(PUBLIC_KEY_BYTES, valid.size)
                val untagged = valid.copyOf().also { it[POINT_OFFSET] = 0x02 }
                val cases =
                    mapOf(
                        "one byte short" to valid.copyOf(PUBLIC_KEY_BYTES - 1),
                        "one byte long" to valid + byteArrayOf(0),
                        "P-384 tag" to untagged,
                        "65 bytes" to ByteArray(65) { 0x04 },
                    )
                for ((case, key) in cases) {
                    val error =
                        assertFailsWith<ScpException.Validation>(case) {
                            scp.broadcastHandleKeyRequest(handle, author.did(), subscriber.did(), key)
                        }
                    assertEquals(INVALID_FORMAT_CODE, error.code, case)
                    assertContains(error.msg, "must be a 1665-byte MLKEM1024-P384 public key", message = case)
                }

                // Positive control: a valid key passes the same check and a
                // registered subscriber is granted the sealed key.
                val sealed = scp.broadcastHandleKeyRequest(handle, author.did(), subscriber.did(), valid)
                assertNotNull(sealed, "a registered subscriber with a valid wrapping key is granted the key")
            } finally {
                scp.shutdown(shutdownBridge(), 1.seconds)
            }
        }
    }
}
