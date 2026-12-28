// TestingKeyEventSigningTest.kt — the test-harness custody signs key events through the bridge's
// testing export.
//
// PQ-013: UniFFI exports, under its `testing` feature alone, `testingKeyEventSeedGenerate`,
// `TestingKeyEventSeed` and `testingSignKeyEvent`, through which [KeyEventHarnessCustody]
// (TestHarnessCustody.kt) signs a key event with a seed held in Rust memory. A composite key's
// signature field verifies through the bridge's independent `testingCompositeVerify` under the
// key and context it was signed with and under no other; a recovery key signs a 16,224-byte
// SLH-DSA signature under the recovery context alone; an unknown kind or context is refused.
//
// The real-FFI tests run against the compiled UniFFI cdylib built with the `testing` feature.
// Every test method has a block body (see bindings/kotlin/AGENTS.md).
//
// Provenance: spec 09 §9.5 and §9.5.1 (signature contexts, the signature field), spec 17 §17.8
// (no key-event key in a host-callback custody), PQ-013.

package works.limn.scp

import org.junit.jupiter.api.Test
import uniffi.scp.ScpException
import uniffi.scp.testingCompositeVerify
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

private const val ROOT = "SCP-ROOT-SIGNATURE-V1"
private const val ACTIVE = "SCP-ACTIVE-SIGNATURE-V1"
private const val RECOVERY = "SCP-RECOVERY-SIGNATURE-V1"
private val PREIMAGE = "a whole key-event preimage, spec 09 section 9.5.1".toByteArray()

class TestingKeyEventSigningTest {
    /** Asserts [block] throws the bridge's custody error, `SCP-CRYPTO-4060`. */
    private fun assertCustodyError(block: () -> Unit) {
        val error = assertFailsWith<ScpException.Crypto> { block() }
        assertEquals("SCP-CRYPTO-4060", error.code)
    }

    @Test
    fun `a composite key-event signature verifies under its key and context only`() {
        KeyEventHarnessCustody().use { custody ->
            val keyId = custody.generate("composite")
            assertEquals("composite", custody.kind(keyId))
            val publicKey = custody.publicKey(keyId)
            assertEquals(2689, publicKey.size)

            val field = custody.signKeyEvent(keyId, PREIMAGE, ROOT)
            assertEquals(4732, field.size)
            assertTrue(testingCompositeVerify(publicKey, PREIMAGE, ROOT, field))
            assertFalse(testingCompositeVerify(publicKey, PREIMAGE, ACTIVE, field))
            assertFalse(testingCompositeVerify(publicKey, PREIMAGE + 0x21, ROOT, field))

            val other = custody.publicKey(custody.generate("composite"))
            assertFalse(other.contentEquals(publicKey))
            assertFalse(testingCompositeVerify(other, PREIMAGE, ROOT, field))
        }
    }

    @Test
    fun `a recovery key signs under the recovery context alone`() {
        KeyEventHarnessCustody().use { custody ->
            val recovery = custody.generate("recovery")
            assertEquals("recovery", custody.kind(recovery))
            assertEquals(48, custody.publicKey(recovery).size)
            assertEquals(16224, custody.signKeyEvent(recovery, PREIMAGE, RECOVERY).size)
            assertCustodyError { custody.signKeyEvent(recovery, PREIMAGE, ROOT) }

            val composite = custody.generate("composite")
            assertCustodyError { custody.signKeyEvent(composite, PREIMAGE, RECOVERY) }
        }
    }

    @Test
    fun `an unknown kind or an unregistered context is SCP-CRYPTO-4060`() {
        KeyEventHarnessCustody().use { custody ->
            assertCustodyError { custody.generate("p256") }
            val keyId = custody.generate("composite")
            assertCustodyError { custody.signKeyEvent(keyId, PREIMAGE, "SCP-NOT-A-CONTEXT") }
        }
    }
}
