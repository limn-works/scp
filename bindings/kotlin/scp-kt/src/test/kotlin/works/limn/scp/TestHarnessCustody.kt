// TestHarnessCustody.kt — the one route by which an scp-kt test reaches the
// in-memory key store, which the SDK's CustodyType cannot name.
//
// Spec 03 section 3.2.2 states that an SDK's custody type carries
// `encrypted_file` and `os_keystore` and no other member, and that `in_memory`
// is a testing-build affordance, "never a peer of the two request values".
// [CustodyType] therefore has no in-memory entry, and these helpers pass the raw
// string to the UniFFI `Scp` object through [SCP.callNative] instead of going through
// [SCP.identityCreate].
//
// Only a native library built with the `testing` cargo feature
// (`./gradlew test -Pscp.uniffi.cargoFeatures=testing`) accepts the string. A
// library built without it answers `SCP-IDENT-1008` and builds nothing, so a
// test that calls these helpers fails on a shipped build instead of reaching a
// weaker backend.
//
// [KeyEventHarnessCustody] signs key events through the bridge's `testing`-only
// key-event export, with each seed held in Rust memory (PQ-013).
//
// The file sits in the `src/test` source set, which no published artifact
// packages, and every declaration is `internal`.

package works.limn.scp

import uniffi.scp.Identity
import uniffi.scp.TestingKeyEventSeed
import uniffi.scp.testingKeyEventSeedGenerate
import uniffi.scp.testingSignKeyEvent

/**
 * The raw custody string a `testing` build accepts for the in-memory key store
 * (spec 03 section 3.2.2).
 */
internal const val IN_MEMORY_CUSTODY = "in_memory"

/**
 * Creates an identity whose keys live in the test-only in-memory key store.
 *
 * @param testingSeed The ADR-046 cross-bridge parity seed, or `null` to let the
 *   in-memory backend draw its keys from the OS RNG.
 */
internal suspend fun SCP.identityCreateInMemory(testingSeed: ByteArray? = null): Identity =
    callNative { it.identityCreate(custody = IN_MEMORY_CUSTODY, testingSeed = testingSeed) }

/**
 * Test-harness custody of key-event keys whose seeds stay in Rust memory.
 *
 * A production host-callback custody holds no key-event key (spec 17 §17.8), so a harness that
 * signs a key event goes through the bridge's `testing`-only export (PQ-013): each key is a
 * UniFFI [TestingKeyEventSeed], which keeps its seed in Rust memory and wipes it on drop, and
 * [signKeyEvent] signs through [testingSignKeyEvent]. Kotlin never sees a seed byte. A library
 * built without `testing` has neither export, so a test that uses this class fails on a shipped
 * build. [close] releases every seed.
 */
internal class KeyEventHarnessCustody : AutoCloseable {
    private val seeds = mutableMapOf<String, TestingKeyEventSeed>()

    /** Mints a `"composite"` or `"recovery"` key-event key and returns its id. */
    fun generate(kind: String): String {
        val seed = testingKeyEventSeedGenerate(kind)
        val keyId = (seeds.size + 1).toString()
        seeds[keyId] = seed
        return keyId
    }

    /** `"composite"` or `"recovery"`. */
    fun kind(keyId: String): String = seed(keyId).kind()

    /** 2,689 bytes for a composite key, 48 for a recovery key. */
    fun publicKey(keyId: String): ByteArray = seed(keyId).publicKey()

    /**
     * Signs a whole §9.5.1 key-event [preimage] under the §9.5 [context]: the 4,732-byte signature
     * field for a composite key, the 16,224-byte SLH-DSA signature for a recovery key.
     */
    fun signKeyEvent(
        keyId: String,
        preimage: ByteArray,
        context: String,
    ): ByteArray = testingSignKeyEvent(seed(keyId), preimage, context)

    private fun seed(keyId: String): TestingKeyEventSeed = checkNotNull(seeds[keyId]) { "no key-event key $keyId" }

    override fun close() {
        seeds.values.forEach { it.close() }
        seeds.clear()
    }
}
