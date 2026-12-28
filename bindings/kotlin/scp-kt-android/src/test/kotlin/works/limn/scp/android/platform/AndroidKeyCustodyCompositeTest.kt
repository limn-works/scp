// AndroidKeyCustodyCompositeTest.kt — the composite signing keys of AndroidKeyCustody, and the
// construction and destruction rules every key shares, on the JVM.
//
// JcaFakeKeystoreKeys stands in for Android Keystore with a real AES-256-GCM seal, so every
// composite signature is checked against the bridge itself: through TestingCallbackCustody, which
// verifies each field under the reported key before it returns it, and through the bridge's
// independent testingCompositeVerify. The emulator lane runs the real Keystore seal.
//
// Provenance: ADR-027 (Android Platform Adapter) criteria 1-5, spec 09 §9.5 (composite keys from
// seeds), spec 17 §17.8 (sealed seeds), ADR-073 decisions 1 and 12.

package works.limn.scp.android.platform

import android.content.SharedPreferences
import java.io.IOException
import java.security.GeneralSecurityException
import java.util.Base64
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import uniffi.scp.CustodyKeyType
import uniffi.scp.TestingCallbackCustody
import uniffi.scp.testingCompositeVerify

/** The main process name the instances under test are told they run in. */
private const val MAIN_PROCESS = "works.limn.app"

/** The §9.5 context string of an `#active` key. */
private const val ACTIVE = "SCP-ACTIVE-SIGNATURE-V1"

/** The custody error code [block] throws. */
private fun codeOf(block: () -> Unit): String = assertThrows<ScpException> { block() }.code

/**
 * [SharedPreferences] over [inner] whose `commit()` returns false for an editor that writes a key
 * starting with [failPrefix]; every other editor commits to [inner].
 */
private class RefusingPrefs(
    private val inner: SharedPreferences,
    private val failPrefix: String,
) : SharedPreferences by inner {
    override fun edit(): SharedPreferences.Editor = Editor(inner.edit())

    private inner class Editor(private val delegate: SharedPreferences.Editor) : SharedPreferences.Editor by delegate {
        private var refused = false

        override fun putString(key: String?, value: String?): SharedPreferences.Editor {
            if (key != null && key.startsWith(failPrefix)) refused = true
            delegate.putString(key, value)
            return this
        }

        override fun remove(key: String?): SharedPreferences.Editor {
            delegate.remove(key)
            return this
        }

        override fun commit(): Boolean = !refused && delegate.commit()

        override fun apply() {
            commit()
        }
    }
}

/**
 * [SharedPreferences] over [inner] whose `getAll` fails the test: the adapter reads its entries
 * one by one, because `getAll` on EncryptedSharedPreferences decrypts every value in the file.
 */
private class NoGetAllPrefs(private val inner: SharedPreferences) : SharedPreferences by inner {
    override fun getAll(): MutableMap<String, *> = throw AssertionError("AndroidKeyCustody called getAll()")
}

/**
 * [SharedPreferences] over [inner] whose `getString` of [unreadableKey] throws the
 * `ClassCastException` a real store throws for a value that is not a string.
 */
private class UnreadableKeyPrefs(
    private val inner: SharedPreferences,
    private val unreadableKey: String,
) : SharedPreferences by inner {
    override fun getString(key: String?, defValue: String?): String? {
        if (key == unreadableKey) throw ClassCastException("$key holds a value that is not a String")
        return inner.getString(key, defValue)
    }
}

class AndroidKeyCustodyCompositeTest {
    private lateinit var prefs: InMemorySharedPreferences
    private lateinit var keys: JcaFakeKeystoreKeys

    @BeforeEach
    fun setUp() {
        prefs = InMemorySharedPreferences()
        keys = JcaFakeKeystoreKeys()
    }

    private fun custody(store: SharedPreferences = prefs, ed25519InKeystore: Boolean = false) =
        AndroidKeyCustody.create(
            encryptedPrefs = store,
            keystore = keys,
            keystoreEd25519 = ed25519InKeystore,
            processName = MAIN_PROCESS,
            mainProcessName = MAIN_PROCESS,
        )

    private fun sealName(id: String) = "scp.composite-signing.$id"

    // -------------------------------------------------------------------
    // Signing
    // -------------------------------------------------------------------

    @Nested
    inner class Signing {
        /**
         * A composite key the adapter mints signs the whole message into a 4,732-byte field that
         * the bridge's verifier accepts under the 2,689-byte key the adapter reports and under
         * the context given, and under no other message or context.
         */
        @Test
        fun `a composite key signs a field the bridge verifier accepts under its key and context`() {
            val custody = custody()
            val handle = custody.generateKeypair(KeyType.COMPOSITE_SIGNING)
            assertEquals(CustodyType.SOFTWARE, handle.custodyType)
            val publicKey = custody.publicKey(handle)
            assertEquals(2689, publicKey.size)

            val message = "the whole message".toByteArray()
            val field = custody.signComposite(handle, message, ACTIVE)
            assertEquals(4732, field.size)
            assertTrue(testingCompositeVerify(publicKey, message, ACTIVE, field))
            assertFalse(testingCompositeVerify(publicKey, "another".toByteArray(), ACTIVE, field))
            assertFalse(testingCompositeVerify(publicKey, message, "", field))
        }

        /** The bridge's callback custody signs through the adapter and checks each field itself. */
        @Test
        fun `the bridge signs through the adapter for every registered context`() {
            runTest {
                val bridge = TestingCallbackCustody(UniffiKeyCustody(custody()))
                val id = bridge.generateKeypair(CustodyKeyType.COMPOSITE_SIGNING)
                val publicKey = bridge.publicKey(id)
                for (context in listOf("", ACTIVE, "SCP-HOST-SIGNATURE-V1")) {
                    val message = "bridge $context".toByteArray()
                    val field = bridge.signComposite(id, message, context)
                    assertTrue(testingCompositeVerify(publicKey, message, context, field))
                }
            }
        }

        /**
         * A second instance over the same preferences and Keystore, an app restart, reports the
         * same public key and role and signs a field that verifies under it.
         */
        @Test
        fun `a composite key survives a new instance with its role`() {
            val handle = custody().generateKeypair(KeyType.COMPOSITE_SIGNING, KeyRole.IDENTITY)
            val first = custody().publicKey(handle)

            val reopened = custody()
            assertEquals(KeyRole.IDENTITY, reopened.roleOf(handle.id))
            assertArrayEquals(first, reopened.publicKey(reopened.resolveKeyHandle(handle.id)))
            val message = byteArrayOf(4, 2)
            assertTrue(testingCompositeVerify(first, message, ACTIVE, reopened.signComposite(handle, message, ACTIVE)))
        }

        /**
         * A composite key signs only through signComposite and never decapsulates or derives a
         * pseudonym; an MLKEM1024-P384 key and an Ed25519 key never sign a composite field. Each
         * refusal is `SCP-CRYPTO-4060`.
         */
        @Test
        fun `wrong-type operations are refused with SCP-CRYPTO-4060`() {
            val custody = custody()
            val composite = custody.generateKeypair(KeyType.COMPOSITE_SIGNING)
            val kem = custody.generateKeypair(KeyType.HPKE_MLKEM1024_P384)
            val ed25519 = custody.generateKeypair(KeyType.ED25519)
            val enc = uniffi.scp.testingMlkem1024p384Encapsulate(custody.publicKey(kem)).enc

            assertEquals("SCP-CRYPTO-4060", codeOf { custody.sign(composite, byteArrayOf(1)) })
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.decapsulate(composite, enc) })
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.derivePseudonym(composite, byteArrayOf(1)) })
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.deriveRotatablePseudonym(composite, byteArrayOf(1), 1) })
            for (other in listOf(kem, ed25519)) {
                assertEquals("SCP-CRYPTO-4060", codeOf { custody.signComposite(other, byteArrayOf(1), ACTIVE) })
            }
        }

        /** An unknown id is `SCP-CRYPTO-4006` for every composite operation. */
        @Test
        fun `an unknown id is SCP-CRYPTO-4006`() {
            val custody = custody()
            val unknown = KeyHandle(id = "12345", custodyType = CustodyType.SOFTWARE)
            assertEquals("SCP-CRYPTO-4006", codeOf { custody.signComposite(unknown, byteArrayOf(1), ACTIVE) })
            assertEquals("SCP-CRYPTO-4006", codeOf { custody.publicKey(unknown) })
            assertEquals("SCP-CRYPTO-4006", codeOf { custody.destroyKey(unknown) })
        }
    }

    // -------------------------------------------------------------------
    // Storage (spec 17 §17.8)
    // -------------------------------------------------------------------

    @Nested
    inner class Storage {
        /**
         * A composite key's seed is sealed under its own Keystore AES key, bound to its kind and
         * id: the entry holds the 12-byte nonce, the 32 sealed bytes and the 16-byte tag, and a
         * seal copied to another id, or into the MLKEM1024-P384 store, does not open there.
         */
        @Test
        fun `the seed is sealed under its own key and a moved seal does not open`() {
            val custody = custody()
            val handle = custody.generateKeypair(KeyType.COMPOSITE_SIGNING)
            val stored = checkNotNull(prefs.getString(sealName(handle.id), null))
            assertEquals(12 + 32 + 16, Base64.getDecoder().decode(stored).size)
            assertTrue(keys.containsAlias(sealName(handle.id)))

            // Another composite key, whose seal is replaced by the first key's seal.
            val other = custody.generateKeypair(KeyType.COMPOSITE_SIGNING)
            keys.aesKeys[sealName(other.id)] = checkNotNull(keys.aesKeys[sealName(handle.id)]).copyOf()
            prefs.edit().putString(sealName(other.id), stored).commit()
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.signComposite(other, byteArrayOf(1), ACTIVE) })

            // The same seal under the MLKEM1024-P384 name of the same id.
            val kem = custody.generateKeypair(KeyType.HPKE_MLKEM1024_P384)
            keys.aesKeys["scp.mlkem1024p384.${kem.id}"] = checkNotNull(keys.aesKeys[sealName(handle.id)]).copyOf()
            prefs.edit().putString("scp.mlkem1024p384.${kem.id}", stored).commit()
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.publicKey(kem) })
        }

        /** A seal whose Keystore key is gone is `SCP-CRYPTO-4060`, never a usable key. */
        @Test
        fun `a seal whose Keystore key is gone fails closed`() {
            val custody = custody()
            val handle = custody.generateKeypair(KeyType.COMPOSITE_SIGNING)
            keys.aesKeys.remove(sealName(handle.id))
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.signComposite(handle, byteArrayOf(1), ACTIVE) })
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.publicKey(handle) })
        }

        /** A seal write that does not commit fails the mint and leaves no key, Keystore key or role. */
        @Test
        fun `a seal write that does not commit leaves nothing behind`() {
            val error = assertThrows<ScpException> {
                custody(store = RefusingPrefs(prefs, "scp.composite-signing."))
                    .generateKeypair(KeyType.COMPOSITE_SIGNING)
            }
            assertEquals("SCP-CRYPTO-4060", error.code)
            assertTrue(keys.aesKeys.isEmpty(), "left behind: ${keys.aesKeys.keys}")
            assertTrue(prefs.all.isEmpty(), "left behind: ${prefs.all.keys}")
        }

        @Test
        fun `restoring an instance never calls getAll`() {
            val first = custody()
            val identity = first.generateKeypair(KeyType.ED25519, KeyRole.IDENTITY)
            val composite = first.generateKeypair(KeyType.COMPOSITE_SIGNING)
            val kem = first.generateKeypair(KeyType.HPKE_MLKEM1024_P384)

            val restored = custody(store = NoGetAllPrefs(prefs))

            assertEquals(64, restored.sign(identity, byteArrayOf(9)).size)
            assertEquals(4732, restored.signComposite(composite, byteArrayOf(9), ACTIVE).size)
            assertEquals(1665, restored.publicKey(kem).size)
            restored.destroyKey(composite)
            restored.generateKeypair(KeyType.COMPOSITE_SIGNING)
        }
    }

    // -------------------------------------------------------------------
    // Destruction (section 9.15)
    // -------------------------------------------------------------------

    @Nested
    inner class Destruction {
        /**
         * Destroying a composite key removes its sealed seed, its Keystore key and its role, and
         * reports software-only; every later operation on it is `SCP-CRYPTO-4006` and its custody
         * reads `in_memory`.
         */
        @Test
        fun `a destroyed composite key is gone and reports software-only`() {
            val custody = custody()
            val provider = UniffiKeyCustody(custody)
            val handle = custody.generateKeypair(KeyType.COMPOSITE_SIGNING, KeyRole.OPERATIONAL)
            assertEquals(DestructionMethod.SOFTWARE_ONLY, custody.destroyKey(handle).method)

            assertFalse(prefs.contains(sealName(handle.id)))
            assertFalse(keys.containsAlias(sealName(handle.id)))
            assertNull(custody.roleOf(handle.id))
            assertEquals("SCP-CRYPTO-4006", codeOf { custody.signComposite(handle, byteArrayOf(1), ACTIVE) })
            assertEquals("SCP-CRYPTO-4006", codeOf { custody.publicKey(handle) })
            assertEquals("SCP-CRYPTO-4006", codeOf { custody.destroyKey(handle) })
            assertEquals("in_memory", provider.custodyType(handle.id))
            assertTrue(prefs.all.isEmpty(), "left behind: ${prefs.all.keys}")
        }

        /**
         * A Keystore key that survives its deletion, or whose deletion throws, fails the destroy
         * and leaves the sealed entry, so the key stays reachable and a retry removes both. Fails
         * if the adapter drops the entry before the Keystore key is confirmed gone, which would
         * orphan the Keystore key.
         */
        @Test
        fun `destroy confirms by re-fetch and a retry completes it`() {
            val custody = custody()
            val handle = custody.generateKeypair(KeyType.COMPOSITE_SIGNING)
            keys.ignoreDeletes = true
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.destroyKey(handle) })
            keys.ignoreDeletes = false
            keys.failDeleteOnce += sealName(handle.id)
            assertEquals("SCP-CRYPTO-4060", codeOf { custody.destroyKey(handle) })
            assertTrue(prefs.contains(sealName(handle.id)), "the entry that names the Keystore key is kept")

            assertEquals(DestructionMethod.SOFTWARE_ONLY, custody.destroyKey(handle).method)
            assertFalse(prefs.contains(sealName(handle.id)))
            assertFalse(keys.containsAlias(sealName(handle.id)))
            assertNull(custody.roleOf(handle.id))
        }

        @Test
        fun `a Keystore Ed25519 identity's destruction reports software-only`() {
            val custody = custody(ed25519InKeystore = true)
            val identity = custody.generateKeypair(KeyType.ED25519, KeyRole.IDENTITY)
            assertEquals(CustodyType.HARDWARE, identity.custodyType)
            assertEquals(DestructionMethod.SOFTWARE_ONLY, custody.destroyKey(identity).method)
            assertFalse(keys.containsAlias("scp.key.${identity.id}"))
        }

        @Test
        fun `a destroy retry after the identity alias is gone removes its secret and role, then reports 4006`() {
            val custody = custody(ed25519InKeystore = true)
            val identity = custody.generateKeypair(KeyType.ED25519, KeyRole.IDENTITY)
            custody.derivePseudonym(identity, byteArrayOf(7))
            assertEquals(1, keys.hmacKeys.size)
            keys.deleteEntry("scp.key.${identity.id}")

            assertEquals("SCP-CRYPTO-4006", codeOf { custody.destroyKeyById(identity.id) })
            assertTrue(keys.hmacKeys.isEmpty())
            assertNull(custody.roleOf(identity.id))
            assertTrue(prefs.all.isEmpty(), "left behind: ${prefs.all.keys}")
        }

        @Test
        fun `destroying a composite key leaves another identity's pseudonym secret alone`() {
            val custody = custody(ed25519InKeystore = true)
            val identity = custody.generateKeypair(KeyType.ED25519)
            val before = custody.derivePseudonym(identity, byteArrayOf(7))
            custody.destroyKey(custody.generateKeypair(KeyType.COMPOSITE_SIGNING))
            assertArrayEquals(before, custody.derivePseudonym(identity, byteArrayOf(7)))
            assertEquals(1, keys.hmacKeys.size)
        }
    }

    // -------------------------------------------------------------------
    // Construction
    // -------------------------------------------------------------------

    @Nested
    inner class Construction {
        @Test
        fun `construction outside the main process is refused with SCP-CRYPTO-4060`() {
            for (processName in listOf("$MAIN_PROCESS:remote", "other.app", null)) {
                val error = assertThrows<ScpException> {
                    AndroidKeyCustody.create(prefs, keys, processName = processName, mainProcessName = MAIN_PROCESS)
                }
                assertEquals("SCP-CRYPTO-4060", error.code)
                assertTrue(error.message.orEmpty().contains("only in the app's main process"), error.message)
            }
            assertTrue(prefs.all.isEmpty(), "left behind: ${prefs.all.keys}")
            AndroidKeyCustody.create(prefs, keys, processName = MAIN_PROCESS, mainProcessName = MAIN_PROCESS)
        }

        @Test
        fun `a preferences file that cannot be opened or read is SCP-CRYPTO-4060, never a raw exception`() {
            for (failure in listOf(GeneralSecurityException("master key unavailable"), IOException("unreadable"))) {
                val error = assertThrows<ScpException> {
                    AndroidKeyCustody.openPreferences(MAIN_PROCESS, MAIN_PROCESS) { throw failure }
                }
                assertEquals("SCP-CRYPTO-4060", error.code)
                assertSame(failure, error.cause)
            }

            var opened = false
            val refused = assertThrows<ScpException> {
                AndroidKeyCustody.openPreferences("other.app", MAIN_PROCESS) {
                    opened = true
                    prefs
                }
            }
            assertEquals("SCP-CRYPTO-4060", refused.code)
            assertFalse(opened, "the preferences were opened outside the main process")
            assertSame(prefs, AndroidKeyCustody.openPreferences(MAIN_PROCESS, MAIN_PROCESS) { prefs })

            // A file that opens but whose role index cannot be read fails construction typed too.
            val unreadable = assertThrows<ScpException> { custody(store = UnreadableKeyPrefs(prefs, "scp.role.ids")) }
            assertEquals("SCP-CRYPTO-4060", unreadable.code)
            assertTrue(unreadable.cause is ClassCastException, "cause: ${unreadable.cause}")
        }
    }
}
