// Instrumented composite signing and MLKEM1024-P384 custody tests (ADR-027, spec 17 §17.8). They run
// `AndroidKeyCustody(context)`, the production constructor, against the device's own Android
// Keystore and EncryptedSharedPreferences, and check what the JVM fake cannot: that Keystore
// accepts the AES-256-GCM spec that seals each seed, that a seal opens only under its own Keystore
// key after a new instance reopens the real encrypted file, and that destroy leaves no Keystore key
// and no sealed entry behind. Every composite field is checked with the bridge's verifier, and
// every decapsulation against the shared secret of the bridge's testing seal.
//
// Every test records the ids it mints; `@After` destroys any still present and asserts that no
// Keystore key and no sealed entry remains for them.
//
// The suite runs in the test app's main process, the only process the adapter accepts.

package works.limn.scp.android.platform

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.security.KeyStore
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.scp.CustodyKeyRole
import uniffi.scp.CustodyKeyType
import uniffi.scp.ScpException
import uniffi.scp.TestingCallbackCustody
import uniffi.scp.testingCompositeVerify
import uniffi.scp.testingMlkem1024p384Encapsulate

private const val ACTIVE = "SCP-ACTIVE-SIGNATURE-V1"
private const val SIGN_ITERATIONS = 8

@RunWith(AndroidJUnit4::class)
class AndroidKeyCustodyCompositeInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val minted = mutableListOf<String>()

    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /**
     * A second view of the custody's encrypted file, for asserting what it holds. The context
     * caches one `SharedPreferences` per file name, so this reader sees every committed write.
     */
    private val prefs: SharedPreferences =
        EncryptedSharedPreferences.create(
            AndroidKeyCustody.PREFS_FILENAME,
            MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC),
            context,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )

    private fun sealName(id: String) = "scp.composite-signing.$id"

    private fun kemSealName(id: String) = "scp.mlkem1024p384.$id"

    @After
    fun nothingRemainsForMintedIds() {
        val custody = AndroidKeyCustody(context)
        for (id in minted) {
            runCatching { custody.destroyKeyById(id) }
        }
        for (id in minted) {
            assertFalse("Keystore key of $id remains", keyStore.containsAlias(sealName(id)))
            assertNull("sealed seed of $id remains", prefs.getString(sealName(id), null))
            assertFalse("Keystore key of KEM key $id remains", keyStore.containsAlias(kemSealName(id)))
            assertNull("sealed KEM seed of $id remains", prefs.getString(kemSealName(id), null))
        }
    }

    @Test
    fun compositeSignVerifiesThroughTheBridge(): Unit = runBlocking {
        val bridge = TestingCallbackCustody(UniffiKeyCustody(AndroidKeyCustody(context)))
        val id = bridge.generateKeypair(CustodyKeyType.COMPOSITE_SIGNING).also { minted += it }
        val publicKey = bridge.publicKey(id)
        assertEquals(2689, publicKey.size)
        assertTrue("the seed is sealed under a Keystore key of its own", keyStore.containsAlias(sealName(id)))
        assertEquals("software", bridge.custodyType(id))
        repeat(SIGN_ITERATIONS) {
            val message = "iteration $it".toByteArray()
            val field = bridge.signComposite(id, message, ACTIVE)
            assertEquals(4732, field.size)
            assertTrue("verify rejected iteration $it", testingCompositeVerify(publicKey, message, ACTIVE, field))
        }
    }

    @Test
    fun compositeKeySurvivesANewInstance(): Unit = runBlocking {
        val first = UniffiKeyCustody(AndroidKeyCustody(context))
        val id = first.generateKeypair(CustodyKeyType.COMPOSITE_SIGNING, CustodyKeyRole.IDENTITY).also { minted += it }
        val publicKey = first.getPublicKey(id).publicKey

        val reopened = UniffiKeyCustody(AndroidKeyCustody(context))
        val reported = reopened.getPublicKey(id)
        assertEquals(CustodyKeyType.COMPOSITE_SIGNING, reported.keyType)
        assertEquals(CustodyKeyRole.IDENTITY, reported.role)
        assertArrayEquals(publicKey, reported.publicKey)
        val message = "after a new instance".toByteArray()
        assertTrue(testingCompositeVerify(publicKey, message, "", reopened.signComposite(id, message, "")))
    }

    /**
     * The wrapping-key path on the device: an MLKEM1024-P384 key minted through the production
     * adapter seals its seed under a real Keystore key, decapsulates the bridge's testing seal to
     * that seal's shared secret, and does so again after a new instance reopens the real file.
     * Fails if the device's Keystore refuses the AES spec, the seal does not round-trip, or the
     * adapter decapsulates under another key.
     */
    @Test
    fun mlkemDecapsulateMatchesTheBridgeSeal(): Unit = runBlocking {
        val provider = UniffiKeyCustody(AndroidKeyCustody(context))
        val id = provider.generateKeypair(CustodyKeyType.HPKE_ML_KEM1024_P384, CustodyKeyRole.OPERATIONAL)
            .also { minted += it }
        val reported = provider.getPublicKey(id)
        assertEquals(CustodyKeyType.HPKE_ML_KEM1024_P384, reported.keyType)
        assertEquals(1665, reported.publicKey.size)
        assertTrue("the seed is sealed under a Keystore key of its own", keyStore.containsAlias(kemSealName(id)))

        val sealed = testingMlkem1024p384Encapsulate(reported.publicKey)
        assertArrayEquals(sealed.sharedSecret, provider.decapsulate(id, sealed.enc))

        val reopened = UniffiKeyCustody(AndroidKeyCustody(context))
        assertArrayEquals(sealed.sharedSecret, reopened.decapsulate(id, sealed.enc))
        reopened.destroyKey(id)
        assertFalse(keyStore.containsAlias(kemSealName(id)))
        assertNull(prefs.getString(kemSealName(id), null))
    }

    @Test
    fun destroyRemovesTheKeystoreKeyAndTheSealedSeed(): Unit = runBlocking {
        val provider = UniffiKeyCustody(AndroidKeyCustody(context))
        val id = provider.generateKeypair(CustodyKeyType.COMPOSITE_SIGNING, CustodyKeyRole.OPERATIONAL)
            .also { minted += it }
        provider.destroyKey(id)
        assertFalse(keyStore.containsAlias(sealName(id)))
        assertNull(prefs.getString(sealName(id), null))
        val error = runCatching { provider.signComposite(id, byteArrayOf(1), ACTIVE) }.exceptionOrNull()
        assertEquals("SCP-CRYPTO-4006", (error as? ScpException.Crypto)?.code)
        assertEquals("in_memory", provider.custodyType(id))
    }
}
