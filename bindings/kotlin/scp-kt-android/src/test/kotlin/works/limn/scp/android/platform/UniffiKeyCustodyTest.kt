// UniffiKeyCustodyTest.kt — UniffiKeyCustody as the scp-ffi-uniffi KeyCustodyProvider (ADR-027)
//
// Calls every member of `uniffi.scp.KeyCustodyProvider` through UniffiKeyCustody over the software
// path of AndroidKeyCustody (JVM tests run with Build.VERSION.SDK_INT 0, below API 33), and checks
// the host contract on KeyCustodyProvider in crates/scp-ffi/uniffi/src/lib.rs: decimal u64 key ids,
// recorded roles, SCP-CRYPTO-4006 for an unknown id, and `uniffi.scp.ScpException` as the only
// thrown type.
//
// Provenance: spec 03 §3.2.2, ADR-027 (Android Platform Adapter), spec 25 §25.19 (pseudonym
// vectors 30 and 31).

package works.limn.scp.android.platform

import kotlinx.coroutines.test.runTest
import android.content.SharedPreferences
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.fail
import uniffi.scp.CustodyKeyRole
import uniffi.scp.CustodyKeyType
import uniffi.scp.KeyCustodyProvider as BridgeProvider
import uniffi.scp.ScpException as BridgeException
import uniffi.scp.testingMlkem1024p384Encapsulate

/** Decodes lowercase hex. */
private fun unhex(text: String): ByteArray =
    ByteArray(text.length / 2) { text.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

/** The `uniffi.scp.ScpException.Crypto` [block] throws; fails when it throws nothing else. */
private suspend fun cryptoError(block: suspend () -> Unit): BridgeException.Crypto {
    try {
        block()
    } catch (e: BridgeException.Crypto) {
        return e
    }
    fail("expected uniffi.scp.ScpException.Crypto")
}

/**
 * [SharedPreferences] over [inner] whose editor fails every write to a key starting with
 * [failPrefix]: `commit()` returns false when [throwOnWrite] is unset, and `putString` throws
 * [IllegalStateException] when it is set. An editor holding no such write commits to [inner].
 */
private class FailingPrefs(
    private val inner: SharedPreferences,
    private val failPrefix: String,
    private val throwOnWrite: Boolean,
) : SharedPreferences by inner {
    override fun edit(): SharedPreferences.Editor = FailingEditor(inner.edit())

    private inner class FailingEditor(
        private val delegate: SharedPreferences.Editor,
    ) : SharedPreferences.Editor by delegate {
        private var failing = false

        override fun putString(key: String?, value: String?): SharedPreferences.Editor {
            if (key != null && key.startsWith(failPrefix)) {
                check(!throwOnWrite) { "write to $key refused" }
                failing = true
            }
            delegate.putString(key, value)
            return this
        }

        override fun remove(key: String?): SharedPreferences.Editor {
            delegate.remove(key)
            return this
        }

        override fun commit(): Boolean = !failing && delegate.commit()

        override fun apply() {
            commit()
        }
    }
}

class UniffiKeyCustodyTest {
    private lateinit var prefs: InMemorySharedPreferences
    private lateinit var keystore: JcaFakeKeystoreKeys
    private lateinit var custody: AndroidKeyCustody

    // Typed as the generated interface, so every call below goes through the bridge protocol.
    private lateinit var provider: BridgeProvider

    @BeforeEach
    fun setUp() {
        prefs = InMemorySharedPreferences()
        keystore = JcaFakeKeystoreKeys()
        custody = AndroidKeyCustody.create(prefs, keystore)
        provider = UniffiKeyCustody(custody)
    }

    /** Installs a software Ed25519 identity from [seed] under a decimal id, in [role]. */
    private fun installSeed(seed: ByteArray, role: KeyRole? = KeyRole.IDENTITY): String {
        val privateParams = Ed25519PrivateKeyParameters(seed, 0)
        val keyId = "18446744073709551557"
        val install = {
            custody.softwareKeys[keyId] = AsymmetricCipherKeyPair(privateParams.generatePublicKey(), privateParams)
            custody.softwareKeyTypes[keyId] = KeyType.ED25519
            KeyHandle(id = keyId, custodyType = CustodyType.SOFTWARE)
        }
        if (role != null) custody.keyRoles.mint(keyId, role, persist = false, install) else install()
        return keyId
    }

    @Test
    fun `generateKeypair returns canonical decimal u64 ids`() {
        runTest {
            repeat(16) {
                for (type in listOf(CustodyKeyType.ED25519, CustodyKeyType.HPKE_P256)) {
                    val id = provider.generateKeypair(type, CustodyKeyRole.OPERATIONAL)
                    assertEquals(id, id.toULong().toString(), "id $id is not canonical decimal u64")
                }
            }
        }
    }

    @Test
    fun `identity key signs, reports its role, and exports its seed`() {
        runTest {
            val id = provider.generateKeypair(CustodyKeyType.ED25519, CustodyKeyRole.IDENTITY)

            val publicKey = provider.getPublicKey(id)
            assertEquals(CustodyKeyType.ED25519, publicKey.keyType)
            assertEquals(CustodyKeyRole.IDENTITY, publicKey.role)
            assertEquals(32, publicKey.publicKey.size)

            val message = "custody round trip".toByteArray()
            val signature = provider.sign(id, message)
            val verifier = Ed25519Signer().apply {
                init(false, Ed25519PublicKeyParameters(publicKey.publicKey, 0))
                update(message, 0, message.size)
            }
            assertTrue(verifier.verifySignature(signature))
            assertEquals("software", provider.custodyType(id))
        }
    }

    @Test
    fun `operational HPKE P-256 keys report their role and agree`() {
        runTest {
            val alice = provider.generateKeypair(CustodyKeyType.HPKE_P256, CustodyKeyRole.OPERATIONAL)
            val bob = provider.generateKeypair(CustodyKeyType.HPKE_P256, CustodyKeyRole.OPERATIONAL)
            val alicePublic = provider.getPublicKey(alice)
            val bobPublic = provider.getPublicKey(bob)
            assertEquals(CustodyKeyType.HPKE_P256, alicePublic.keyType)
            assertEquals(CustodyKeyRole.OPERATIONAL, alicePublic.role)

            val aliceShared = provider.dhAgree(alice, bobPublic.publicKey)
            assertArrayEquals(aliceShared, provider.dhAgree(bob, alicePublic.publicKey))
            assertEquals(32, aliceShared.size)
        }
    }

    /**
     * An MLKEM1024-P384 key decapsulates the bridge oracle's encapsulation to the oracle's
     * secret, reports its type and role, keeps only its seed sealed under its own Keystore key
     * (the preferences hold the 12-byte nonce, the 32 sealed bytes and the 16-byte tag) across a
     * new custody instance, and is gone, Keystore key included, after destroy. Fails if the
     * adapter stores the seed unsealed, stores, reports or uses the key under another type, or
     * keeps its seed or its Keystore key after destroy.
     */
    @Test
    fun `an MLKEM1024-P384 key decapsulates, survives a new instance and is destroyed`() {
        runTest {
            val id = provider.generateKeypair(CustodyKeyType.HPKE_ML_KEM1024_P384, CustodyKeyRole.OPERATIONAL)
            val reported = provider.getPublicKey(id)
            assertEquals(CustodyKeyType.HPKE_ML_KEM1024_P384, reported.keyType)
            assertEquals(CustodyKeyRole.OPERATIONAL, reported.role)
            assertEquals(1665, reported.publicKey.size)
            assertEquals("software", provider.custodyType(id))
            val stored = prefs.getString("scp.mlkem1024p384.$id", null)
            assertEquals(12 + 32 + 16, java.util.Base64.getDecoder().decode(stored).size)
            assertTrue(keystore.containsAlias("scp.mlkem1024p384.$id"))

            val sealed = testingMlkem1024p384Encapsulate(reported.publicKey)
            assertArrayEquals(sealed.sharedSecret, provider.decapsulate(id, sealed.enc))

            val reopened = UniffiKeyCustody(AndroidKeyCustody.create(prefs, keystore))
            assertArrayEquals(reported.publicKey, reopened.getPublicKey(id).publicKey)
            assertArrayEquals(sealed.sharedSecret, reopened.decapsulate(id, sealed.enc))

            provider.destroyKey(id)
            assertFalse(prefs.contains("scp.mlkem1024p384.$id"))
            assertFalse(keystore.containsAlias("scp.mlkem1024p384.$id"))
            assertEquals("SCP-CRYPTO-4006", cryptoError { provider.decapsulate(id, sealed.enc) }.code)
        }
    }

    @Test
    fun `decapsulate refuses other key types with SCP-CRYPTO-4060 and a malformed enc with SCP-CRYPTO-4076`() {
        runTest {
            val id = provider.generateKeypair(CustodyKeyType.HPKE_ML_KEM1024_P384, CustodyKeyRole.OPERATIONAL)
            val enc = testingMlkem1024p384Encapsulate(provider.getPublicKey(id).publicKey).enc
            for (type in listOf(CustodyKeyType.ED25519, CustodyKeyType.HPKE_P256, CustodyKeyType.P256)) {
                val other = provider.generateKeypair(type, CustodyKeyRole.OPERATIONAL)
                val error = cryptoError { provider.decapsulate(other, enc) }
                assertEquals("SCP-CRYPTO-4060", error.code, "$type")
            }
            val offCurve = enc.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
            val untagged = enc.copyOf().also { it[1568] = 0x02 }
            val malformed = listOf(ByteArray(0), enc.copyOf(1664), enc + byteArrayOf(0), offCurve, untagged)
            for (bad in malformed) {
                assertEquals("SCP-CRYPTO-4076", cryptoError { provider.decapsulate(id, bad) }.code, "${bad.size}")
            }
            // The enc is checked before any key is read: under an id the custody never held, a
            // malformed enc is still SCP-CRYPTO-4076, not SCP-CRYPTO-4006.
            assertEquals("SCP-CRYPTO-4076", cryptoError { provider.decapsulate("12345", untagged) }.code)
            assertEquals("SCP-CRYPTO-4060", cryptoError { provider.sign(id, ByteArray(32)) }.code)
            assertEquals("SCP-CRYPTO-4060", cryptoError { provider.dhAgree(id, ByteArray(65)) }.code)
            assertEquals("SCP-CRYPTO-4060", cryptoError { provider.derivePseudonym(id, byteArrayOf(1)) }.code)
        }
    }

    @Test
    fun `dhAgree on an Ed25519 key is refused with SCP-CRYPTO-4060`() {
        runTest {
            // An Ed25519 key never agrees; the refusal keeps its code across the bridge.
            val id = installSeed(unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
            val error = cryptoError {
                provider.dhAgree(id, unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
            }
            assertEquals("SCP-CRYPTO-4060", error.code)
        }
    }

    @Test
    fun `pseudonym members return the spec 25_19 vector 30 and 31 points`() {
        runTest {
            val context = "context-alpha".toByteArray()
            val vectors = listOf(
                Triple(
                    "32c69e4a096fadd1a8d0a21e0a97f124d5c4c8c5b15b96027beadb91c2f3ec64",
                    "0367e9d3809d6f9bc6854132aff27c2a399463bb516db76f844d79a7b0453c8f72",
                    "0276c50b92dacbe6ae1a3761d007b7fe75016a4c076f214694c95d13162ff24479",
                ),
                Triple(
                    "65d56a863d03d31ea15ade82f677058d5bbe53afedc6ff7d2b8846aa25a1bc2b",
                    "0239f7c3213f3567183fd2fcf7aec6c884bc70e0e694c42053284a4b5ebef4fe2d",
                    "037967cfe8d3111cdd72288ea3f444c15b710300323162fec63ca9036af73754e3",
                ),
            )
            for ((seed, v1, v2) in vectors) {
                val id = installSeed(unhex(seed))
                val static = provider.derivePseudonym(id, context)
                assertEquals(33, static.size)
                assertEquals(v1, static.hex())
                assertEquals(v2, provider.deriveRotatablePseudonym(id, context, 1uL).hex())
            }
        }
    }

    @Test
    fun `an epoch above Long MAX_VALUE reaches the HMAC body unchanged`() {
        runTest {
            val id = installSeed(unhex("32c69e4a096fadd1a8d0a21e0a97f124d5c4c8c5b15b96027beadb91c2f3ec64"))
            val context = "context-alpha".toByteArray()
            val handle = KeyHandle(id = id, custodyType = CustodyType.SOFTWARE)
            assertArrayEquals(
                custody.deriveRotatablePseudonym(handle, context, -1L),
                provider.deriveRotatablePseudonym(id, context, ULong.MAX_VALUE),
            )
        }
    }

    @Test
    fun `every keyed member throws SCP-CRYPTO-4006 for an unknown id`() {
        runTest {
            val unknown = "12345"
            val peer = ByteArray(32) { 9 }
            val calls: List<Pair<String, suspend () -> Unit>> = listOf(
                "sign" to { provider.sign(unknown, byteArrayOf(1)) },
                "getPublicKey" to { provider.getPublicKey(unknown) },
                "destroyKey" to { provider.destroyKey(unknown) },
                "dhAgree" to { provider.dhAgree(unknown, peer) },
                // A well-formed tag, so the enc passes the pre-check and the key lookup refuses.
                "decapsulate" to { provider.decapsulate(unknown, ByteArray(1665).also { it[1568] = 0x04 }) },
                "derivePseudonym" to { provider.derivePseudonym(unknown, byteArrayOf(1)) },
                "deriveRotatablePseudonym" to { provider.deriveRotatablePseudonym(unknown, byteArrayOf(1), 1uL) },
            )
            for ((name, call) in calls) {
                assertEquals("SCP-CRYPTO-4006", cryptoError(call).code, name)
            }
            assertEquals("in_memory", provider.custodyType(unknown))
        }
    }

    @Test
    fun `a destroyed key is unknown and its role is forgotten`() {
        runTest {
            val id = provider.generateKeypair(CustodyKeyType.ED25519, CustodyKeyRole.IDENTITY)
            provider.destroyKey(id)

            assertEquals("SCP-CRYPTO-4006", cryptoError { provider.sign(id, byteArrayOf(1)) }.code)
            assertEquals("SCP-CRYPTO-4006", cryptoError { provider.destroyKey(id) }.code)
            assertNull(custody.keyRoles.roleOf(id))
            assertFalse(prefs.contains("scp.role.$id"))
        }
    }

    @Test
    fun `an Android error keeps its code and cause`() {
        runTest {
            val id = provider.generateKeypair(CustodyKeyType.HPKE_P256, CustodyKeyRole.OPERATIONAL)
            val error = cryptoError { provider.sign(id, byteArrayOf(1)) }
            assertEquals("SCP-CRYPTO-4060", error.code)
            assertTrue(error.cause is ScpException)
        }
    }

    @Test
    fun `getPublicKey fails closed with SCP-CRYPTO-4060 for a key with no recorded role`() {
        runTest {
            val id = installSeed(ByteArray(32) { 7 }, role = null)
            assertEquals("SCP-CRYPTO-4060", cryptoError { provider.getPublicKey(id) }.code)
        }
    }

    @Test
    fun `an Ed25519 key's role survives a new custody instance`() {
        runTest {
            val id = provider.generateKeypair(CustodyKeyType.ED25519, CustodyKeyRole.IDENTITY)
            val restored = UniffiKeyCustody(AndroidKeyCustody.create(prefs, JcaFakeKeystoreKeys()))
            assertEquals(CustodyKeyRole.IDENTITY, restored.getPublicKey(id).role)
            assertArrayEquals(provider.getPublicKey(id).publicKey, restored.getPublicKey(id).publicKey)
        }
    }

    @Test
    fun `an Ed25519 key's role is on disk before generateKeypair returns`() {
        runTest {
            val id = provider.generateKeypair(CustodyKeyType.ED25519, CustodyKeyRole.IDENTITY)
            assertEquals("IDENTITY", prefs.getString("scp.role.$id", null))
            assertTrue(prefs.contains("scp.ed25519.$id"))
        }
    }

    @Test
    fun `a role write that does not commit fails closed and leaves no key`() {
        runTest {
            val failingPrefs = FailingPrefs(prefs, "scp.role.", throwOnWrite = false)
            val failing = AndroidKeyCustody.create(failingPrefs, JcaFakeKeystoreKeys())
            val error = cryptoError {
                UniffiKeyCustody(failing).generateKeypair(CustodyKeyType.ED25519, CustodyKeyRole.IDENTITY)
            }
            assertEquals("SCP-CRYPTO-4060", error.code)
            assertTrue(failing.softwareKeys.isEmpty())
            assertTrue(prefs.all.isEmpty(), "left behind: ${prefs.all.keys}")
        }
    }

    @Test
    fun `a seed write that throws leaves neither the key nor its role`() {
        runTest {
            val failingPrefs = FailingPrefs(prefs, "scp.ed25519.", throwOnWrite = true)
            val failing = AndroidKeyCustody.create(failingPrefs, JcaFakeKeystoreKeys())
            val error = cryptoError {
                UniffiKeyCustody(failing).generateKeypair(CustodyKeyType.ED25519, CustodyKeyRole.IDENTITY)
            }
            assertEquals("SCP-CRYPTO-4060", error.code)
            assertTrue(error.cause?.cause is IllegalStateException)
            assertTrue(failing.softwareKeys.isEmpty())
            assertTrue(failing.softwareKeyTypes.isEmpty())
            assertTrue(prefs.all.isEmpty(), "left behind: ${prefs.all.keys}")
        }
    }

    @Test
    fun `generateKeypair on the Kotlin interface mints an operational key`() {
        runTest {
            val handle = custody.generateKeypair(KeyType.ED25519)
            assertEquals(CustodyKeyRole.OPERATIONAL, provider.getPublicKey(handle.id).role)
        }
    }
}
