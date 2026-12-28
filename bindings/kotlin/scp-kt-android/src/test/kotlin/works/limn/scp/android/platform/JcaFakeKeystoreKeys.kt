// JcaFakeKeystoreKeys.kt — a JVM stand-in for Android Keystore in AndroidKeyCustody tests.
//
// JVM tests cannot reach AndroidKeyStore, so this fake keeps its keys in maps. Ed25519 entries
// are markers (no JVM test signs with a Keystore identity), HMAC entries compute a real
// HMAC-SHA256, and AES entries seal with a real AES-256-GCM, so a sealed composite signing or
// MLKEM1024-P384 seed opens only under its own key and additional data. Switches inject the
// failures the custody must survive.
//
// Provenance: ADR-027 (Android Platform Adapter), spec 17 §17.8 (sealed seeds).

package works.limn.scp.android.platform

import java.security.KeyStoreException
import java.security.ProviderException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal class JcaFakeKeystoreKeys(
    /** Makes [generateHmacSha256] throw. */
    var failHmacGeneration: Boolean = false,
    /** Makes [deleteEntry] return without deleting. */
    var ignoreDeletes: Boolean = false,
) : KeystoreKeys {
    /** Aliases whose next [deleteEntry] throws, once each. */
    val failDeleteOnce: MutableSet<String> = mutableSetOf()
    val ed25519 = mutableSetOf<String>()
    val hmacKeys = mutableMapOf<String, ByteArray>()
    val aesKeys = mutableMapOf<String, ByteArray>()

    override fun generateEd25519(alias: String) {
        ed25519.add(alias)
    }

    override fun generateHmacSha256(alias: String) {
        if (failHmacGeneration) throw ProviderException("injected HMAC generation failure")
        hmacKeys[alias] = ByteArray(32).also { SecureRandom().nextBytes(it) }
    }

    override fun hmacSha256(alias: String, vararg parts: ByteArray): ByteArray? {
        val key = hmacKeys[alias] ?: return null
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        parts.forEach { mac.update(it) }
        return mac.doFinal()
    }

    override fun containsAlias(alias: String): Boolean =
        alias in ed25519 || alias in hmacKeys || alias in aesKeys

    override fun deleteEntry(alias: String) {
        if (failDeleteOnce.remove(alias)) throw KeyStoreException("injected delete failure")
        if (ignoreDeletes) return
        ed25519.remove(alias)
        hmacKeys.remove(alias)
        aesKeys.remove(alias)?.fill(0)
    }

    override fun sealUnderNewAesKey(alias: String, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        aesKeys[alias] = key
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return nonce + cipher.doFinal(plaintext)
    }

    override fun openAesGcm(alias: String, aad: ByteArray, sealed: ByteArray): ByteArray? {
        val key = aesKeys[alias] ?: return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, sealed, 0, 12))
        cipher.updateAAD(aad)
        return cipher.doFinal(sealed, 12, sealed.size - 12)
    }
}
