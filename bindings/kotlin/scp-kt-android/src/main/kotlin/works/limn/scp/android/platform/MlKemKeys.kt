// MlKemKeys.kt — MLKEM1024-P384 HPKE keys for AndroidKeyCustody (ADR-073 decision 7)
//
// No Android key store runs ML-KEM, so the key is its 32-byte seed, sealed under a
// non-exportable Keystore AES-256-GCM key of its own; the sealed bytes sit in the adapter's
// EncryptedSharedPreferences (spec 17 §17.8, the Android row). The seed exists only as a
// ByteArray, never as a String: it is drawn, sealed, opened and handed to the helper as bytes,
// and each copy is wiped before the call returns. Destroying a key deletes its Keystore key as
// well as its sealed seed, so a copy of the sealed bytes left on disk no longer opens. The KEM
// runs in the Rust `scp-crypto` code behind the `scp-ffi-uniffi` exports in
// `mlkem1024p384_host.rs`, so this host re-implements none of it.
//
// Provenance: ADR-073 decision 7, spec 17 §17.8, ADR-027 (Android Platform Adapter).

package works.limn.scp.android.platform

import android.content.SharedPreferences
import java.security.SecureRandom
import java.util.Base64
import uniffi.scp.mlkem1024p384Decapsulate
import uniffi.scp.mlkem1024p384PublicKey
import uniffi.scp.ScpException as BridgeException

/**
 * The MLKEM1024-P384 HPKE keys of an [AndroidKeyCustody], each a 32-byte seed sealed under the
 * Keystore AES-256-GCM key at `scp.mlkem1024p384.<keyId>` and committed to [prefs] under the
 * same name. Each key's role lives in [KeyRoles] beside it.
 *
 * @param prefs The same preferences [AndroidKeyCustody] persists its software keys in.
 * @param keystore The Keystore operations that seal and open each seed.
 */
internal class MlKemKeys(private val prefs: SharedPreferences, private val keystore: KeystoreKeys) {
    /** Whether a sealed seed sits under [keyId]. Reads no value, so it decrypts nothing. */
    fun contains(keyId: String): Boolean = prefs.contains(name(keyId))

    /**
     * Draws a fresh seed, seals it under a new Keystore key and commits the sealed bytes under
     * [keyId], then wipes the seed.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` when the seed does not commit.
     */
    fun generate(keyId: String): KeyHandle {
        val seed = ByteArray(SEED_SIZE).also { SecureRandom().nextBytes(it) }
        try {
            val sealed = keystore.sealUnderNewAesKey(name(keyId), aad(keyId), seed)
            if (!prefs.edit().putString(name(keyId), Base64.getEncoder().encodeToString(sealed)).commit()) {
                keystore.deleteEntry(name(keyId))
                custodyFailure("Could not commit the seed of key $keyId")
            }
        } finally {
            seed.fill(0)
        }
        return KeyHandle(id = keyId, custodyType = CustodyType.SOFTWARE)
    }

    /** The 1,665-byte public key of [keyId], derived from its seed. */
    fun publicKey(keyId: String): ByteArray = withSeed(keyId) { bridged { mlkem1024p384PublicKey(it) } }

    /**
     * The 32-byte KEM shared secret of [enc] under [keyId]. [AndroidKeyCustody.decapsulate]
     * checks [enc]'s length and P-384 tag before it calls this; the helper checks the point
     * before it expands the seed.
     *
     * @throws ScpException with code `SCP-CRYPTO-4076` when [enc] is not 1,665 bytes or its P-384
     *   share is not a valid point.
     */
    fun decapsulate(keyId: String, enc: ByteArray): ByteArray =
        withSeed(keyId) { bridged { mlkem1024p384Decapsulate(it, enc) } }

    /**
     * Removes the sealed seed of [keyId] with `commit()` and deletes its Keystore key, then
     * confirms by re-reading that both are gone (section 9.15). [DestructionMethod.SOFTWARE_ONLY].
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` if the removal does not commit, or the
     *   sealed seed or its Keystore key is still present.
     */
    fun destroy(keyId: String): DestructionAttestation {
        val committed = prefs.edit().remove(name(keyId)).commit()
        keystore.deleteEntry(name(keyId))
        if (!committed || prefs.contains(name(keyId)) || keystore.containsAlias(name(keyId))) {
            custodyFailure("Key destruction failed: the seed of key $keyId persisted")
        }
        return DestructionAttestation(method = DestructionMethod.SOFTWARE_ONLY, confirmed = true)
    }

    /**
     * Runs [block] on the opened seed of [keyId] and wipes the seed after.
     *
     * @throws ScpException with code `SCP-CRYPTO-4006` when no seed sits under [keyId], and
     *   `SCP-CRYPTO-4060` when its Keystore key is gone or the opened seed is not 32 bytes.
     */
    private inline fun <T> withSeed(keyId: String, block: (ByteArray) -> T): T {
        // The stored String is the sealed seed, not the seed.
        val stored = prefs.getString(name(keyId), null)
            ?: throw ScpException("Key not found: $keyId", KEY_NOT_FOUND)
        val seed = keystore.openAesGcm(name(keyId), aad(keyId), Base64.getDecoder().decode(stored))
            ?: custodyFailure("The Keystore key that seals key $keyId is gone")
        try {
            if (seed.size != SEED_SIZE) custodyFailure("The seed of key $keyId is ${seed.size} bytes")
            return block(seed)
        } finally {
            seed.fill(0)
        }
    }

    /** Maps a bridge error to this package's [ScpException], keeping its code. */
    private inline fun <T> bridged(call: () -> T): T = try {
        call()
    } catch (e: BridgeException.Validation) {
        throw ScpException(e.msg, e.code, e)
    } catch (e: BridgeException.Crypto) {
        throw ScpException(e.msg, e.code, e)
    }

    private companion object {
        const val NAME_PREFIX = "scp.mlkem1024p384."
        const val SEED_SIZE = 32

        /** The preference key and Keystore alias of [keyId]. */
        fun name(keyId: String): String = "$NAME_PREFIX$keyId"

        /** The AES-GCM additional data of [keyId]'s sealed seed, so a seal moved to another id fails. */
        fun aad(keyId: String): ByteArray = "scp-android-custody/hpke-mlkem1024-p384/$keyId".toByteArray()
    }
}
