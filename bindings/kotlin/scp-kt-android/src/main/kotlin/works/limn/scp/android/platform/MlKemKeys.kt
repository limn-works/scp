// MlKemKeys.kt — MLKEM1024-P384 HPKE keys for AndroidKeyCustody (ADR-073 decision 7)
//
// No Android key store runs ML-KEM, so the key is its 32-byte seed, which the Keystore
// AES-256-GCM master key of the adapter's EncryptedSharedPreferences encrypts at rest (spec 17
// §17.8, the Android row). The KEM itself runs in the Rust `scp-crypto` code behind the
// `scp-ffi-uniffi` exports in `mlkem1024p384_host.rs`, so this host re-implements none of it.
// Every seed copy read out of the preferences is wiped before the call returns.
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
 * The MLKEM1024-P384 HPKE keys of an [AndroidKeyCustody], each a 32-byte seed committed to
 * [prefs] under `scp.mlkem1024p384.<keyId>`. Each key's role lives in [KeyRoles] beside it.
 *
 * @param prefs The same preferences [AndroidKeyCustody] persists its software keys in.
 */
internal class MlKemKeys(private val prefs: SharedPreferences) {
    /** Whether a seed sits under [keyId]. Reads no value, so it decrypts nothing. */
    fun contains(keyId: String): Boolean = prefs.contains(prefsKey(keyId))

    /**
     * Draws a fresh seed and commits it under [keyId], then wipes the local copy.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` when the seed does not commit.
     */
    fun generate(keyId: String): KeyHandle {
        val seed = ByteArray(SEED_SIZE).also { SecureRandom().nextBytes(it) }
        try {
            val encoded = Base64.getEncoder().encodeToString(seed)
            if (!prefs.edit().putString(prefsKey(keyId), encoded).commit()) {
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
     * The 32-byte KEM shared secret of [enc] under [keyId].
     *
     * @throws ScpException with code `SCP-VALID-7005` when [enc] is not 1,665 bytes or its P-384
     *   share is not a valid point.
     */
    fun decapsulate(keyId: String, enc: ByteArray): ByteArray =
        withSeed(keyId) { bridged { mlkem1024p384Decapsulate(it, enc) } }

    /**
     * Removes the seed of [keyId] with `commit()` and confirms by re-reading that it is gone
     * (section 9.15). [DestructionMethod.SOFTWARE_ONLY].
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` if the removal does not commit or the seed
     *   is still present.
     */
    fun destroy(keyId: String): DestructionAttestation {
        val committed = prefs.edit().remove(prefsKey(keyId)).commit()
        if (!committed || prefs.contains(prefsKey(keyId))) {
            custodyFailure("Key destruction failed: the seed of key $keyId persisted")
        }
        return DestructionAttestation(method = DestructionMethod.SOFTWARE_ONLY, confirmed = true)
    }

    /**
     * Runs [block] on the decoded seed of [keyId] and wipes the seed after.
     *
     * @throws ScpException with code `SCP-CRYPTO-4006` when no seed sits under [keyId], and
     *   `SCP-CRYPTO-4060` when the stored seed is not 32 bytes.
     */
    private inline fun <T> withSeed(keyId: String, block: (ByteArray) -> T): T {
        val stored = prefs.getString(prefsKey(keyId), null)
            ?: throw ScpException("Key not found: $keyId", KEY_NOT_FOUND)
        val seed = Base64.getDecoder().decode(stored)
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
        const val PREFS_KEY_PREFIX = "scp.mlkem1024p384."
        const val SEED_SIZE = 32

        fun prefsKey(keyId: String): String = "$PREFS_KEY_PREFIX$keyId"
    }
}
