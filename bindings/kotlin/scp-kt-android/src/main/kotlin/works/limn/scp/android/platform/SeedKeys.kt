// SeedKeys.kt — composite signing and MLKEM1024-P384 HPKE keys for AndroidKeyCustody
// (spec 09 §9.5, ADR-073 decisions 1 and 7)
//
// No Android key store signs with the ML-DSA-87 + ECDSA P-384 composite or runs ML-KEM, so each
// such key is its 32-byte seed, sealed under a non-exportable Keystore AES-256-GCM key of its own;
// the sealed bytes sit in the adapter's EncryptedSharedPreferences (spec 17 §17.8, the Android
// row). The seed exists only as a ByteArray, never as a String: it is drawn, sealed, opened and
// handed to the bridge helper as bytes, and each copy is wiped before the call returns.
// Destroying a key deletes its Keystore key as well as its sealed seed, so a copy of the sealed
// bytes left on disk no longer opens. The composite signature and the KEM run in the Rust
// `scp-crypto` code behind the `scp-ffi-uniffi` exports (`sign_with_composite_seed`,
// `composite_public_key`, `mlkem1024p384_decapsulate`, `mlkem1024p384_public_key`), so this host
// re-implements none of it.
//
// Provenance: spec 09 §9.5 ("Keys from seeds"), spec 17 §17.8, ADR-073 decisions 1 and 7,
// ADR-027 (Android Platform Adapter).

package works.limn.scp.android.platform

import android.content.SharedPreferences
import java.security.SecureRandom
import java.util.Base64
import uniffi.scp.compositePublicKey
import uniffi.scp.mlkem1024p384Decapsulate
import uniffi.scp.mlkem1024p384PublicKey
import uniffi.scp.signWithCompositeSeed
import uniffi.scp.ScpException as BridgeException

/**
 * The kind of key a [SeedKeys] store holds, naming its preference key and Keystore alias prefix
 * and the label its sealed seed is bound to.
 *
 * @property type The [KeyType] of every key of this kind.
 * @property namePrefix The preference key and Keystore alias prefix; the key id follows it.
 */
internal enum class SeedKind(val type: KeyType, val namePrefix: String) {
    /** A composite ML-DSA-87 + ECDSA P-384 signing key (spec 09 §9.5). */
    COMPOSITE_SIGNING(KeyType.COMPOSITE_SIGNING, "scp.composite-signing."),

    /** An MLKEM1024-P384 HPKE key (ADR-073 decision 7). */
    HPKE_MLKEM1024_P384(KeyType.HPKE_MLKEM1024_P384, "scp.mlkem1024p384."),
}

/**
 * The [kind] keys of an [AndroidKeyCustody], each a 32-byte seed sealed under the Keystore
 * AES-256-GCM key at `<namePrefix><keyId>` and committed to [prefs] under the same name. Each
 * key's role lives in [KeyRoles] beside it.
 *
 * @param prefs The same preferences [AndroidKeyCustody] persists its software keys in.
 * @param keystore The Keystore operations that seal and open each seed.
 * @param kind The kind of key this store holds.
 */
internal class SeedKeys(
    private val prefs: SharedPreferences,
    private val keystore: KeystoreKeys,
    private val kind: SeedKind,
) {
    /** Whether a sealed seed sits under [keyId]. Reads no value, so it decrypts nothing. */
    fun contains(keyId: String): Boolean = prefs.contains(name(keyId))

    /**
     * Draws a fresh seed, seals it under a new Keystore key and commits the sealed bytes under
     * [keyId], then wipes the seed. A draw of 32 zero bytes, the seed anyone can derive (spec 09
     * §9.5, "Keys from seeds"), is drawn again.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` when the seed does not commit.
     */
    fun generate(keyId: String): KeyHandle {
        val seed = ByteArray(SEED_SIZE)
        val random = SecureRandom()
        do {
            random.nextBytes(seed)
        } while (seed.all { it == 0.toByte() })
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

    /**
     * The public key of [keyId], derived from its seed: the 2,689-byte composite encoding for a
     * composite signing key, the 1,665-byte KEM encoding for an MLKEM1024-P384 key.
     */
    fun publicKey(keyId: String): ByteArray = withSeed(keyId) { seed ->
        bridged {
            when (kind) {
                SeedKind.COMPOSITE_SIGNING -> compositePublicKey(seed)
                SeedKind.HPKE_MLKEM1024_P384 -> mlkem1024p384PublicKey(seed)
            }
        }
    }

    /**
     * The 4,732-byte composite signature field of the whole [message] under the §9.5 context
     * string [context], signed with the seed of [keyId]. The bridge helper derives the key, signs
     * and wipes its own copies; this wipes the opened seed.
     *
     * @throws ScpException with the helper's code for a context string §9.5 does not register.
     */
    fun signComposite(keyId: String, message: ByteArray, context: String): ByteArray {
        check(kind == SeedKind.COMPOSITE_SIGNING) { "signComposite on a ${kind.type.wire} store" }
        return withSeed(keyId) { bridged { signWithCompositeSeed(it, message, context) } }
    }

    /**
     * The 32-byte KEM shared secret of [enc] under [keyId]. [AndroidKeyCustody.decapsulate]
     * checks [enc]'s length and P-384 tag before it calls this; the helper checks the point
     * before it expands the seed.
     *
     * @throws ScpException with code `SCP-CRYPTO-4076` when [enc] is not 1,665 bytes or its P-384
     *   share is not a valid point.
     */
    fun decapsulate(keyId: String, enc: ByteArray): ByteArray {
        check(kind == SeedKind.HPKE_MLKEM1024_P384) { "decapsulate on a ${kind.type.wire} store" }
        return withSeed(keyId) { bridged { mlkem1024p384Decapsulate(it, enc) } }
    }

    /**
     * Deletes the Keystore key that seals [keyId]'s seed and confirms it is gone, then removes the
     * sealed seed with `commit()` and confirms by re-reading (section 9.15).
     * [DestructionMethod.SOFTWARE_ONLY]. The Keystore key goes first: a failure leaves the sealed
     * entry that names the key, so a retry finds the key and completes the destroy, and no
     * Keystore key outlives the entry that leads to it.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` if the Keystore key survives its deletion,
     *   the removal does not commit, or the sealed seed is still present.
     */
    fun destroy(keyId: String): DestructionAttestation {
        keystore.deleteEntry(name(keyId))
        if (keystore.containsAlias(name(keyId))) {
            custodyFailure("Key destruction failed: the Keystore key that seals key $keyId persisted")
        }
        val committed = prefs.edit().remove(name(keyId)).commit()
        if (!committed || prefs.contains(name(keyId))) {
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

    /** The preference key and Keystore alias of [keyId]. */
    private fun name(keyId: String): String = "${kind.namePrefix}$keyId"

    /**
     * The AES-GCM additional data of [keyId]'s sealed seed, binding it to its kind and id, so a
     * seal moved to another id or another kind fails to open.
     */
    private fun aad(keyId: String): ByteArray = "scp-android-custody/${kind.type.wire}/$keyId".toByteArray()

    private companion object {
        const val SEED_SIZE = 32
    }
}
