// AndroidKeyCustody.kt — KeyCustodyProvider implementation for Android (ADR-027)
//
// Three key types. An Ed25519 key lives in Keystore on API 33+ and in Bouncy Castle software
// below it. A composite signing key (ML-DSA-87 + ECDSA P-384, spec 09 §9.5) and an
// MLKEM1024-P384 HPKE key are each a 32-byte seed sealed under a Keystore AES-256-GCM key of its
// own, the sealed bytes in EncryptedSharedPreferences (spec 17 §17.8, SeedKeys.kt); no Android
// key store signs with the composite or runs ML-KEM, so the bridge's Rust helpers do, with the
// opened seed. StrongBox is not requested, because its 10-100x latency is incompatible with
// SCP's frequent signing.
//
// A Keystore Ed25519 key is reported as CustodyType.HARDWARE without reading KeyInfo, so a key
// that a software KeyMint holds is over-claimed.
// This class performs all signing and decapsulation itself and returns signatures, shared
// secrets and pseudonym points; no public method returns a private key (ADR-027 acceptance
// criterion 14).
// The pseudonym secret of a Keystore identity is a Keystore HMAC-SHA256 key that never leaves
// Keystore. The softwareKeys map is `internal`, so code in this module reads every software
// Ed25519 key pair; it and every other internal member carry @JvmSynthetic, so Java
// code in an app cannot reach them through their mangled public JVM names.
//
// The adapter runs in the app's main process only (ADR-027 criterion 1): construction anywhere
// else throws SCP-CRYPTO-4060, because SharedPreferences.commit() writes a process's whole
// cached map and two processes would lose each other's records.
// UniffiKeyCustody wraps this class as the `scp-ffi-uniffi` bridge's
// `uniffi.scp.KeyCustodyProvider`, so the `os_keystore` custody of spec 03 §3.2.2 reaches
// Keystore through `SCP.identityCreateWithCustody(UniffiKeyCustody(it))`.
//
// Every persisted write (software Ed25519 seeds, sealed seeds, roles) uses commit(),
// and a write that does not commit fails the operation with SCP-CRYPTO-4060. The adapter reads
// its preferences entry by entry through id indexes, never through getAll(), which would
// decrypt every stored seed.
//
// Provenance: ADR-027 (Android Platform Adapter), ADR-006 (Platform Abstraction Layer),
// ADR-025 (Apple Platform Adapter — parallel reference), spec 09 §9.5 (composite and
// MLKEM1024-P384 keys), spec 17 §17.8 (key storage), section 9.12
// (Compromise Recovery), section 9.15 (Ephemeral Key Destruction Verification).

package works.limn.scp.android.platform

import android.app.ActivityManager
import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.os.Process
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKeys
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.prng.FixedSecureRandom
import org.bouncycastle.crypto.signers.Ed25519Signer

/**
 * Android key custody provider for SCP Ed25519, composite signing and MLKEM1024-P384 keys.
 *
 * Implements the Kotlin [KeyCustodyProvider] interface in `Types.kt`, whose KDoc states how
 * it differs from the Rust `KeyCustody` trait and from the UniFFI `KeyCustodyProvider`
 * callback interface. [UniffiKeyCustody] wraps an instance as the UniFFI-generated
 * `uniffi.scp.KeyCustodyProvider` that `SCP.identityCreateWithCustody` in `scp-kt` takes.
 *
 * ## Key ids
 *
 * Every key id is the canonical decimal form of a random `ULong`, the only id shape the bridge
 * accepts. [generateKeypair] draws a fresh id while the drawn one names a software key, a
 * recorded role, a sealed seed or a Keystore alias, so a live key never shares an id. Two
 * concurrent generations draw the same id with probability 2^-64.
 *
 * ## Process
 *
 * The adapter runs in the app's main process only. [SharedPreferences.Editor.commit] writes the
 * committing process's whole cached map, so two processes over one preferences file lose each
 * other's records and roles; the production constructor throws `SCP-CRYPTO-4060` in any other
 * process (ADR-027 criterion 1).
 *
 * ## Key storage strategy
 *
 * - **Ed25519, API 33+:** Keystore `EdDSA`. [CustodyType.HARDWARE] is reported without reading
 *   `KeyInfo`, so on a device whose KeyMint runs in software the handle over-claims.
 * - **Ed25519, API 26-32:** Bouncy Castle, held in [softwareKeys], its 32-byte seed committed to
 *   [encryptedPrefs]. [CustodyType.SOFTWARE].
 * - **Composite signing (all API levels):** its 32-byte seed sealed under a Keystore
 *   AES-256-GCM key of its own, the sealed bytes committed to [encryptedPrefs] (spec 17 §17.8);
 *   no Android key store signs with the composite, so [signComposite] opens the seed and the
 *   bridge's `signWithCompositeSeed` signs. [CustodyType.SOFTWARE].
 * - **MLKEM1024-P384 (all API levels):** stored the same way; no Android key store runs ML-KEM,
 *   so the shared Rust helper decapsulates. [CustodyType.SOFTWARE].
 * - **Pseudonyms:** [derivePseudonym] and [deriveRotatablePseudonym] return a 33-byte
 *   compressed P-256 point of an Ed25519 identity and store no key.
 *
 * ## Errors
 *
 * Every public method throws only [ScpException]: `SCP-CRYPTO-4006` for a key it does not hold
 * (or whose mint is still pending, which reads as absent), and `SCP-CRYPTO-4060` for every other
 * failure, with the original exception as the cause. An [Error] propagates unchanged.
 *
 * ## Thread safety
 *
 * Android Keystore operations are thread-safe. The key maps are [ConcurrentHashMap]s, and the
 * persisted id indexes change under one process-wide lock. A sealed seed is opened for each
 * operation and wiped after it, so no instance caches one.
 *
 * ## Compromise recovery
 *
 * `.docs/specs/09-security-model.md` §9.12 (Compromise Recovery Protocol) defines the recovery
 * steps. This KDoc does not restate them.
 *
 * @property encryptedPrefs Persistent storage for software and sealed seeds and roles. In
 *   production an [EncryptedSharedPreferences] instance; tests inject a plain one.
 * @property keystore The Android Keystore operations; JVM tests inject a fake.
 * @property keystoreEd25519 Whether Ed25519 identities are generated in [keystore] (API 33+).
 * @throws ScpException with code `SCP-CRYPTO-4060` when a persisted Ed25519 seed cannot be
 *   restored.
 */
class AndroidKeyCustody private constructor(
    private val encryptedPrefs: SharedPreferences,
    private val keystore: KeystoreKeys,
    private val keystoreEd25519: Boolean,
) : KeyCustodyProvider {

    /**
     * Production constructor — creates [EncryptedSharedPreferences] backed by Android
     * Keystore for the adapter's persisted keys and records (ADR-027).
     *
     * @param context Android application context. Must be an application context
     *   (not an activity context) to avoid memory leaks from long-lived references.
     * @throws ScpException with code `SCP-CRYPTO-4060` outside the app's main process, before
     *   the preferences file is opened, and when the master key or the preferences file cannot
     *   be opened or read. The constructor throws no other exception.
     */
    constructor(context: Context) : this(
        openPreferences(context),
        androidKeystoreKeys(),
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
    )

    /**
     * The software Ed25519 key pairs (Bouncy Castle), by key id.
     *
     * `internal`, not `private`, because the unit tests read it; `@JvmSynthetic`, so Java code
     * in an app cannot call its mangled public JVM getter.
     */
    @get:JvmSynthetic
    internal val softwareKeys = ConcurrentHashMap<String, AsymmetricCipherKeyPair>()

    /** The [KeyType] of each key in [softwareKeys]: [KeyType.ED25519]. */
    @get:JvmSynthetic
    internal val softwareKeyTypes = ConcurrentHashMap<String, KeyType>()

    private val softwareKeyOps = SoftwareKeyOps(softwareKeys, softwareKeyTypes, encryptedPrefs)

    /** The role of every key, persisted beside it in [encryptedPrefs]. */
    @get:JvmSynthetic
    internal val keyRoles = custodyGuarded { KeyRoles(encryptedPrefs) }

    /**
     * The composite signing keys, each a seed sealed under its own Keystore key, the sealed
     * bytes in [encryptedPrefs]; roles in [keyRoles].
     */
    @get:JvmSynthetic
    internal val compositeKeys = SeedKeys(encryptedPrefs, keystore, SeedKind.COMPOSITE_SIGNING)

    /**
     * The MLKEM1024-P384 HPKE keys, each a seed sealed under its own Keystore key, the sealed
     * bytes in [encryptedPrefs]; roles in [keyRoles].
     */
    @get:JvmSynthetic
    internal val mlkemKeys = SeedKeys(encryptedPrefs, keystore, SeedKind.HPKE_MLKEM1024_P384)

    init {
        custodyGuarded {
            softwareKeyOps.restorePersistedEd25519Keys(keyRoles.persistedIds())
        }
    }

    /** The [KeyType] of the sealed seed under [keyId], or `null` when no seed store holds it. */
    @JvmSynthetic
    internal fun seedTypeOf(keyId: String): KeyType? = when {
        compositeKeys.contains(keyId) -> KeyType.COMPOSITE_SIGNING
        mlkemKeys.contains(keyId) -> KeyType.HPKE_MLKEM1024_P384
        else -> null
    }

    // -----------------------------------------------------------------------
    // KeyCustodyProvider implementation
    // -----------------------------------------------------------------------

    /**
     * Generates a new keypair of [keyType] in [KeyRole.OPERATIONAL]; the bridge mints an
     * identity through [UniffiKeyCustody], which names the role. The store per type is in the
     * class KDoc.
     */
    override fun generateKeypair(keyType: KeyType): KeyHandle = generateKeypair(keyType, KeyRole.OPERATIONAL)

    /**
     * Generates a [keyType] keypair under a fresh decimal `ULong` id (see the class KDoc) and
     * records [role] for the key's lifetime through [KeyRoles.mint], persisted before the key is
     * created. A failure leaves neither the key nor its role.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` if every drawn id is taken, a write does
     *   not commit, or the store fails.
     */
    @JvmSynthetic
    internal fun generateKeypair(keyType: KeyType, role: KeyRole): KeyHandle = custodyGuarded {
        val keyId = generateSequence { SecureRandom().nextLong().toULong().toString() }
            .take(MINT_ATTEMPTS)
            .firstOrNull { id ->
                !softwareKeys.containsKey(id) && !keyRoles.contains(id) && seedTypeOf(id) == null &&
                    !keystore.containsAlias(keyAlias(id))
            }
            ?: throw ScpException("No free key id after $MINT_ATTEMPTS draws", CUSTODY_ERROR)
        when (keyType) {
            KeyType.ED25519 -> keyRoles.mint(keyId, role, persist = true) {
                if (keystoreEd25519) keystore.generateIdentity(keyId) else softwareKeyOps.generateEd25519(keyId)
            }
            KeyType.COMPOSITE_SIGNING -> keyRoles.mint(keyId, role, persist = true) { compositeKeys.generate(keyId) }
            KeyType.HPKE_MLKEM1024_P384 -> keyRoles.mint(keyId, role, persist = true) { mlkemKeys.generate(keyId) }
        }
    }

    /** The role [keyId] was minted in, from [keyRoles]; `null` when none is recorded. */
    @JvmSynthetic
    internal fun roleOf(keyId: String): KeyRole? = keyRoles.roleOf(keyId)

    /**
     * The [KeyHandle] of the key named [keyId]: [CustodyType.SOFTWARE] when a sealed seed or a
     * software key of this instance sits under it, and [CustodyType.HARDWARE] when (API 33+)
     * Keystore holds its Ed25519 alias.
     *
     * @throws ScpException with code `SCP-CRYPTO-4006` when no store holds [keyId].
     */
    @JvmSynthetic
    internal fun resolveKeyHandle(keyId: String): KeyHandle = custodyGuarded {
        when {
            seedTypeOf(keyId) != null -> KeyHandle(id = keyId, custodyType = CustodyType.SOFTWARE)
            softwareKeys.containsKey(keyId) -> KeyHandle(id = keyId, custodyType = CustodyType.SOFTWARE)
            keystoreEd25519 && keystore.containsAlias(keyAlias(keyId)) ->
                KeyHandle(id = keyId, custodyType = CustodyType.HARDWARE)
            else -> throw ScpException("Key not found: $keyId", KEY_NOT_FOUND)
        }
    }

    /**
     * Signs [data] with the Ed25519 key named by [keyHandle], in Keystore
     * ([CustodyType.HARDWARE]) or Bouncy Castle, and returns 64 bytes. No domain separation is
     * applied. A composite signing key signs only through [signComposite].
     *
     * @throws ScpException with code `SCP-CRYPTO-4006` if the key is not found.
     * @throws ScpException with code `SCP-CRYPTO-4060` if the key is not Ed25519 or the store
     *   fails.
     */
    override fun sign(keyHandle: KeyHandle, data: ByteArray): ByteArray = custodyGuarded {
        seedTypeOf(keyHandle.id)?.let {
            custodyFailure("sign requires an Ed25519 key; key '${keyHandle.id}' is ${it.wire}")
        }
        if (keyHandle.custodyType == CustodyType.HARDWARE) {
            keystore.signEd25519(keyHandle.id, data)
        } else {
            softwareKeyOps.sign(keyHandle, data)
        }
    }

    /**
     * Signs the whole [message] with the composite signing key named by [keyHandle] under the
     * §9.5 context string [context] and returns the 4,732-byte signature field (spec 09 §9.5.1).
     * The key's seed is opened from its Keystore seal, passed to the bridge's
     * `signWithCompositeSeed` and wiped. Every other key type is refused before its material is
     * touched.
     *
     * @throws ScpException with code `SCP-CRYPTO-4006` if the key is not found.
     * @throws ScpException with code `SCP-CRYPTO-4060` for a key of another type or a store
     *   failure, and with the bridge helper's code for a context string §9.5 does not register.
     */
    override fun signComposite(keyHandle: KeyHandle, message: ByteArray, context: String): ByteArray =
        custodyGuarded {
            val id = keyHandle.id
            when (val type = seedTypeOf(id) ?: keystore.plainKeyType(keyHandle, softwareKeys)) {
                KeyType.COMPOSITE_SIGNING -> compositeKeys.signComposite(id, message, context)
                KeyType.ED25519, KeyType.HPKE_MLKEM1024_P384 ->
                    custodyFailure("signComposite requires a composite signing key; key '$id' is ${type.wire}")
            }
        }

    /**
     * The public key of [keyHandle]: 32 bytes for Ed25519, the 2,689-byte composite encoding for
     * a composite signing key, and the 1,665-byte KEM encoding for MLKEM1024-P384.
     *
     * @throws ScpException with code `SCP-CRYPTO-4006` if the key is not found.
     */
    override fun publicKey(keyHandle: KeyHandle): ByteArray = custodyGuarded {
        when {
            compositeKeys.contains(keyHandle.id) -> compositeKeys.publicKey(keyHandle.id)
            mlkemKeys.contains(keyHandle.id) -> mlkemKeys.publicKey(keyHandle.id)
            keyHandle.custodyType == CustodyType.HARDWARE -> keystore.ed25519PublicKey(keyHandle.id)
            else -> softwareKeyOps.publicKey(keyHandle)
        }
    }

    /**
     * Destroys the key named by [keyHandle]; the same as [destroyKeyById] on its id.
     */
    override fun destroyKey(keyHandle: KeyHandle): DestructionAttestation = destroyKeyById(keyHandle.id)

    /**
     * Destroys the key named [keyId] and confirms by re-fetch that its material is gone (section
     * 9.15). Every destruction reports [DestructionMethod.SOFTWARE_ONLY]: Keystore issues no
     * proof that it destroyed a key, and §9.15 rates a destruction without a verified platform
     * proof as software-only (ADR-027 criterion 4).
     *
     * - **A composite signing or MLKEM1024-P384 key:** removes its sealed seed with `commit()`
     *   and deletes its Keystore AES key, confirmed by re-reading both, then its role.
     * - **A software Ed25519 key:** removes it from [softwareKeys] and its seed from
     *   [encryptedPrefs] with `commit()`, confirmed by re-reading the entry, then its role.
     *   Another instance in the same process that already holds the key in its own map keeps it
     *   until that instance is gone.
     * - **A Keystore Ed25519 identity**, whatever the API level: deletes the pseudonym secret,
     *   then the alias, then the role.
     *
     * A retry after a failure removes what the failed attempt left. When the key material was
     * already gone, the retry removes any pseudonym secret and role left behind and then throws
     * `SCP-CRYPTO-4006`, as for a key the adapter never held.
     *
     * @return [DestructionAttestation] with `confirmed = true`; an unconfirmed deletion throws.
     * @throws ScpException with code `SCP-CRYPTO-4006` if no store holds [keyId].
     * @throws ScpException with code `SCP-CRYPTO-4060` if a deletion cannot be confirmed.
     */
    @JvmSynthetic
    internal fun destroyKeyById(keyId: String): DestructionAttestation = custodyGuarded {
        val attestation = when {
            compositeKeys.contains(keyId) -> compositeKeys.destroy(keyId)
            mlkemKeys.contains(keyId) -> mlkemKeys.destroy(keyId)
            softwareKeys.containsKey(keyId) -> softwareKeyOps.destroy(keyId)
            else -> keystore.destroyIdentity(keyId, keyRoles)
        }
        keyRoles.forget(keyId)
        attestation
    }

    /**
     * The 32-byte KEM shared secret of [enc] under the MLKEM1024-P384 key [keyHandle] (ADR-073
     * decision 7): [enc]'s length and P-384 tag are checked before any key is read, then the
     * key's seed is opened under its Keystore key, passed to the shared Rust helper and wiped.
     * Every other key type is refused before its material is touched.
     *
     * @throws ScpException with code `SCP-CRYPTO-4076` if [enc] is not 1,665 bytes or its P-384
     *   share is not a valid point.
     * @throws ScpException with code `SCP-CRYPTO-4006` if the key is not found.
     * @throws ScpException with code `SCP-CRYPTO-4060` for a key of another type or a store
     *   failure.
     */
    override fun decapsulate(keyHandle: KeyHandle, enc: ByteArray): ByteArray = custodyGuarded {
        requireWellFormedEnc(enc)
        val id = keyHandle.id
        when (val type = seedTypeOf(id) ?: keystore.plainKeyType(keyHandle, softwareKeys)) {
            KeyType.HPKE_MLKEM1024_P384 -> mlkemKeys.decapsulate(id, enc)
            KeyType.ED25519, KeyType.COMPOSITE_SIGNING ->
                custodyFailure("decapsulate requires an MLKEM1024-P384 key; key '$id' is ${type.wire}")
        }
    }

    /**
     * Derives the deterministic, context-scoped P-256 pseudonym of an Ed25519 identity and
     * returns its 33-byte compressed point (§9.10.4, §9.10.4.A). Nothing is stored.
     *
     * ## Algorithm (spec §9.10.4, §9.10.4.A):
     *
     *   1. `seed = HMAC-SHA256(pseudonym_secret, contextId || "scp-pseudonym")`, where
     *      `pseudonym_secret` is the identity key's §9.10.4.A secret.
     *   2. `d = HKDF-Expand-SHA256(prk = seed, info = "SCP-PSEUDONYM-P256-V1", 48)
     *      mod (n - 1) + 1` (FIPS 186-5 A.2.1).
     *   3. The pseudonym is the 33-byte compressed point `d * G`.
     *
     * **Software keys (API 26-32, [CustodyType.SOFTWARE]):** `pseudonym_secret =
     * HKDF-SHA256(ikm = Ed25519 private seed, salt = "scp-pseudonym-secret-v1")`, the
     * §9.10.4.A native interim. The Rust helper
     * behind [P256Pseudonym.softwarePoint] runs all three steps, so software pseudonyms match
     * every other software custody byte for byte (§25.19).
     *
     * **Hardware keys (API 33+, [CustodyType.HARDWARE]):** `pseudonym_secret` is a
     * device-local HMAC-SHA256 key generated inside Android Keystore alongside the
     * identity key at [generateKeypair]; Keystore computes step 1 and the secret never
     * leaves it. It is never derived from a signature (§9.10.4.A), so the pseudonym is
     * device-local and stable across launches. Steps 2 and 3 run in the Rust helper
     * behind [P256Pseudonym.pointFromSeed].
     *
     * @param keyHandle Handle to the identity Ed25519 key (source for derivation).
     * @param contextId Raw context ID bytes.
     * @return The 33-byte SEC1 compressed P-256 point.
     * @throws ScpException with code `SCP-CRYPTO-4006` if the identity key or its
     *   pseudonym secret is not found.
     * @throws ScpException with code `SCP-CRYPTO-4060` if the key is not an Ed25519 identity.
     */
    override fun derivePseudonym(keyHandle: KeyHandle, contextId: ByteArray): ByteArray =
        // v1 HMAC body: contextId || "scp-pseudonym".
        pseudonymPoint("derivePseudonym", keyHandle, contextId, null, "scp-pseudonym".toByteArray(Charsets.UTF_8))

    /**
     * Derives the deterministic, context-scoped, epoch-rotatable P-256 pseudonym of an
     * identity and returns its 33-byte compressed point (§9.10.4.1).
     *
     * Identical to [derivePseudonym] except the HMAC body is `contextId || BE64(epoch) ||
     * "scp-pseudonym-v2"`, yielding an independent, unlinkable pseudonym per epoch for
     * the same identity and context. The `"scp-pseudonym-v2"` separator differs from
     * v1's `"scp-pseudonym"`, so a v2 pseudonym at any epoch never collides with the v1
     * [derivePseudonym] output.
     *
     * @param keyHandle Handle to the identity Ed25519 key (source for derivation).
     * @param contextId Raw context ID bytes.
     * @param pseudonymEpoch Rotation epoch counter, mixed in as a big-endian u64.
     * @return The 33-byte SEC1 compressed P-256 point.
     * @throws ScpException with code `SCP-CRYPTO-4006` if the identity key or its
     *   pseudonym secret is not found.
     * @throws ScpException with code `SCP-CRYPTO-4060` if the key is not an Ed25519 identity.
     */
    override fun deriveRotatablePseudonym(
        keyHandle: KeyHandle,
        contextId: ByteArray,
        pseudonymEpoch: Long,
    ): ByteArray {
        val epochBe = ByteBuffer.allocate(Long.SIZE_BYTES)
            .order(ByteOrder.BIG_ENDIAN)
            .putLong(pseudonymEpoch)
            .array()
        // v2 HMAC body: contextId || BE64(epoch) || "scp-pseudonym-v2".
        return pseudonymPoint(
            "deriveRotatablePseudonym",
            keyHandle,
            contextId,
            pseudonymEpoch,
            epochBe + "scp-pseudonym-v2".toByteArray(Charsets.UTF_8),
        )
    }

    /**
     * The pseudonym point of [keyHandle]. A composite signing or MLKEM1024-P384 key is rejected
     * with `SCP-CRYPTO-4060`, naming [operation]. A hardware identity computes the
     * context seed `HMAC-SHA256(pseudonym_secret, contextId || suffix)` inside Keystore, and
     * only while its identity alias exists, so a destroy that removed the identity but not yet
     * the secret cannot leave a derivable pseudonym. A software identity passes its Ed25519 seed
     * to the Rust helper with [epoch] (`null` for v1), and the seed copy is wiped.
     */
    private fun pseudonymPoint(
        operation: String,
        keyHandle: KeyHandle,
        contextId: ByteArray,
        epoch: Long?,
        suffix: ByteArray,
    ): ByteArray = custodyGuarded {
        seedTypeOf(keyHandle.id)?.let {
            custodyFailure("$operation requires an Ed25519 key; key '${keyHandle.id}' is ${it.wire}")
        }
        softwareKeyTypes.requireEd25519Identity(keyHandle, operation)
        if (keyHandle.custodyType == CustodyType.HARDWARE) {
            if (!keystore.containsAlias(keyAlias(keyHandle.id))) {
                throw ScpException("Key not found in Keystore: ${keyHandle.id}", KEY_NOT_FOUND)
            }
            val seed = PseudonymSecret.keystoreContextSeed(keystore, keyHandle.id, contextId, suffix)
            return@custodyGuarded P256Pseudonym.pointFromSeed(seed)
        }
        val keyPair = softwareKeys[keyHandle.id]
            ?: throw ScpException("Key not found: ${keyHandle.id}", KEY_NOT_FOUND)
        val seed = (keyPair.private as Ed25519PrivateKeyParameters).encoded
        try {
            P256Pseudonym.softwarePoint(seed, contextId, epoch)
        } finally {
            seed.fill(0)
        }
    }

    companion object {
        /** Filename for the EncryptedSharedPreferences of the adapter's keys and records. */
        internal const val PREFS_FILENAME = "scp_key_custody"

        /**
         * The number of fresh ids [generateKeypair] draws before it gives up. Eight collisions
         * in a row among random 64-bit ids means the stores are not behaving, not bad luck.
         */
        private const val MINT_ATTEMPTS = 8

        /** The process name [create] assumes when a test names none: the main process's own. */
        private const val TEST_PROCESS = "works.limn.scp.test"

        /**
         * An adapter over [encryptedPrefs] and [keystore], for the JVM tests, after the same
         * main-process check the production constructor makes: [processName] is this process's
         * name and [mainProcessName] the app's main process name.
         *
         * @throws ScpException with code `SCP-CRYPTO-4060` when [processName] is not
         *   [mainProcessName].
         */
        @JvmSynthetic
        internal fun create(
            encryptedPrefs: SharedPreferences,
            keystore: KeystoreKeys,
            keystoreEd25519: Boolean = false,
            processName: String? = TEST_PROCESS,
            mainProcessName: String = TEST_PROCESS,
        ): AndroidKeyCustody {
            requireMainProcess(processName, mainProcessName)
            return AndroidKeyCustody(encryptedPrefs, keystore, keystoreEd25519)
        }

        /**
         * The production preferences, opened only after [requireMainProcess] has checked that
         * this is the app's main process.
         */
        private fun openPreferences(context: Context): SharedPreferences =
            openPreferences(currentProcessName(context), context.applicationInfo.processName) {
                EncryptedSharedPreferences.create(
                    PREFS_FILENAME,
                    MasterKeys.getOrCreate(MasterKeys.AES256_GCM_SPEC),
                    context.applicationContext,
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
                )
            }

        /**
         * Runs [requireMainProcess] on [processName] and [mainProcessName], then [open]. A
         * failure of [open] (`MasterKeys.getOrCreate` and `EncryptedSharedPreferences.create`
         * throw `GeneralSecurityException` and `IOException`) becomes `SCP-CRYPTO-4060`, so the
         * production constructor throws only [ScpException].
         *
         * @throws ScpException with code `SCP-CRYPTO-4060` outside the main process, or when
         *   [open] fails.
         */
        @JvmSynthetic
        internal fun openPreferences(
            processName: String?,
            mainProcessName: String,
            open: () -> SharedPreferences,
        ): SharedPreferences {
            requireMainProcess(processName, mainProcessName)
            return custodyGuarded(open)
        }

        /**
         * This process's name: `Application.getProcessName()` from API 28, and below it the
         * entry of `ActivityManager.runningAppProcesses` whose pid is this process's. `null`
         * when it cannot be read.
         */
        private fun currentProcessName(context: Context): String? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                Application.getProcessName()
            } else {
                (context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager)
                    ?.runningAppProcesses
                    ?.firstOrNull { it.pid == Process.myPid() }
                    ?.processName
            }
    }
}

/**
 * Refuses to build an adapter outside the app's main process: [processName] is this process's
 * name, `null` when it could not be read, and [mainProcessName] the app's main process name.
 *
 * @throws ScpException with code `SCP-CRYPTO-4060` naming the rule when they differ.
 */
internal fun requireMainProcess(processName: String?, mainProcessName: String) {
    if (processName == null || processName != mainProcessName) {
        throw ScpException(
            "AndroidKeyCustody runs only in the app's main process ($mainProcessName), not in " +
                "${processName ?: "an unnamed process"}: SharedPreferences.commit() writes a " +
                "process's whole cached map, so two processes lose each other's key records " +
                "(ADR-027 acceptance criterion 1)",
            CUSTODY_ERROR,
        )
    }
}

/**
 * Deletes the Keystore identity [keyId] and its pseudonym secret and confirms both are gone
 * (section 9.15): the secret first, so a failure between the two leaves the identity, and a
 * retry completes the destroy. An identity alias that is already absent reports
 * `SCP-CRYPTO-4006`, after deleting any pseudonym secret and the role in [keyRoles] left behind.
 */
private fun KeystoreKeys.destroyIdentity(keyId: String, keyRoles: KeyRoles): DestructionAttestation {
    val keystoreAlias = keyAlias(keyId)
    val secretAlias = PseudonymSecret.alias(keyId)
    if (!containsAlias(keystoreAlias)) {
        if (containsAlias(secretAlias)) deleteConfirmed(keyId, secretAlias)
        if (keyRoles.contains(keyId)) keyRoles.forget(keyId)
        throw ScpException("Key not found: $keyId", KEY_NOT_FOUND)
    }
    deleteConfirmed(keyId, secretAlias, keystoreAlias)
    return DestructionAttestation(method = DestructionMethod.SOFTWARE_ONLY, confirmed = true)
}

/**
 * The [KeyType] of a key [keyHandle] names that no seed store holds: [KeyType.ED25519] when
 * [softwareKeys] holds it or, for a [CustodyType.HARDWARE] handle, this Keystore holds its alias.
 *
 * @throws ScpException with code `SCP-CRYPTO-4006` when neither does.
 */
private fun KeystoreKeys.plainKeyType(keyHandle: KeyHandle, softwareKeys: Map<String, *>): KeyType = when {
    softwareKeys.containsKey(keyHandle.id) -> KeyType.ED25519
    keyHandle.custodyType == CustodyType.HARDWARE && containsAlias(keyAlias(keyHandle.id)) -> KeyType.ED25519
    else -> throw ScpException("Key not found: ${keyHandle.id}", KEY_NOT_FOUND)
}

/** Raw Ed25519 public key size in bytes. */
private const val RAW_ED25519_KEY_SIZE = 32

/** X.509 SubjectPublicKeyInfo size for Ed25519 (RFC 8410 §3): 12-byte header + 32-byte key. */
private const val X509_ED25519_SPKI_SIZE = 44

/**
 * Rejects a software identity handle that this map records as anything but Ed25519 with
 * `SCP-CRYPTO-4060`, naming [operation]. The receiver is [AndroidKeyCustody.softwareKeyTypes].
 */
private fun Map<String, KeyType>.requireEd25519Identity(keyHandle: KeyHandle, operation: String) {
    if (keyHandle.custodyType != CustodyType.SOFTWARE) return
    when (val type = this[keyHandle.id]) {
        KeyType.ED25519, null -> Unit
        KeyType.COMPOSITE_SIGNING, KeyType.HPKE_MLKEM1024_P384 -> throw ScpException(
            "$operation requires an Ed25519 key; handle '${keyHandle.id}' is $type",
            CUSTODY_ERROR,
        )
    }
}

/**
 * Generates an Ed25519 identity keypair in Android Keystore under `scp.key.<keyId>`, beside
 * its pseudonym secret, and returns its [CustodyType.HARDWARE] handle.
 *
 * Uses the `EdDSA` algorithm with `Ed25519` parameter spec, available on API 33+. Keystore
 * generates the private key and does not hand it to the app. This function does not read
 * `KeyInfo` and returns [CustodyType.HARDWARE] wherever Keystore put the key. StrongBox is not
 * requested, and no user authentication is required, so SCP signs in the background.
 */
@Suppress("TooGenericExceptionCaught") // any failure must delete the half-made identity
private fun KeystoreKeys.generateIdentity(keyId: String): KeyHandle {
    val keystoreAlias = keyAlias(keyId)
    generateEd25519(keystoreAlias)
    try {
        generateHmacSha256(PseudonymSecret.alias(keyId))
    } catch (e: Exception) {
        // An identity without its pseudonym secret could never derive a pseudonym,
        // and no handle to it is returned, so it would sit orphaned in Keystore.
        try {
            deleteEntry(keystoreAlias)
        } catch (cleanup: Exception) {
            e.addSuppressed(cleanup)
        }
        throw e
    }
    return KeyHandle(id = keyId, custodyType = CustodyType.HARDWARE)
}

/** The Keystore Ed25519 private key entry of [keyId], or `SCP-CRYPTO-4006` when it is absent. */
private fun KeystoreKeys.ed25519Entry(keyId: String): KeyStore.PrivateKeyEntry {
    val alias = keyAlias(keyId)
    val entry = if (containsAlias(alias)) {
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getEntry(alias, null)
    } else {
        null
    }
    return entry as? KeyStore.PrivateKeyEntry
        ?: throw ScpException("Key not found in Keystore: $keyId", KEY_NOT_FOUND)
}

/** Signs [data] with the Keystore Ed25519 key [keyId]; Keystore holds the private key. */
private fun KeystoreKeys.signEd25519(keyId: String, data: ByteArray): ByteArray =
    Signature.getInstance("EdDSA").apply {
        initSign(ed25519Entry(keyId).privateKey)
        update(data)
    }.sign()

/**
 * The raw 32-byte public key of the Keystore Ed25519 key [keyId]: the last 32 bytes of its
 * 44-byte X.509 SubjectPublicKeyInfo (RFC 8410 §3).
 */
private fun KeystoreKeys.ed25519PublicKey(keyId: String): ByteArray {
    val encoded = ed25519Entry(keyId).certificate.publicKey.encoded
    if (encoded.size != X509_ED25519_SPKI_SIZE) {
        throw ScpException(
            "Key $keyId has a ${encoded.size}-byte public key, not the $X509_ED25519_SPKI_SIZE-byte " +
                "X.509 Ed25519 encoding",
            CUSTODY_ERROR,
        )
    }
    return encoded.copyOfRange(X509_ED25519_SPKI_SIZE - RAW_ED25519_KEY_SIZE, X509_ED25519_SPKI_SIZE)
}

/**
 * Bouncy Castle software Ed25519 key operations for [AndroidKeyCustody], on API 26-32, where
 * Android Keystore has no EdDSA.
 *
 * @param softwareKeys Shared key storage map (same instance as [AndroidKeyCustody.softwareKeys]).
 * @param softwareKeyTypes Shared key type tracking map.
 * @param encryptedPrefs Persistent storage for Ed25519 private key seeds (ADR-027).
 */
internal class SoftwareKeyOps(
    private val softwareKeys: ConcurrentHashMap<String, AsymmetricCipherKeyPair>,
    private val softwareKeyTypes: ConcurrentHashMap<String, KeyType>,
    private val encryptedPrefs: SharedPreferences,
) {
    /**
     * Generates a software Ed25519 keypair and commits its 32-byte seed to [encryptedPrefs]
     * under `scp.ed25519.<keyId>` before the maps name the key, so a write that does not commit
     * leaves no key behind.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` when the seed does not commit.
     */
    fun generateEd25519(keyId: String): KeyHandle {
        val keyPair = Ed25519KeyPairGenerator().apply {
            init(Ed25519KeyGenerationParameters(SecureRandom()))
        }.generateKeyPair()
        persistEd25519Key(keyId, keyPair)
        softwareKeys[keyId] = keyPair
        softwareKeyTypes[keyId] = KeyType.ED25519
        return KeyHandle(id = keyId, custodyType = CustodyType.SOFTWARE)
    }

    /** Signs [data] with the software Ed25519 key under [keyHandle]; any other type is 4060. */
    fun sign(keyHandle: KeyHandle, data: ByteArray): ByteArray {
        val keyPair = softwareKeys[keyHandle.id]
            ?: throw ScpException("Key not found: ${keyHandle.id}", KEY_NOT_FOUND)
        when (val type = softwareKeyTypes[keyHandle.id]) {
            KeyType.ED25519 -> Unit
            KeyType.COMPOSITE_SIGNING, KeyType.HPKE_MLKEM1024_P384, null ->
                throw ScpException("sign requires an Ed25519 key; handle '${keyHandle.id}' is $type", CUSTODY_ERROR)
        }
        val signer = Ed25519Signer()
        signer.init(true, keyPair.private)
        signer.update(data, 0, data.size)
        return signer.generateSignature()
    }

    /** The raw 32-byte public key of the software key under [keyHandle]. */
    fun publicKey(keyHandle: KeyHandle): ByteArray {
        val keyPair = softwareKeys[keyHandle.id]
            ?: throw ScpException("Key not found: ${keyHandle.id}", KEY_NOT_FOUND)
        return when (val type = softwareKeyTypes[keyHandle.id]) {
            KeyType.ED25519 -> (keyPair.public as Ed25519PublicKeyParameters).encoded
            KeyType.COMPOSITE_SIGNING, KeyType.HPKE_MLKEM1024_P384, null ->
                throw ScpException("Software key '${keyHandle.id}' has type $type", CUSTODY_ERROR)
        }
    }

    /**
     * Destroys the software key [keyId]: removes it from the maps and its seed entry (which only
     * a generated Ed25519 key has) from [encryptedPrefs] with `commit()`, then confirms by
     * re-reading the entry and the map. [DestructionMethod.SOFTWARE_ONLY].
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` if the removal does not commit or the
     *   seed is still readable.
     */
    fun destroy(keyId: String): DestructionAttestation {
        softwareKeys.remove(keyId)
        softwareKeyTypes.remove(keyId)
        val prefsKey = "$PREFS_KEY_PREFIX$keyId"
        val committed = encryptedPrefs.edit().remove(prefsKey).commit()
        if (!committed || encryptedPrefs.getString(prefsKey, null) != null || softwareKeys.containsKey(keyId)) {
            throw ScpException("Key destruction failed: the seed of key $keyId persisted", CUSTODY_ERROR)
        }
        return DestructionAttestation(method = DestructionMethod.SOFTWARE_ONLY, confirmed = true)
    }

    /**
     * Commits the 32-byte seed of an Ed25519 key, Base64-encoded, to [encryptedPrefs], then
     * zeroes the local seed copy.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` when the write does not commit.
     */
    private fun persistEd25519Key(keyId: String, keyPair: AsymmetricCipherKeyPair) {
        val seed = (keyPair.private as Ed25519PrivateKeyParameters).encoded
        try {
            val encoded = java.util.Base64.getEncoder().encodeToString(seed)
            if (!encryptedPrefs.edit().putString("$PREFS_KEY_PREFIX$keyId", encoded).commit()) {
                throw ScpException("Could not commit the seed of key $keyId", CUSTODY_ERROR)
            }
        } finally {
            seed.fill(0)
        }
    }

    /**
     * Restores the persisted Ed25519 seed of each of [keyIds] that has one into [softwareKeys],
     * reading each entry with `getString`. A seed that is not 32 bytes is `SCP-CRYPTO-4060`. The
     * decoded seed bytes are zeroed after the keypair is rebuilt.
     */
    fun restorePersistedEd25519Keys(keyIds: Set<String>) {
        for (keyId in keyIds) {
            val stored = encryptedPrefs.getString("$PREFS_KEY_PREFIX$keyId", null) ?: continue
            val seed = java.util.Base64.getDecoder().decode(stored)
            try {
                if (seed.size != ED25519_SEED_SIZE) {
                    throw ScpException("The seed of key $keyId is ${seed.size} bytes", CUSTODY_ERROR)
                }
                val keyPair = Ed25519KeyPairGenerator().apply {
                    init(Ed25519KeyGenerationParameters(FixedSecureRandom(seed)))
                }.generateKeyPair()
                softwareKeys[keyId] = keyPair
                softwareKeyTypes[keyId] = KeyType.ED25519
            } finally {
                seed.fill(0)
            }
        }
    }

    private companion object {
        /** Key prefix for Ed25519 private key entries in EncryptedSharedPreferences. */
        const val PREFS_KEY_PREFIX = "scp.ed25519."
        const val ED25519_SEED_SIZE = 32
    }
}

/**
 * Deletes each of [aliases] in order and confirms by re-fetch that none remains (section 9.15).
 * A Keystore failure or a surviving alias is `SCP-CRYPTO-4060`, and the aliases after a failed
 * one are left in place.
 */
internal fun KeystoreKeys.deleteConfirmed(keyId: String, vararg aliases: String) {
    for (alias in aliases) {
        try {
            deleteEntry(alias)
        } catch (e: java.security.KeyStoreException) {
            throw ScpException("Key destruction failed: Keystore could not delete $alias for $keyId", CUSTODY_ERROR, e)
        }
        if (containsAlias(alias)) {
            throw ScpException("Key destruction failed: $alias persisted after deletion for $keyId", CUSTODY_ERROR)
        }
    }
}
