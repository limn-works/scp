// KeyRecords.kt — the per-key record of every AndroidKeyCustody P-256 and HPKE P-256 key, and
// the persisted id index that lets the adapter read its preferences one entry at a time
// (ADR-027).
//
// A P-256 key lives in Keystore or, for HPKE on API 26-30, as a Bouncy Castle scalar in
// EncryptedSharedPreferences, and Keystore reports its security level per key. The record names
// the key's type, its store, its custody class and its role, and is committed before the key is
// created, so every operation, the bridge's custody and role queries and a later destroy follow
// what was minted, never the key type or the probe of the instance that reopens it. The role
// lives in the record, so one commit writes both and no role outlives its record.
//
// Provenance: ADR-027 (Android Platform Adapter) criteria 1 and 4, spec 09 §9.5 (P-256 keys).

package works.limn.scp.android.platform

import android.content.SharedPreferences

/** Where a P-256 key's private material lives. */
internal enum class Backing(val wire: String) {
    /** An Android Keystore entry at alias `scp.key.<id>`. */
    KEYSTORE("keystore"),

    /** A Bouncy Castle scalar committed to the preferences entry `scp.p256.<id>`. */
    SOFTWARE("software"),
}

/**
 * The record of one P-256 or HPKE P-256 key.
 *
 * @property custody The custody class settled at mint, or `null` while the mint is pending.
 * @property role The role the key was minted in.
 * @property processTag The tag of the process that reserved the record (see [currentProcessTag]).
 */
internal data class KeyRecord(
    val type: KeyType,
    val backing: Backing,
    val custody: CustodyType?,
    val role: KeyRole,
    val processTag: String,
)

/**
 * The records of an [AndroidKeyCustody]'s P-256 and HPKE P-256 keys, in [prefs] under
 * `scp.keymeta.<id>` as `"<KeyType>|<keystore|software>|<hardware|software|pending>|<KeyRole>|<tag>"`.
 *
 * Every write uses `commit()`, and a write that does not commit throws `SCP-CRYPTO-4060`. Reads
 * go to [prefs] each time, so every instance over the same preferences sees every record.
 */
internal class KeyRecords(private val prefs: SharedPreferences) {
    private val index = PersistedIds(prefs, INDEX_KEY)

    /** The ids of every record, from the index. */
    fun ids(): Set<String> = index.read()

    /**
     * Commits a `pending` record of [type] in [backing] and [role] for [id], reserved by
     * [processTag], and adds [id] to the index in the same commit.
     */
    fun reserve(id: String, type: KeyType, backing: Backing, role: KeyRole, processTag: String) {
        require(type != KeyType.ED25519) { "only P-256 keys have records" }
        val committed = index.commit(id, present = true) {
            it.putString(key(id), encode(KeyRecord(type, backing, null, role, processTag)))
        }
        if (!committed) throw ScpException("Could not write the record of key $id", CUSTODY_ERROR)
    }

    /** Settles the pending record of [id] with [custody]. */
    fun settle(id: String, custody: CustodyType) {
        val record = get(id) ?: throw ScpException("No record to settle for key $id", CUSTODY_ERROR)
        if (!prefs.edit().putString(key(id), encode(record.copy(custody = custody))).commit()) {
            throw ScpException("Could not settle the record of key $id", CUSTODY_ERROR)
        }
    }

    /**
     * The record of [id], or `null` when there is none.
     *
     * @throws ScpException with code `SCP-CRYPTO-4060` when the stored record does not parse.
     */
    fun get(id: String): KeyRecord? {
        val text = prefs.getString(key(id), null) ?: return null
        return decode(text) ?: throw ScpException("The record of key $id is malformed", CUSTODY_ERROR)
    }

    /**
     * The record of [id], or `null` for a key without one.
     *
     * @throws ScpException with code `SCP-CRYPTO-4006` when the record is still pending: the key
     *   is not usable until its mint settles, and `AndroidKeyCustody.destroyKeyById` removes it.
     */
    fun settled(id: String): KeyRecord? {
        val record = get(id) ?: return null
        if (record.custody == null) throw ScpException("Key $id is not usable: its mint is pending", KEY_NOT_FOUND)
        return record
    }

    /** Whether a record exists for [id], readable or not. */
    fun contains(id: String): Boolean = prefs.getString(key(id), null) != null

    /** Whether a record exists for [id] and does not parse. */
    fun isUnreadable(id: String): Boolean = prefs.getString(key(id), null)?.let { decode(it) == null } ?: false

    /**
     * Removes the record of [id] and its index entry in one commit, then confirms by re-reading
     * that the record is gone.
     */
    fun remove(id: String) {
        val committed = index.commit(id, present = false) { it.remove(key(id)) }
        if (!committed || prefs.getString(key(id), null) != null) {
            throw ScpException("Could not remove the record of key $id", CUSTODY_ERROR)
        }
    }

    private fun key(id: String) = "$PREFIX$id"

    private companion object {
        const val PREFIX = "scp.keymeta."
        const val INDEX_KEY = "scp.keymeta.ids"
        const val PENDING = "pending"
        const val FIELDS = 5

        fun encode(record: KeyRecord): String {
            val custody = when (record.custody) {
                CustodyType.HARDWARE -> "hardware"
                CustodyType.SOFTWARE -> "software"
                CustodyType.IN_MEMORY -> error("a P-256 record never holds in_memory custody")
                null -> PENDING
            }
            return listOf(record.type.name, record.backing.wire, custody, record.role.name, record.processTag)
                .joinToString("|")
        }

        fun decode(text: String): KeyRecord? {
            val parts = text.split('|', limit = FIELDS)
            if (parts.size != FIELDS) return null
            val type = KeyType.entries.firstOrNull { it.name == parts[0] }
            val backing = Backing.entries.firstOrNull { it.wire == parts[1] }
            val role = KeyRole.entries.firstOrNull { it.name == parts[3] }
            val custody = when (parts[2]) {
                "hardware" -> CustodyType.HARDWARE
                "software" -> CustodyType.SOFTWARE
                PENDING -> null
                else -> return null
            }
            if (type == null || backing == null || role == null) return null
            // Only P-256 keys have records, and a P-256 ECDSA key lives only in Keystore.
            val valid = type == KeyType.HPKE_P256 || (type.isP256Ecdsa && backing == Backing.KEYSTORE)
            return if (valid) KeyRecord(type, backing, custody, role, parts[4]) else null
        }
    }
}

/**
 * A set of key ids persisted in [prefs] under [indexKey] as one space-separated string, so a
 * reader fetches each entry it needs with `getString` instead of `getAll`, which would decrypt
 * every value in an EncryptedSharedPreferences file, private key material included.
 *
 * Every change runs under one process-wide lock: each production [AndroidKeyCustody] opens its
 * own EncryptedSharedPreferences over the same file, so an instance lock would let two
 * instances' read-modify-write of the index lose an id.
 */
internal class PersistedIds(private val prefs: SharedPreferences, private val indexKey: String) {
    /** The persisted ids. */
    fun read(): Set<String> =
        prefs.getString(indexKey, null)?.split(' ')?.filter { it.isNotEmpty() }?.toSet().orEmpty()

    /**
     * Applies [change] and adds [id] to the index ([present]) or removes it, in one editor, and
     * returns what `commit()` returned.
     */
    fun commit(id: String, present: Boolean, change: (SharedPreferences.Editor) -> Unit): Boolean =
        synchronized(LOCK) {
            val ids = if (present) read() + id else read() - id
            val editor = prefs.edit()
            change(editor)
            if (ids.isEmpty()) editor.remove(indexKey) else editor.putString(indexKey, ids.sorted().joinToString(" "))
            editor.commit()
        }

    private companion object {
        val LOCK = Any()
    }
}

/** The custody error code, for every failure that has no more specific one. */
internal const val CUSTODY_ERROR = "SCP-CRYPTO-4060"

/** The code for a key the adapter does not hold, or whose mint is still pending. */
internal const val KEY_NOT_FOUND = "SCP-CRYPTO-4006"

/** The code every custody reports for a malformed MLKEM1024-P384 `enc` (spec §9.5). */
internal const val INVALID_ENC = "SCP-CRYPTO-4076"

/** The length of an MLKEM1024-P384 `enc`: 1,568 ML-KEM bytes, then a 97-byte P-384 point. */
private const val ENC_SIZE = 1665

/** The offset of the `enc`'s P-384 point, whose first byte is the uncompressed tag `0x04`. */
private const val ENC_POINT_OFFSET = 1568

/** The uncompressed SEC1 point tag. */
private const val UNCOMPRESSED_TAG: Byte = 0x04

/**
 * Throws `SCP-CRYPTO-4076` unless [enc] is 1,665 bytes with an uncompressed P-384 tag, so a
 * custody checks it before it reads any key (spec §9.5). The helper checks the point itself.
 */
internal fun requireWellFormedEnc(enc: ByteArray) {
    if (enc.size != ENC_SIZE || enc[ENC_POINT_OFFSET] != UNCOMPRESSED_TAG) {
        throw ScpException(
            "enc must be $ENC_SIZE bytes ending in an uncompressed P-384 point, got ${enc.size} bytes",
            INVALID_ENC,
        )
    }
}

/** The Keystore alias, and the alias prefix, of every key and identity the adapter holds. */
internal const val KEY_ALIAS_PREFIX = "scp.key."

/** The Keystore alias of key [id]. */
internal fun keyAlias(id: String): String = "$KEY_ALIAS_PREFIX$id"

/**
 * Runs [block] and rethrows its failure as an [ScpException]: an [ScpException] unchanged, any
 * other [Exception] as `SCP-CRYPTO-4060` with the original as the cause. An [Error] propagates.
 */
@Suppress("TooGenericExceptionCaught") // every exception becomes a typed custody error
internal inline fun <T> custodyGuarded(block: () -> T): T =
    try {
        block()
    } catch (e: ScpException) {
        throw e
    } catch (e: Exception) {
        throw ScpException(e.message ?: e.javaClass.name, CUSTODY_ERROR, e)
    }

/** Throws `SCP-CRYPTO-4060` with [message] and [cause]. */
internal fun custodyFailure(message: String, cause: Throwable? = null): Nothing =
    throw ScpException(message, CUSTODY_ERROR, cause)
