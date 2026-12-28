// CustodyShared.kt — the error, enc and alias helpers every part of AndroidKeyCustody shares
// (ADR-027).
//
// Provenance: ADR-027 (Android Platform Adapter) criteria 1 and 4, spec 09 §9.5.

package works.limn.scp.android.platform

/** The custody error code, for every failure that has no more specific one. */
internal const val CUSTODY_ERROR = "SCP-CRYPTO-4060"

/** The code for a key the adapter does not hold. */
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
