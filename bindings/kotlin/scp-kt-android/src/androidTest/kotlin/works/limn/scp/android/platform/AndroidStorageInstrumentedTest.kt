// Instrumented storage tests (ADR-027, section 17.6 of .docs/specs/17-persistence-and-storage.md).
// They run `AndroidStorage(context)`, the production constructor, against the SQLCipher native
// library the app packages and the device's own Android Keystore, and check what the JVM suite
// cannot: that the library loads, that it accepts the raw-key literal, that a second instance
// re-derives the same key and reads what the first wrote, that the file on disk is encrypted, and
// that another key does not open it.

package works.limn.scp.android.platform

import android.content.Context
import android.database.SQLException
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore

private const val SQLITE_HEADER = "SQLite format 3"

@RunWith(AndroidJUnit4::class)
class AndroidStorageInstrumentedTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val database = File(context.noBackupFilesDir, AndroidStorage.DATABASE_NAME)
    private val opened = mutableListOf<AndroidStorage>()

    @Before
    fun startEmpty() {
        reset()
    }

    @After
    fun closeAndReset() {
        opened.forEach { it.db.close() }
        reset()
    }

    /** Removes the database file, its journals, and the Keystore key that derives its key. */
    private fun reset() {
        context.noBackupFilesDir
            .listFiles { file -> file.name.startsWith(AndroidStorage.DATABASE_NAME) }
            .orEmpty()
            .forEach { assertTrue("cannot delete $it", it.delete()) }
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(AndroidStorage.KEY_ALIAS)
    }

    private fun open(): AndroidStorage = AndroidStorage(context).also { opened += it }

    private fun close(storage: AndroidStorage) {
        storage.db.close()
        opened -= storage
    }

    @Test
    fun aSecondInstanceReadsWhatTheFirstWrote() {
        val value = ByteArray(4096) { it.toByte() }
        val first = open()
        first.set("ctx.a", value)
        close(first)

        assertArrayEquals(value, open().get("ctx.a"))
    }

    @Test
    fun theFileOnDiskIsEncrypted() {
        val marker = "scp-plaintext-marker"
        val storage = open()
        storage.set("ctx.a", marker.toByteArray())
        close(storage)

        val bytes = String(database.readBytes(), Charsets.ISO_8859_1)
        assertFalse("SQLite's plaintext header is on disk", bytes.startsWith(SQLITE_HEADER))
        assertFalse("the stored value is on disk in plaintext", bytes.contains(marker))
    }

    @Test
    fun anotherKeyDoesNotOpenTheFile() {
        val storage = open()
        storage.set("ctx.a", byteArrayOf(1))
        close(storage)

        val wrongKey = AndroidStorage.rawKeyLiteral(ByteArray(AndroidStorage.DATABASE_KEY_LENGTH))
        ScpDatabaseHelper(context, database.absolutePath, wrongKey).use { helper ->
            assertThrows(SQLException::class.java) { helper.writableDatabase }
        }
    }

    @Test
    fun deletesAndPrefixScansReachTheDatabase() {
        val storage = open()
        listOf("ctx.a", "ctx.b", "other").forEach { storage.set(it, it.toByteArray()) }
        assertEquals(listOf("ctx.a", "ctx.b"), storage.listKeys("ctx."))

        assertEquals(2L, storage.deletePrefix("ctx."))
        assertFalse(storage.exists("ctx.a"))
        assertTrue(storage.exists("other"))

        storage.delete("other")
        assertNull(storage.get("other"))
    }
}
