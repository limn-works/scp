// ExitWithoutShutdownTest.kt — process exit without a completed `shutdown`
// (persistence spec §17.6, Connections at Process Exit).
//
// Each case runs a child JVM that opens an `SCP` over SQLCipher storage,
// creates two contexts, calls `restoreAllContexts`, and ends with the instance
// open: once without calling `shutdown`, once after a `shutdown` given 1 ms.
// The instance's connection pool fences every connection before SQLCipher's
// and libcrypto's exit teardown, so every child exits 0. The Rust-level tests
// in `crates/scp-ffi/uniffi/src/bridge.rs` cover actors writing at exit.
//
// Requires the UniFFI cdylib built with the `testing` feature, for the
// in-memory identity.

package works.limn.scp

import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Test
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernanceModel
import uniffi.scp.MemoryScope
import java.io.File
import java.nio.file.Files
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.assertTrue

/** The child JVM: `args[0]` is its storage directory, `args[1]` the case. */
object ExitWithoutShutdownChild {
    @JvmStatic
    fun main(args: Array<String>) {
        runBlocking {
            val scp = SCP.withSqlite(File(args[0]), ByteArray(32) { 0x45 })
            val creator = scp.identityCreateInMemory()
            repeat(2) { scp.contextCreate(identity = creator, params = params()) }
            scp.restoreAllContexts()
            if (args[1] == "shutdown") {
                runCatching { scp.inner.shutdown(timeoutMillis = 1uL) }
            }
        }
    }

    private fun params(): ContextParams =
        ContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling = listOf("messages:read", "messages:write"),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernanceModel.SINGLE_ADMIN,
            memoryScope = MemoryScope.FULL,
            ttlSeconds = 0uL,
            promotable = false,
            minProtocolVersion = 0.toUShort(),
            maxChainDepth = null,
            maxNestingDepth = null,
            sessionCap = null,
            economicPolicy = null,
            consequenceRulesJson = null,
            consequenceConfigJson = null,
            capabilityRequirementsJson = null,
            pseudonymRotation = null,
        )
}

class ExitWithoutShutdownTest {
    private companion object {
        /** Child JVMs per case. */
        const val RUNS = 50

        /** Child JVMs that run at once. */
        const val PARALLEL = 4
    }

    /** Runs one child JVM over a fresh directory under [parent]. */
    private fun runChild(
        parent: File,
        case: String,
    ): Pair<Int, String> {
        val dir = Files.createTempDirectory(parent.toPath(), "child-").toFile()
        val java = ProcessHandle.current().info().command().orElse("java")
        val command =
            listOfNotNull(
                java,
                System.getProperty("jna.library.path")?.let { "-Djna.library.path=$it" },
                "-cp",
                System.getProperty("java.class.path"),
                ExitWithoutShutdownChild::class.java.name,
                dir.absolutePath,
                case,
            )
        val process = ProcessBuilder(command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        assertTrue(process.waitFor(120, TimeUnit.SECONDS), "the child JVM did not exit in 120 s")
        return process.exitValue() to output
    }

    private fun assertEveryChildExitsCleanly(case: String) {
        val parent = Files.createTempDirectory("scp-exit-").toFile()
        val pool = Executors.newFixedThreadPool(PARALLEL)
        try {
            val results =
                (0 until RUNS)
                    .map { pool.submit<Pair<Int, String>> { runChild(parent, case) } }
                    .map { it.get() }
            val failed = results.filter { it.first != 0 }
            assertTrue(
                failed.isEmpty(),
                "${failed.size} of $RUNS children of case $case failed; the first: ${failed.firstOrNull()}",
            )
        } finally {
            pool.shutdown()
            parent.deleteRecursively()
        }
    }

    @Test
    fun `a child that drops its instance without shutdown exits cleanly`() {
        assertEveryChildExitsCleanly("drop")
    }

    @Test
    fun `a child whose shutdown runs out of time exits cleanly`() {
        assertEveryChildExitsCleanly("shutdown")
    }
}
