// UniffiDispatchStructureTest.kt — structural check that no SDK code calls a UniFFI-generated
// suspend function except through `runUniffiAsync`.
//
// UniFFI resumes the Kotlin continuation of an async call while the Rust thread that woke the
// future holds that future's scheduler mutex; a continuation resumed inline there relocks the
// mutex and never returns. `runUniffiAsync` runs each such call on a dispatching dispatcher.
// The native `Scp` object is a private field of SCP that only `callNative`,
// `callNativeTransition` and `callNativeBlocking` read, and `callNativeBlocking` takes a
// non-suspend block, in which the compiler refuses a suspend call. This class fails when other
// code reads that field, when a UniFFI free function is called outside those accessors, or when
// a new UniFFI free function is imported.
//
// Provenance: ADR-028 (Kotlin SDK: FFI calls run on Dispatchers.IO)

package works.limn.scp

import org.junit.jupiter.api.Test
import java.io.File
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class UniffiDispatchStructureTest {
    // Gradle runs tests with the `scp-kt` project directory as `user.dir`.
    private val projectDir = File(System.getProperty("user.dir"))

    /** The main sources of both SDK modules, without the generated UniFFI bindings. */
    private val sources: List<File> =
        listOf(projectDir.resolve("src/main/kotlin"), projectDir.resolveSibling("scp-kt-android/src/main/kotlin"))
            .flatMap { root ->
                assertTrue(root.isDirectory, "missing source root $root")
                root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
            }.filterNot { it.invariantSeparatorsPath.contains("/works/limn/scp/internal/") }

    /** Each code line of [file] with its number; comment lines are dropped. */
    private fun codeLines(file: File): List<Pair<Int, String>> =
        file.readLines().mapIndexedNotNull { index, line ->
            val trimmed = line.trim()
            val comment = trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")
            if (comment) null else (index + 1) to trimmed
        }

    @Test
    fun `the native Scp object is read only by the three accessors`() {
        assertTrue(sources.any { it.name == "SCP.kt" }, "SCP.kt not found under $projectDir")
        val readers =
            sources.flatMap { file ->
                codeLines(file)
                    .filter { (_, line) -> Regex("""\bnativeScp\b""").containsMatchIn(line) }
                    .map { (number, line) -> "${file.name}:$number: $line" }
            }
        val expected =
            listOf(
                "private val nativeScp: NativeScp,",
                "runUniffiAsync(ioDispatcher) { block(nativeScp) }",
                "): T = bridge.ffiCallSuspend { block(nativeScp) }",
                "internal fun <T> callNativeBlocking(block: (NativeScp) -> T): T = block(nativeScp)",
            )
        assertEquals(
            expected,
            readers.map { it.substringAfter(": ") },
            "only SCP's accessors may read nativeScp; found:\n${readers.joinToString("\n")}",
        )
        assertTrue(readers.all { it.startsWith("SCP.kt:") }, readers.joinToString("\n"))
    }

    @Test
    fun `every UniFFI free function call runs inside a native accessor`() {
        val call = Regex("""\buniffi\.scp\.[a-z]\w*\(""")
        val outside =
            sources.flatMap { file ->
                val lines = codeLines(file)
                lines.mapIndexedNotNull { index, (number, line) ->
                    val match = call.find(line) ?: return@mapIndexedNotNull null
                    val before = line.substring(0, match.range.first)
                    val opener = Regex("""callNative(Blocking)? \{\s*$""")
                    val wrapped =
                        before.contains("callNative {") ||
                            before.contains("callNativeBlocking {") ||
                            (before.isBlank() && index > 0 && opener.containsMatchIn(lines[index - 1].second))
                    if (wrapped) null else "${file.name}:$number: $line"
                }
            }
        assertEquals(emptyList(), outside, "call each UniFFI free function inside callNative or callNativeBlocking")
    }

    // A UniFFI free function imported by name escapes the check above. The six imported today
    // are synchronous Rust functions (no `async fn`), so none of them suspends.
    @Test
    fun `no other UniFFI free function is imported by name`() {
        val imported =
            sources
                .flatMap { file ->
                    file.readLines().map(String::trim).filter { it.matches(Regex("""import uniffi\.scp\.[a-z]\w*""")) }
                }.toSet()
        assertEquals(
            setOf(
                "import uniffi.scp.compositePublicKey",
                "import uniffi.scp.mlkem1024p384Decapsulate",
                "import uniffi.scp.mlkem1024p384PublicKey",
                "import uniffi.scp.p256PseudonymPoint",
                "import uniffi.scp.p256SoftwarePseudonymPoint",
                "import uniffi.scp.signWithCompositeSeed",
            ),
            imported,
        )
    }

    // `Identity.rotateKey` is the one async method UniFFI exports on an object other than
    // `Scp`; the SDK reaches it through no wrapper today, so no main source may call it.
    @Test
    fun `no SDK source calls the async Identity rotateKey directly`() {
        val callers =
            sources.flatMap { file ->
                codeLines(file)
                    .filter { (_, line) -> line.contains(".rotateKey(") }
                    .map { (number, line) -> "${file.name}:$number: $line" }
            }
        assertEquals(emptyList(), callers)
    }
}
