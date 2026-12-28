// IdentityMigrateRealFfiTest.kt — real-FFI coverage for the advanced identity
// operation the SDK capability matrix claims for Kotlin.
//
// The matrix row `Identity/migrate` carries `"kotlin": true` in
// `.docs/standards/sdk-capability-matrix.json`. This suite calls it through
// the public `SCP` class against the compiled UniFFI cdylib, so a claimed cell
// that no production Kotlin code can reach fails here instead of passing a
// name-existence check.
//
// No stub or fake implements any binding in this file. `SCP(StorageConfig)`
// wraps the UniFFI-generated `uniffi.scp.Scp` object directly, and the
// assertions read state back off the returned `uniffi.scp.Identity` handles.
//
// Every test method here uses a BLOCK body, not an `= runBlocking { ... }`
// expression body. JUnit 5 refuses to execute a `@Test` method that returns a
// value, and `kotlin.test.assertNotNull` returns its argument — so an
// expression-bodied test whose last statement is `assertNotNull(...)` compiles,
// reports no failure, and never runs. A block body pins the return type to
// `Unit` and makes that whole class of silent skip impossible.
//
// Provenance: ADR-048 (caller-owned SCP instance), spec §9.12 and ADR-003 §4b (DID rotation event distribution),
// Alec's ruling of 2026-08-17 on the Kotlin identity-advanced cells.

package works.limn.scp

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import uniffi.scp.Identity
import uniffi.scp.StorageConfig
import works.limn.scp.bridge.CoroutineBridge
import works.limn.scp.conformance.ConformanceStubBindings
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class IdentityMigrateRealFfiTest {
    private lateinit var scp: SCP

    @BeforeEach
    fun setUp() {
        scp = SCP(StorageConfig.InMemory)
    }

    @AfterEach
    fun tearDown() {
        if (!this::scp.isInitialized) return
        // Teardown drives the SDK's own `SCP.shutdown(bridge, timeout)`, which
        // records the shutdown on the instance and so keeps the finalizer from
        // logging "garbage-collected without a shutdown() call" for every
        // instance this suite creates. The `CoroutineBridge` that overload
        // needs carries `ConformanceStubBindings` only to satisfy the
        // signature: `shutdown` reaches the real cdylib through `inner`, and
        // the operation under test never touches this bridge.
        // `PersistenceTest.bridge()` and `JoinFromWelcomeTest.shutdownBridge()`
        // build the same teardown bridge for the same reason.
        runBlocking { scp.shutdown(shutdownBridge(), SHUTDOWN_TIMEOUT) }
    }

    private fun shutdownBridge(): CoroutineBridge =
        CoroutineBridge(
            nativeBindings = ConformanceStubBindings(),
            ioDispatcher = Dispatchers.IO,
            cpuDispatcher = Dispatchers.Default,
        )

    private suspend fun freshIdentity(): Identity = scp.identityCreateInMemory()

    // ── Identity/migrate ──────────────────────────────────────────

    @Test
    fun `identityMigrate returns a new DID and the rotation event callers must distribute`() {
        runBlocking {
            val original = freshIdentity()
            val originalDid = original.did()

            val migrated = scp.identityMigrate(original)

            assertNotEquals(originalDid, migrated.did(), "identityMigrate must mint a new DID")
            val rotationEvent =
                assertNotNull(
                    migrated.rotationEventJson(),
                    "spec §9.12 and ADR-003 §4b require a DidRotationEvent the caller distributes to active contexts",
                )
            assertTrue(
                rotationEvent.contains(originalDid),
                "the rotation event must name the OLD DID so peers can re-bind the membership",
            )
        }
    }
}

/** Teardown deadline for the SDK shutdown. */
private val SHUTDOWN_TIMEOUT = 1.seconds
