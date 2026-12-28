// ScpViewModelShutdownTest.kt — ScpViewModel shuts down the SCP instance it holds (SCP-117)
//
// ADR-028 acceptance criterion 11: onCleared shuts down the SCP instance a subclass holds in
// scpInstance, after its own leave calls and once no other cleanup coroutine is running. Each
// method holds a real SQLite-backed SCP. Its store keeps an exclusive advisory lock on its
// directory until a shutdown completes (persistence spec §17.6, "One Opener per Durable
// Directory"), so a second open of that directory fails while the instance runs and succeeds
// once its shutdown has run.
//
// Provenance: ADR-028 acceptance criterion 11, SCP-117

package works.limn.scp.android

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import uniffi.scp.ScpException
import works.limn.scp.SCP
import works.limn.scp.bridge.CoroutineBridge
import java.io.File
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.CoroutineContext
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

@Timeout(value = 30, unit = TimeUnit.SECONDS, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ScpViewModelShutdownTest {
    @TempDir
    lateinit var dir: File

    private lateinit var stubBindings: TestNativeBindings
    private lateinit var ioBridge: CoroutineBridge

    /** Raw SQLCipher key of the test store. */
    private val storeKey = ByteArray(32) { 0x5c }

    /** Every instance a method opened; tearDown shuts each down, which repeats harmlessly. */
    private val opened = mutableListOf<SCP>()

    @BeforeEach
    fun setUp() {
        stubBindings = TestNativeBindings()
        ioBridge =
            CoroutineBridge(
                nativeBindings = stubBindings,
                ioDispatcher = Dispatchers.IO,
                cpuDispatcher = Dispatchers.IO,
            )
    }

    @AfterEach
    fun tearDown() {
        runBlocking { opened.forEach { scp -> runCatching { scp.shutdown(ioBridge, 1.seconds) } } }
    }

    // The tracked context's leave is held, so a shutdown that ran beside the leave calls,
    // rather than after them, would release the store before the latch opens.
    @Test
    fun `onCleared shuts down the held instance after its own leave calls`() {
        val viewModel = HoldingViewModel(open(), ioBridge)
        val leave = stubBindings.holdLeave(1L)
        viewModel.trackContext(TrackedContext(handle = 1L, identityHandle = 1L, bridge = ioBridge))

        viewModel.callOnCleared()
        assertStoreLocked("the instance shut down before its tracked context was left")

        leave.countDown()
        awaitStoreReleased("onCleared never shut the held instance down")
        assertEquals(listOf(1L), stubBindings.leaveCalledHandles.toList())
    }

    // A context tracked after clear is left on a coroutine of its own. Its leave needs the
    // engine, so the shutdown waits for that coroutine although onCleared's own leave finished.
    @Test
    fun `onCleared waits for a post-clear leave before it shuts the held instance down`() {
        val viewModel = HoldingViewModel(open(), ioBridge)
        val firstLeave = stubBindings.holdLeave(1L)
        val lateLeave = stubBindings.holdLeave(2L)
        viewModel.trackContext(TrackedContext(handle = 1L, identityHandle = 1L, bridge = ioBridge))
        viewModel.callOnCleared()
        viewModel.trackContext(TrackedContext(handle = 2L, identityHandle = 2L, bridge = ioBridge))

        firstLeave.countDown()
        awaitLeave(1L)
        Thread.sleep(SETTLE_MS)
        assertStoreLocked("the instance shut down while a post-clear leave was still running")

        lateLeave.countDown()
        awaitStoreReleased("onCleared never shut the held instance down")
        assertEquals(setOf(1L, 2L), stubBindings.leaveCalledHandles.toSet())
    }

    // The shutdown's native call runs on the bridge's injected I/O dispatcher. Before, the view
    // model switched to a hard-coded Dispatchers.IO and the call stayed there, so this
    // dispatcher saw no task.
    @Test
    fun `onCleared shuts the held instance down on the bridge's injected dispatcher`() {
        val dispatches = AtomicInteger()
        val counting =
            object : CoroutineDispatcher() {
                override fun dispatch(
                    context: CoroutineContext,
                    block: Runnable,
                ) {
                    dispatches.incrementAndGet()
                    Dispatchers.IO.dispatch(context, block)
                }
            }
        val injected =
            CoroutineBridge(
                nativeBindings = stubBindings,
                ioDispatcher = counting,
                cpuDispatcher = Dispatchers.IO,
            )
        val viewModel = HoldingViewModel(open(), injected)

        viewModel.callOnCleared()

        awaitStoreReleased("onCleared never shut the held instance down")
        assertTrue(dispatches.get() > 0, "the shutdown never ran on the bridge's injected dispatcher")
    }

    // SCP.shutdown needs a bridge; without one onCleared logs and leaves the instance running.
    @Test
    fun `a held instance without a bridge is not shut down`() {
        val viewModel = HoldingViewModel(open(), bridge = null)

        viewModel.callOnCleared()
        Thread.sleep(SETTLE_MS)

        assertStoreLocked("an instance with no bridge was shut down")
    }

    private fun open(): SCP = SCP.withSqlite(dir, storeKey).also { opened += it }

    private fun assertStoreLocked(message: String) {
        val reopen = runCatching { SCP.withSqlite(dir, storeKey) }
        reopen.getOrNull()?.let { opened += it }
        assertTrue(reopen.exceptionOrNull() is ScpException.Storage, "$message: ${reopen.exceptionOrNull()}")
    }

    private fun awaitStoreReleased(message: String) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(AWAIT_SECONDS)
        var reopen = runCatching { SCP.withSqlite(dir, storeKey) }
        while (reopen.isFailure && System.nanoTime() < deadline) {
            Thread.sleep(POLL_MS)
            reopen = runCatching { SCP.withSqlite(dir, storeKey) }
        }
        reopen.getOrNull()?.let { opened += it }
        assertTrue(reopen.isSuccess, "$message: ${reopen.exceptionOrNull()}")
    }

    private fun awaitLeave(handle: Long) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(AWAIT_SECONDS)
        while (!stubBindings.leaveCalledHandles.contains(handle) && System.nanoTime() < deadline) {
            Thread.sleep(POLL_MS)
        }
        assertTrue(stubBindings.leaveCalledHandles.contains(handle), "leave of handle $handle never ran")
    }
}

private const val AWAIT_SECONDS = 10L
private const val POLL_MS = 20L
private const val SETTLE_MS = 200L

/** Holds [scp] in [scpInstance] and [bridge] in [scpBridge] from construction. */
private class HoldingViewModel(scp: SCP, bridge: CoroutineBridge?) : ScpViewModel() {
    init {
        scpInstance = scp
        scpBridge = bridge
    }

    /** Clears this view model through a [ViewModelStore], the cancel-then-onCleared path. */
    fun callOnCleared() {
        val store = ViewModelStore()
        val self = this
        val factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T = self as T
            }
        ViewModelProvider(store, factory)[HoldingViewModel::class.java]
        store.clear()
    }
}
