// ContextLifecycleTest.kt — Tests for lifecycle-aware SCP flow extension (SCP-117)
//
// Verifies that asLifecycleFlow() correctly scopes flow collection to a LifecycleOwner,
// cancelling on DESTROYED and pausing below minActiveState, and that a context subscription
// collected through it is released when its collection stops.
//
// Provenance: ADR-028 acceptance criterion 11, SCP-117

package works.limn.scp.android

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.testing.TestLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import works.limn.scp.bridge.CoroutineBridge
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class ContextLifecycleTest {

    // `flowWithLifecycle` runs `repeatOnLifecycle`, which switches to
    // `Dispatchers.Main.immediate`. A local JVM unit test has no Android main looper,
    // so without a test Main dispatcher every collection fails with "Module with the
    // Main dispatcher had failed to initialize". `runTest` then shares this
    // dispatcher's scheduler, which the per-test `UnconfinedTestDispatcher` joins.
    @BeforeEach
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
    }

    @AfterEach
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `asLifecycleFlow completes when owner reaches DESTROYED`() = runTest {
        val testDispatcher = UnconfinedTestDispatcher(testScheduler)
        val owner = TestLifecycleOwner(
            initialState = Lifecycle.State.STARTED,
            coroutineDispatcher = testDispatcher,
        )

        val sourceFlow = MutableSharedFlow<String>()
        val lifecycleFlow: Flow<String> = sourceFlow.asLifecycleFlow(owner)
        val collected = mutableListOf<String>()

        val job = launch(testDispatcher) {
            lifecycleFlow.toList(collected)
        }

        advanceUntilIdle()

        sourceFlow.emit("message-1")
        advanceUntilIdle()
        assertEquals(1, collected.size)
        assertEquals("message-1", collected[0])

        owner.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
        advanceUntilIdle()

        job.join()
        assertTrue(job.isCompleted)
    }

    @Test
    fun `asLifecycleFlow collects messages while in STARTED state`() = runTest {
        val testDispatcher = UnconfinedTestDispatcher(testScheduler)
        val owner = TestLifecycleOwner(
            initialState = Lifecycle.State.STARTED,
            coroutineDispatcher = testDispatcher,
        )

        val sourceFlow = MutableSharedFlow<String>()
        val lifecycleFlow = sourceFlow.asLifecycleFlow(owner)
        val collected = mutableListOf<String>()

        val job = launch(testDispatcher) {
            lifecycleFlow.toList(collected)
        }

        advanceUntilIdle()

        sourceFlow.emit("msg-1")
        sourceFlow.emit("msg-2")
        sourceFlow.emit("msg-3")
        advanceUntilIdle()

        assertEquals(3, collected.size)
        assertEquals("msg-1", collected[0])
        assertEquals("msg-2", collected[1])
        assertEquals("msg-3", collected[2])

        owner.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
        advanceUntilIdle()
        job.join()
    }

    @Test
    fun `asLifecycleFlow pauses collection when lifecycle drops below STARTED`() = runTest {
        val testDispatcher = UnconfinedTestDispatcher(testScheduler)
        val owner = TestLifecycleOwner(
            initialState = Lifecycle.State.RESUMED,
            coroutineDispatcher = testDispatcher,
        )

        val sourceFlow = MutableSharedFlow<String>()
        val lifecycleFlow = sourceFlow.asLifecycleFlow(owner)
        val collected = mutableListOf<String>()

        val job = launch(testDispatcher) {
            lifecycleFlow.toList(collected)
        }

        advanceUntilIdle()

        sourceFlow.emit("before-stop")
        advanceUntilIdle()
        assertEquals(1, collected.size)

        owner.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
        advanceUntilIdle()

        sourceFlow.emit("during-stop")
        advanceUntilIdle()
        assertEquals(1, collected.size, "Should not collect messages while stopped")

        owner.handleLifecycleEvent(Lifecycle.Event.ON_START)
        advanceUntilIdle()

        sourceFlow.emit("after-restart")
        advanceUntilIdle()
        assertEquals(2, collected.size)
        assertEquals("after-restart", collected[1])

        owner.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
        advanceUntilIdle()
        job.join()
    }

    @Test
    fun `asLifecycleFlow with CREATED minActiveState collects during ON_STOP`() = runTest {
        val testDispatcher = UnconfinedTestDispatcher(testScheduler)
        val owner = TestLifecycleOwner(
            initialState = Lifecycle.State.RESUMED,
            coroutineDispatcher = testDispatcher,
        )

        val sourceFlow = MutableSharedFlow<String>()
        val lifecycleFlow = sourceFlow.asLifecycleFlow(
            owner,
            minActiveState = Lifecycle.State.CREATED,
        )
        val collected = mutableListOf<String>()

        val job = launch(testDispatcher) {
            lifecycleFlow.toList(collected)
        }

        advanceUntilIdle()

        sourceFlow.emit("before-stop")
        advanceUntilIdle()

        owner.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
        advanceUntilIdle()

        sourceFlow.emit("during-stop")
        advanceUntilIdle()

        assertEquals(2, collected.size, "Should collect while stopped with CREATED minActiveState")
        assertEquals("before-stop", collected[0])
        assertEquals("during-stop", collected[1])

        owner.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
        advanceUntilIdle()
        job.join()
    }

    @Test
    fun `asLifecycleFlow works with generic Flow types`() = runTest {
        val testDispatcher = UnconfinedTestDispatcher(testScheduler)
        val owner = TestLifecycleOwner(
            initialState = Lifecycle.State.STARTED,
            coroutineDispatcher = testDispatcher,
        )

        val sourceFlow = MutableSharedFlow<Int>()
        val lifecycleFlow: Flow<Int> = sourceFlow.asLifecycleFlow(owner)
        val collected = mutableListOf<Int>()

        val job = launch(testDispatcher) {
            lifecycleFlow.toList(collected)
        }

        advanceUntilIdle()

        sourceFlow.emit(42)
        sourceFlow.emit(99)
        advanceUntilIdle()

        assertEquals(listOf(42, 99), collected)

        owner.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
        advanceUntilIdle()
        job.join()
    }

    // ContextBridge.subscribe is a callbackFlow that opens a subscription when collected and
    // releases it when that collection is cancelled. flowWithLifecycle cancels the upstream
    // collection below minActiveState and ends it at DESTROYED, so a stop releases the
    // subscription, a restart opens a new one, and the destroy releases that one too.
    @Test
    fun `asLifecycleFlow releases a context subscription on ON_STOP and on ON_DESTROY`() = runTest {
        val testDispatcher = UnconfinedTestDispatcher(testScheduler)
        val owner = TestLifecycleOwner(
            initialState = Lifecycle.State.STARTED,
            coroutineDispatcher = testDispatcher,
        )
        val bindings = TestNativeBindings()
        val bridge = CoroutineBridge(
            nativeBindings = bindings,
            ioDispatcher = testDispatcher,
            cpuDispatcher = testDispatcher,
        )

        val job = launch(testDispatcher) {
            bridge.context.subscribe(7L).asLifecycleFlow(owner).collect { }
        }
        advanceUntilIdle()
        assertEquals(1, bindings.subscribedHandles.size)
        assertTrue(bindings.unsubscribedHandles.isEmpty())

        owner.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
        advanceUntilIdle()
        assertEquals(bindings.subscribedHandles.toList(), bindings.unsubscribedHandles.toList())

        owner.handleLifecycleEvent(Lifecycle.Event.ON_START)
        advanceUntilIdle()
        assertEquals(2, bindings.subscribedHandles.size)

        owner.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
        advanceUntilIdle()
        job.join()
        assertEquals(bindings.subscribedHandles.toList(), bindings.unsubscribedHandles.toList())
    }

    // With CREATED as minActiveState the subscription stays open through ON_STOP, so an app
    // keeps receiving in the background, and the destroy still releases it.
    @Test
    fun `asLifecycleFlow with CREATED keeps a context subscription through ON_STOP`() = runTest {
        val testDispatcher = UnconfinedTestDispatcher(testScheduler)
        val owner = TestLifecycleOwner(
            initialState = Lifecycle.State.RESUMED,
            coroutineDispatcher = testDispatcher,
        )
        val bindings = TestNativeBindings()
        val bridge = CoroutineBridge(
            nativeBindings = bindings,
            ioDispatcher = testDispatcher,
            cpuDispatcher = testDispatcher,
        )

        val job = launch(testDispatcher) {
            bridge.context.subscribe(7L)
                .asLifecycleFlow(owner, minActiveState = Lifecycle.State.CREATED)
                .collect { }
        }
        advanceUntilIdle()

        owner.handleLifecycleEvent(Lifecycle.Event.ON_STOP)
        advanceUntilIdle()
        assertEquals(1, bindings.subscribedHandles.size)
        assertTrue(bindings.unsubscribedHandles.isEmpty(), "ON_STOP released a CREATED subscription")

        owner.handleLifecycleEvent(Lifecycle.Event.ON_DESTROY)
        advanceUntilIdle()
        job.join()
        assertEquals(bindings.subscribedHandles.toList(), bindings.unsubscribedHandles.toList())
    }
}
