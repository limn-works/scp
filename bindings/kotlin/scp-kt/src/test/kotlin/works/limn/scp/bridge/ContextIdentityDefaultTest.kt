// ContextIdentityDefaultTest.kt — the identity a broadcast publish signs as when it names none
// (story SCP-294).
//
// A CoroutineBridge records each identity that created or joined a context handle through its
// ContextBridge. A publish through a ContextMembership signs as that membership's identity,
// as a Swift Context signs as the identity it was created or joined with; a publish that names
// only the handle signs as the one identity the bridge holds for it and refuses with
// SCP-VALID-7004 when it holds none or several. The Python and TypeScript SDKs take the author
// on every publish, so they name no default.
//
// Provenance: SCP-294, ADR-028 (Kotlin SDK)

package works.limn.scp.bridge

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import works.limn.scp.AssetEntry
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

@OptIn(ExperimentalCoroutinesApi::class)
class ContextIdentityDefaultTest {
    private lateinit var bridge: CoroutineBridge
    private lateinit var stubBindings: StubNativeBindings
    private lateinit var ioDispatcher: TestDispatcher
    private val context = 31L
    private val creator = 99L
    private val joiner = 77L

    @BeforeEach
    fun setUp() {
        stubBindings = StubNativeBindings()
        ioDispatcher = StandardTestDispatcher()
        bridge =
            CoroutineBridge(
                nativeBindings = stubBindings,
                ioDispatcher = ioDispatcher,
                cpuDispatcher = ioDispatcher,
            )
    }

    // Before the fix the join kept the creator as the handle's one default, so B's publish
    // signed as A, and A's leave removed that default so B's publish refused.
    @Test
    fun `a joiner's publish signs as the joiner, before and after the creator leaves`() {
        runTest(ioDispatcher) {
            stubBindings.contextCreateResult = context
            val handle = bridge.context.create(creator, "{}")
            val joined = bridge.context.join(handle, joiner)
            assertEquals(ContextMembership(contextHandle = context, identityHandle = joiner), joined)

            bridge.broadcast.publish(joined, "from the joiner".toByteArray())
            assertEquals(joiner, stubBindings.lastPublishIdentityHandle)

            bridge.context.leave(handle, creator)
            stubBindings.lastPublishIdentityHandle = null
            bridge.broadcast.publish(joined, "after the creator left".toByteArray())
            assertEquals(joiner, stubBindings.lastPublishIdentityHandle)

            stubBindings.lastPublishIdentityHandle = null
            bridge.broadcast.publish(handle, payload = "the handle's one identity".toByteArray())
            assertEquals(joiner, stubBindings.lastPublishIdentityHandle)
        }
    }

    @Test
    fun `asset publishes through a membership sign as its identity`() {
        runTest(ioDispatcher) {
            stubBindings.contextCreateResult = context
            val handle = bridge.context.create(creator, "{}")
            val joined = bridge.context.join(handle, joiner)
            val asset = AssetEntry("/index.html", "text/html", "hi".toByteArray())

            bridge.broadcast.publishAsset(joined, asset)
            assertEquals(joiner, stubBindings.lastPublishAssetIdentityHandle)

            bridge.broadcast.publishAssets(joined, listOf(asset))
            assertEquals(joiner, stubBindings.lastPublishAssetsIdentityHandle)
        }
    }

    // With two identities on the handle neither is the caller's by default; the handle-only
    // publish refuses before any FFI call instead of signing as another member.
    @Test
    fun `a handle-only publish refuses when several identities hold the handle`() {
        runTest(ioDispatcher) {
            stubBindings.contextCreateResult = context
            val handle = bridge.context.create(creator, "{}")
            bridge.context.join(handle, joiner)

            val refusal =
                assertFailsWith<BridgeException> {
                    bridge.broadcast.publish(handle, payload = "whose?".toByteArray())
                }
            assertEquals("SCP-VALID-7004", refusal.code)
            assertNull(stubBindings.lastPublishIdentityHandle)
        }
    }

    // ffiCall rethrows a cancellation after the native call returns; the creator is recorded
    // inside the call, so a create cancelled after the context exists keeps its default.
    @Test
    fun `a create cancelled after the context exists still records its creator`() {
        runTest(ioDispatcher) {
            stubBindings.contextCreateResult = context
            lateinit var creating: Job
            stubBindings.onContextCreate = { creating.cancel() }
            creating = launch { bridge.context.create(creator, "{}") }
            advanceUntilIdle()
            assertTrue(creating.isCancelled)

            bridge.broadcast.publish(context, payload = "created".toByteArray())
            assertEquals(creator, stubBindings.lastPublishIdentityHandle)
        }
    }

    @Test
    fun `a join cancelled after it landed still records its joiner`() {
        runTest(ioDispatcher) {
            lateinit var joining: Job
            stubBindings.onContextJoin = { joining.cancel() }
            joining = launch { bridge.context.join(context, joiner) }
            advanceUntilIdle()
            assertTrue(joining.isCancelled)

            bridge.broadcast.publish(context, payload = "joined".toByteArray())
            assertEquals(joiner, stubBindings.lastPublishIdentityHandle)
        }
    }

    // Governance close and TTL-expiry close both end with finalizeClose.
    @Test
    fun `a context that finalizes its close forgets its identities`() {
        runTest(ioDispatcher) {
            stubBindings.contextCreateResult = context
            val handle = bridge.context.create(creator, "{}")
            bridge.governance.finalizeClose(handle)

            val refusal =
                assertFailsWith<BridgeException> {
                    bridge.broadcast.publish(handle, payload = "closed".toByteArray())
                }
            assertEquals("SCP-VALID-7004", refusal.code)
            assertNull(stubBindings.lastPublishIdentityHandle)
        }
    }
}
