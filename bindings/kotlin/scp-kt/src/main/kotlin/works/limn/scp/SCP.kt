// SCP.kt — Kotlin SDK caller-owned SCP instance wrapper (#1549 Phase 4, ADR-048).
//
// Each [SCP] wraps an independent UniFFI `Scp` opaque object (generated from
// `crates/scp-ffi/uniffi/src/scp.rs`). The class owns its own
// `UniffiBridgeInstance` — registries, transport, context manager — and is
// the SDK entry point for every caller: multi-identity apps, per-tenant
// services, and parallel-safe tests. The free-function façade
// (`suspend(bridge, bindings)`, `resume(bridge, bindings)`, and the
// singleton-delegating top-level `suspend fun`s in the other modules) was
// deleted in Phase 4 PR 4 (demolition) — callers MUST construct an [SCP]
// explicitly.
//
// REGENERATION REQUIRED: The UniFFI-generated Kotlin bindings (`internal/`)
// are gitignored and regenerated at build time via
// `scripts/generate-uniffi-kotlin.sh` / `./gradlew :scp-kt:generateUniffiBindings`.
// The regenerated bindings include the `uniffi.scp.Scp` class, which this
// wrapper imports. In worktrees without the regenerated bindings, `./gradlew
// assembleRelease` fails at the `import uniffi.scp.Scp` line — this is
// expected; run `./gradlew generateUniffiBindings` first.
//
// Provenance: #1549, ADR-048, master plan decision 4 (SDK-facing class name).

@file:Suppress("TooManyFunctions")

package works.limn.scp

import uniffi.scp.AssetEntry
import uniffi.scp.AttestationVerificationResult
import uniffi.scp.BatchPublishResult
import uniffi.scp.Checkpoint
import uniffi.scp.ChildContextProposal
import uniffi.scp.ContextHandle
import uniffi.scp.ContextParams
import uniffi.scp.DidDocument
import uniffi.scp.Event
import uniffi.scp.Identity
import uniffi.scp.InviteMemberOutcome
import uniffi.scp.KeyCustodyProvider
import uniffi.scp.McpAllowlistState
import uniffi.scp.McpInvokeResult
import uniffi.scp.McpOutletInfo
import uniffi.scp.McpServerConfig
import uniffi.scp.MessageListener
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletVerificationResult
import uniffi.scp.Proof
import uniffi.scp.PublishResult
import uniffi.scp.ReconnectReport
import uniffi.scp.ReservedKeyPackage
import uniffi.scp.SagaResult
import uniffi.scp.ScpException
import uniffi.scp.SealedInvitation
import uniffi.scp.SqliteKeyMaterial
import uniffi.scp.StorageConfig
import uniffi.scp.SyncPolicyResult
import uniffi.scp.TransportManager
import uniffi.scp.TransportStatus
import uniffi.scp.TrustAggregationInputs
import uniffi.scp.TrustScoreResult
import uniffi.scp.UcanToken
import works.limn.scp.bridge.CoroutineBridge
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.logging.Level
import java.util.logging.Logger
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import uniffi.scp.Scp as NativeScp

/** The code an SDK `shutdown` raises when the durable store still holds its advisory lock. */
private const val STORAGE_LOCK_HELD_CODE = "SCP-STORAGE-8005"

/**
 * The code an SDK `shutdown` raises when it released the store but a context
 * snapshot did not persist; the instance is shut down.
 */
private const val SHUTDOWN_FLUSH_FAILED_CODE = "SCP-STORAGE-8015"

/**
 * Caller-owned SCP instance — the SDK entry point.
 *
 * Each [SCP] wraps an independent UniFFI `Scp` opaque object. Handles
 * minted by one instance are rejected by others via `HandleAffinityError`
 * at the FFI boundary.
 *
 * ```kotlin
 * // Storage selection is required — there is no default (spec §17.6).
 * val scp = SCP(StorageConfig.InMemory)
 *
 * // Graceful shutdown with a 1-second deadline for in-flight tasks.
 * val bridge = CoroutineBridge(...)
 * scp.shutdown(bridge, timeout = 1.seconds)
 * ```
 *
 * Not [AutoCloseable]: shutdown is a `suspend` function that drives an
 * async FFI deadline and requires a [CoroutineBridge]. A synchronous
 * `close()` cannot honor the timeout and would silently swallow it —
 * callers must invoke [shutdown] explicitly from a coroutine scope.
 *
 * After Phase 4 PR 4 (demolition) there is no `SCP.default()` — every
 * caller must construct `SCP()` explicitly. See ADR-048.
 *
 * @see works.limn.scp.bridge.CoroutineBridge
 */
@Suppress("TooManyFunctions", "LargeClass")
class SCP internal constructor(
    internal val inner: NativeScp,
) {
    /**
     * Tracks whether a [shutdown] call's teardown has run. Read from the
     * finalizer fallback to decide whether to emit a "leaked without
     * shutdown" warning; written inside [shutdown] after the FFI call
     * returns or throws `SCP-STORAGE-8005`. Must be atomic because finalizers run on a JVM-internal
     * thread pool that does not happen-before the coroutine that invoked
     * [shutdown].
     */
    private val shutdownRecorded: AtomicBoolean = AtomicBoolean(false)

    /**
     * `true` once a [shutdown] call's FFI teardown has returned, or has thrown
     * `SCP-STORAGE-8005` after the teardown ran. Internal so that ScpShutdownTest can check
     * that a failed teardown leaves it false and a cancelled caller still sets it.
     */
    internal val isShutdown: Boolean
        get() = shutdownRecorded.get()

    /**
     * Constructs a fresh [SCP] with an explicit storage configuration.
     *
     * Storage selection is MANDATORY (spec §17.6): `storage` is a required
     * argument — there is no zero-argument constructor and no default
     * backend. Pass [StorageConfig.InMemory] for development/test or
     * [StorageConfig.Sqlite] for production (use [withSqlite] for the
     * common on-disk case).
     *
     * @param storage Storage configuration. Required — no default.
     */
    constructor(storage: StorageConfig) : this(NativeScp.withStorage(storage))

    /**
     * The monotonic identifier for this bridge instance, unique per
     * process. Used by the FFI handle-affinity check.
     */
    val instanceId: ULong
        get() = inner.instanceId()

    /**
     * Suspends this bridge instance (mobile/desktop backgrounding).
     *
     * Flushes every context snapshot to storage, then disconnects
     * transport. Transport-dependent operations fail until [resume] is
     * called.
     *
     * [timeout] bounds the whole call; negative durations clamp to zero. A
     * flush that misses it fails the suspend with `SCP-STORAGE-8014` and
     * leaves the instance running. The suspend runs to completion, or
     * reverts, even when the calling coroutine is cancelled, and this call
     * reports that outcome rather than the cancellation.
     *
     * On Android, call it from a scope that outlives the activity, such as
     * `ProcessLifecycleOwner.get().lifecycleScope` in `onStop`, and give
     * [timeout] less than the time the process has before it is frozen.
     *
     * Routed through [CoroutineBridge.ffiCallSuspend] because UniFFI
     * generates `Scp.suspend(timeoutMillis)` as a Kotlin `suspend fun`: the
     * flush runs on the tokio runtime, and its failure reaches this caller.
     *
     * Named [suspendInstance] (not `suspend`) because `suspend` is a soft
     * Kotlin keyword that shadows the coroutine modifier in IDE refactors,
     * documentation generators, and code-gen consumers (#1693).
     *
     * @param timeout Maximum duration the suspend may take. Defaults to 5
     *   seconds, as [shutdown]'s does.
     * @throws uniffi.scp.ScpException.Storage with `SCP-STORAGE-8014` when a
     *   context snapshot did not persist or the flush missed [timeout]. The
     *   instance stays running with its transport connected, and a retried
     *   call flushes again.
     * @throws uniffi.scp.ScpException.Transport with `SCP-TRANS-5001` if the
     *   transport lock is poisoned. The instance stays running.
     */
    suspend fun suspendInstance(
        bridge: CoroutineBridge,
        timeout: Duration = 5.seconds,
    ) {
        val millis = timeout.inWholeMilliseconds.coerceAtLeast(0).toULong()
        bridge.ffiCallSuspend { inner.suspend(timeoutMillis = millis) }
    }

    /**
     * Resumes a suspended bridge instance.
     *
     * Clears the suspended flag, then reconnects transport against pending
     * relay URLs and restores persisted contexts via the
     * [`BridgeInstanceCore::resume`](https://docs.rs/scp-ffi-common) override.
     * Routed through [CoroutineBridge.ffiCallSuspend] because UniFFI generates
     * `Scp.resume()` as a Kotlin `suspend fun` — the non-suspend [ffiCall]
     * lambda would reject the call.
     *
     * @throws uniffi.scp.ScpException.Context if the instance has been
     *   permanently shut down.
     */
    suspend fun resume(bridge: CoroutineBridge) {
        bridge.ffiCallSuspend { inner.resume() }
    }

    /**
     * Shuts down this instance with a graceful deadline.
     *
     * Awaits in-flight tasks up to [timeout], aborts any remaining
     * tasks, then runs typed-field cleanup. Throws `ScpException.Storage` with `SCP-STORAGE-8005`
     * when the durable store still holds its advisory lock after the call, or with
     * `SCP-STORAGE-8015` when the store was released but a context snapshot did not persist
     * within [timeout]. The instance is shut down either way; an unflushed context restores
     * from its last persisted snapshot.
     *
     * Converted to unsigned milliseconds for the UniFFI boundary after
     * the #1549 Phase 4 timeout unit unification — sub-millisecond
     * precision is not preserved. Negative durations are clamped to
     * zero.
     *
     * [timeout] defaults to 5 seconds — the same default the PyO3 and
     * NAPI SDK wrappers carry. Callers that need an explicit deadline
     * (e.g. abort immediately with `Duration.ZERO`, or wait
     * effectively-forever with a large `Duration.ofHours(n)`) pass the
     * argument explicitly. See PR #1690 retro api-design MODERATE.
     *
     * A process that exits without a completed `shutdown` loses what the
     * instance had not persisted. On Linux and Apple, at exit the instance's
     * connection fence refuses every later store operation, waits for an
     * operation already running (interrupting it after 1 s), and when one is
     * still running 10 s after exit began ends the process with status 70;
     * the transaction that operation had in progress is lost. On Windows the
     * fence registers no exit handler, so nothing refuses, waits or
     * interrupts at exit. On Android the SDK's own connections use a separate
     * SQLCipher copy that no fence covers (persistence spec §17.6,
     * Connections at Process Exit, Limits).
     *
     * @param timeout Maximum duration to wait for in-flight tasks.
     *   Defaults to 5 seconds.
     */
    suspend fun shutdown(
        bridge: CoroutineBridge,
        timeout: Duration = 5.seconds,
    ) {
        val millis = timeout.inWholeMilliseconds.coerceAtLeast(0).toULong()
        bridge.ffiCallSuspend {
            try {
                inner.shutdown(timeoutMillis = millis)
            } catch (e: ScpException.Storage) {
                // `SCP-STORAGE-8005` and `SCP-STORAGE-8015` are raised after the teardown
                // ran, so the instance is recorded as shut down.
                if (e.code == STORAGE_LOCK_HELD_CODE || e.code == SHUTDOWN_FLUSH_FAILED_CODE) {
                    shutdownRecorded.set(true)
                }
                throw e
            }
            // Record shutdown as soon as the FFI call returns, inside the bridge block: an
            // engine failure throws before this line, so a failed shutdown does not silence
            // the finalizer warning, and a caller cancelled after the teardown finished
            // cannot leave a torn-down instance recorded as live.
            shutdownRecorded.set(true)
        }
    }

    /**
     * Finalizer fallback: warns if the JVM garbage-collects an [SCP]
     * that was never [shutdown]. Callers MUST invoke [shutdown]
     * explicitly — the underlying `JoinSet` on the Rust side aborts
     * abruptly (not gracefully) when the opaque UniFFI handle is
     * dropped, so subscriptions and in-flight governance tasks lose
     * their chance to exit cleanly.
     *
     * Kotlin's `finalize()` is deprecated in favor of
     * `java.lang.ref.Cleaner` (JDK 9+), but Cleaner adds ceremony
     * (companion-hosted cleanup action, shared-executor, capturing
     * references carefully to avoid resurrection). For a simple
     * best-effort warning — where timing and ordering don't matter
     * because the Rust side does its own teardown on Drop — the
     * finalizer is sufficient and self-contained. When the JVM
     * finalizer is removed in a future release we will migrate to
     * Cleaner; the contract is unchanged.
     *
     * This is not a substitute for explicit shutdown. The Rust side
     * still tears down its `JoinSet` via Drop; the warning just makes
     * the resource leak visible to the developer.
     */
    @Suppress("ProtectedMemberInFinalClass", "Unused")
    protected fun finalize() {
        if (!isShutdown) {
            Logger.getLogger("works.limn.scp.SCP").log(
                Level.WARNING,
                "SCP instance (id={0}) was garbage-collected without a shutdown() call. " +
                    "In-flight tasks (subscriptions, governance timeouts) were aborted " +
                    "abruptly instead of draining gracefully. Always call SCP.shutdown() " +
                    "explicitly — for example from a coroutine scope: " +
                    "`scope.launch { scp.shutdown(bridge, 5.seconds) }`.",
                arrayOf<Any>(instanceId),
            )
        }
    }

    // ─── Bridge method forwarding (ADR-048 PR 4 — demolition Phase C) ───
    //
    // Every UniFFI `Scp` method is forwarded through the `inner` handle so
    // that callers write `scp.identityCreate(...)` as an idiomatic Kotlin
    // method call. No state is shared with any other [SCP] instance.
    //
    // UniFFI generates `suspend fun` for Rust `async fn` methods (dispatched
    // on the shared tokio runtime internally), and blocking `fun` for
    // synchronous Rust methods. Callers that need to dispatch the blocking
    // forwarders off the calling thread should wrap with
    // `withContext(Dispatchers.IO)` — mirroring the Swift SDK, the SCP class
    // does not inject a dispatcher around inner calls.

    /** Forwards to [NativeScp.accessKeyGenerate] on [inner]. */
    suspend fun accessKeyGenerate(
        contextId: String,
        memberDid: String,
        callerDid: String,
    ) = inner.accessKeyGenerate(
        contextId = contextId,
        memberDid = memberDid,
        callerDid = callerDid,
    )

    /** Forwards to [NativeScp.accessKeyRestore] on [inner]. */
    suspend fun accessKeyRestore(
        contextId: String,
        memberDid: String,
        callerDid: String,
    ) = inner.accessKeyRestore(
        contextId = contextId,
        memberDid = memberDid,
        callerDid = callerDid,
    )

    /** Forwards to [NativeScp.accessKeyRevoke] on [inner]. */
    suspend fun accessKeyRevoke(
        contextId: String,
        memberDid: String,
        callerDid: String,
    ) = inner.accessKeyRevoke(
        contextId = contextId,
        memberDid = memberDid,
        callerDid = callerDid,
    )

    /** Forwards to [NativeScp.addCheckpointCosignature] on [inner]. */
    suspend fun addCheckpointCosignature(
        handle: ContextHandle,
        checkpointJson: String,
        signerDid: String,
        signatureHex: String,
    ): String =
        inner.addCheckpointCosignature(
            handle = handle,
            checkpointJson = checkpointJson,
            signerDid = signerDid,
            signatureHex = signatureHex,
        )

    /** Forwards to [NativeScp.addressResolve] on [inner]. */
    fun addressResolve(
        ownerDid: String,
        address: String,
        knownContextsJson: String?,
    ): String =
        inner.addressResolve(
            ownerDid = ownerDid,
            address = address,
            knownContextsJson = knownContextsJson,
        )

    /**
     * Aggregates all trust engine layers into a single `TrustInput` (§7.3).
     *
     * Every structured input is typed; the SDK serializes to the serde wire
     * shapes internally (ADR-058) via the TrustAggregate.kt encoders and
     * forwards to [NativeScp.aggregateTrustInput] on [inner] unchanged. An
     * empty collection is a real value ("no rules apply"), never a request
     * for defaults — the bridge receives `[]` / `{}` exactly as passed.
     *
     * @param contextId The context to aggregate trust inputs for.
     * @param subjectDid The DID of the subject to evaluate.
     * @param events Full signed event-log entries ([EventLogEntry]).
     * @param merkleRoot 32-byte Merkle root.
     * @param consequenceRules Typed [ConsequenceRule] values.
     * @param thresholdRequirements Typed [ThresholdRequirement] values keyed
     *   by [AttestationType].
     * @param attestorSets Typed [AttestorInfo] lists keyed by
     *   [AttestationType].
     * @param cachedAttestations Typed [CachedAttestation] values to seed the
     *   bridge's trust store.
     * @param challengeResults Typed [ChallengeVerification] records.
     * @return The aggregated `TrustInput` as a JSON string.
     * @throws IllegalArgumentException on a wrong-length byte array (before
     *   any bridge call).
     */
    @Suppress("LongParameterList")
    suspend fun aggregateTrustInput(
        contextId: String,
        subjectDid: String,
        events: List<EventLogEntry>,
        merkleRoot: List<UByte>,
        consequenceRules: List<ConsequenceRule> = emptyList(),
        thresholdRequirements: Map<AttestationType, ThresholdRequirement> = emptyMap(),
        attestorSets: Map<AttestationType, List<AttestorInfo>> = emptyMap(),
        cachedAttestations: List<CachedAttestation> = emptyList(),
        challengeResults: List<ChallengeVerification> = emptyList(),
    ): String =
        inner.aggregateTrustInput(
            contextId = contextId,
            subjectDid = subjectDid,
            inputs =
                TrustAggregationInputs(
                    eventsJson = encodeEventLogEntriesJson(events),
                    merkleRootJson = encodeMerkleRootJson(merkleRoot),
                    consequenceRulesJson = encodeConsequenceRulesJson(consequenceRules),
                    thresholdRequirementsJson = encodeThresholdRequirementsJson(thresholdRequirements),
                    attestorSetsJson = encodeAttestorSetsJson(attestorSets),
                    cachedAttestationsJson = encodeCachedAttestationsJson(cachedAttestations),
                    challengeResultsJson = encodeChallengeVerificationsJson(challengeResults),
                ),
        )

    /** Forwards to [NativeScp.broadcastAdmission] on [inner]. */
    suspend fun broadcastAdmission(handle: ContextHandle): String? = inner.broadcastAdmission(handle = handle)

    /** Forwards to [NativeScp.broadcastBlockSubscriber] on [inner]. */
    suspend fun broadcastBlockSubscriber(
        handle: ContextHandle,
        subscriberDid: String,
        blockerDid: String,
    ) = inner.broadcastBlockSubscriber(
        handle = handle,
        subscriberDid = subscriberDid,
        blockerDid = blockerDid,
    )

    /**
     * Forwards to [NativeScp.broadcastHandleKeyRequest] on [inner].
     * [wrappingPubkey] is the requester's 65-byte uncompressed DHKEM(P-256)
     * public key (§5.14.2, §9.5); any other length or an invalid point throws
     * [uniffi.scp.ScpException.Validation] with code `SCP-VALID-7007`.
     */
    suspend fun broadcastHandleKeyRequest(
        handle: ContextHandle,
        authorDid: String,
        requesterDid: String,
        wrappingPubkey: ByteArray,
    ): String? =
        inner.broadcastHandleKeyRequest(
            handle = handle,
            authorDid = authorDid,
            requesterDid = requesterDid,
            wrappingPubkey = wrappingPubkey,
        )

    /**
     * Opens an HPKE-sealed broadcast key (§5.14.2) using the subscriber's
     * 32-byte DHKEM(P-256) [wrappingSecret] scalar, returning the raw 32-byte AES-256
     * broadcast key. [sealedJson] is the JSON returned by
     * [broadcastHandleKeyRequest] on grant. Delegates to the generated
     * module-level `broadcastOpenKey` UniFFI free function (fully qualified to
     * avoid shadowing by this same-named wrapper).
     */
    fun broadcastOpenKey(
        sealedJson: String,
        wrappingSecret: ByteArray,
    ): ByteArray = uniffi.scp.broadcastOpenKey(sealedJson = sealedJson, wrappingSecret = wrappingSecret)

    /** Forwards to [NativeScp.broadcastIsSubscriber] on [inner]. */
    suspend fun broadcastIsSubscriber(
        handle: ContextHandle,
        did: String,
    ): Boolean =
        inner.broadcastIsSubscriber(
            handle = handle,
            did = did,
        )

    /** Forwards to [NativeScp.broadcastPublish] on [inner]. */
    suspend fun broadcastPublish(
        handle: ContextHandle,
        identity: Identity,
        payload: ByteArray,
    ) = inner.broadcastPublish(
        handle = handle,
        identity = identity,
        payload = payload,
    )

    /** Forwards to [NativeScp.broadcastPublishAsset] on [inner]. */
    suspend fun broadcastPublishAsset(
        handle: ContextHandle,
        identity: Identity,
        asset: AssetEntry,
        deployId: String?,
    ): PublishResult =
        inner.broadcastPublishAsset(
            handle = handle,
            identity = identity,
            asset = asset,
            deployId = deployId,
        )

    /** Forwards to [NativeScp.broadcastPublishAssets] on [inner]. */
    suspend fun broadcastPublishAssets(
        handle: ContextHandle,
        identity: Identity,
        assets: List<AssetEntry>,
        deployId: String?,
    ): BatchPublishResult =
        inner.broadcastPublishAssets(
            handle = handle,
            identity = identity,
            assets = assets,
            deployId = deployId,
        )

    /**
     * Forwards to [NativeScp.broadcastSubscribe] on [inner].
     *
     * For a GATED broadcast context, [messagesReadUcanJwt] must carry the
     * `messages:read` UCAN JWT issued to [subscriberDid] by the context
     * admin/creator (spec §5.14.4). It is unused for an OPEN context.
     */
    suspend fun broadcastSubscribe(
        handle: ContextHandle,
        subscriberDid: String,
        messagesReadUcanJwt: String? = null,
    ) = inner.broadcastSubscribe(
        handle = handle,
        subscriberDid = subscriberDid,
        messagesReadUcanJwt = messagesReadUcanJwt,
    )

    /** Forwards to [NativeScp.broadcastSubscriberCount] on [inner]. */
    suspend fun broadcastSubscriberCount(handle: ContextHandle): ULong? =
        inner.broadcastSubscriberCount(
            handle = handle,
        )

    /** Forwards to [NativeScp.broadcastUnblockSubscriber] on [inner]. */
    suspend fun broadcastUnblockSubscriber(
        handle: ContextHandle,
        subscriberDid: String,
        unblockerDid: String,
    ) = inner.broadcastUnblockSubscriber(
        handle = handle,
        subscriberDid = subscriberDid,
        unblockerDid = unblockerDid,
    )

    /** Forwards to [NativeScp.broadcastUnsubscribe] on [inner]. */
    suspend fun broadcastUnsubscribe(
        handle: ContextHandle,
        subscriberDid: String,
        rotateKeys: Boolean,
    ) = inner.broadcastUnsubscribe(
        handle = handle,
        subscriberDid = subscriberDid,
        rotateKeys = rotateKeys,
    )

    /** Forwards to [NativeScp.configureLocalTransport] on [inner]. */
    fun configureLocalTransport(localDid: String) = inner.configureLocalTransport(localDid = localDid)

    /** Forwards to [NativeScp.configureRelayTransport] on [inner]. */
    suspend fun configureRelayTransport(
        relayUrl: String,
        localDid: String,
    ) = inner.configureRelayTransport(
        relayUrl = relayUrl,
        localDid = localDid,
    )

    /** Forwards to [NativeScp.contextClose] on [inner]. */
    suspend fun contextClose(
        handle: ContextHandle,
        identity: Identity,
    ) = inner.contextClose(
        handle = handle,
        identity = identity,
    )

    /** Forwards to [NativeScp.contextCreate] on [inner]. */
    suspend fun contextCreate(
        identity: Identity,
        params: ContextParams,
    ): ContextHandle =
        inner.contextCreate(
            identity = identity,
            params = params,
        )

    /**
     * Creates a context from typed parameters: the SDK encodes
     * [TypedContextParams.consequenceRules] and
     * [TypedContextParams.capabilityRequirements] to the bridge's JSON, passes
     * [TypedContextParams.allowAutomaticAccessRevocation] as written, and
     * forwards to [NativeScp.contextCreate] on [inner].
     *
     * @throws uniffi.scp.ScpException.Validation with the requirement's code
     *   ([NON_CANONICAL_IDENTIFIER_CODE], [TOO_MANY_CAPABILITY_REQUIREMENTS_CODE],
     *   [INVALID_REQUIREMENT_CODE]) for a requirement list that breaks a spec 07
     *   §7.3.4.4 rule; otherwise fails as the [ContextParams] overload does.
     */
    suspend fun contextCreate(
        identity: Identity,
        params: TypedContextParams,
    ): ContextHandle = contextCreate(identity = identity, params = params.toContextParams())

    /** Forwards to [NativeScp.contextDrainEvents] on [inner]. */
    suspend fun contextDrainEvents(handle: ContextHandle): List<String> = inner.contextDrainEvents(handle = handle)

    /** Forwards to [NativeScp.contextExport] on [inner]. */
    suspend fun contextExport(handle: ContextHandle): ByteArray = inner.contextExport(handle = handle)

    /** Forwards to [NativeScp.contextHandleTtlExpiry] on [inner]. */
    suspend fun contextHandleTtlExpiry(handle: ContextHandle) = inner.contextHandleTtlExpiry(handle = handle)

    /**
     * Forwards to [NativeScp.contextImport] on [inner].
     *
     * [importerIdentity] supplies the §9.10.4 per-context pseudonym derivation
     * material so the importing member routes under its OWN routing ID rather
     * than inheriting the exporter's local-instance pseudonym.
     */
    suspend fun contextImport(
        data: ByteArray,
        importerIdentity: Identity,
    ): String = inner.contextImport(data = data, importerIdentity = importerIdentity)

    /** Forwards to [NativeScp.contextIsMember] on [inner]. */
    suspend fun contextIsMember(
        handle: ContextHandle,
        did: String,
    ): Boolean =
        inner.contextIsMember(
            handle = handle,
            did = did,
        )

    /** Forwards to [NativeScp.contextJoin] on [inner]. */
    suspend fun contextJoin(
        handle: ContextHandle,
        identity: Identity,
        spendingUcanJwt: String?,
    ) = inner.contextJoin(
        handle = handle,
        identity = identity,
        spendingUcanJwt = spendingUcanJwt,
    )

    /**
     * Joins an existing SCP context by processing a received MLS Welcome,
     * standing the local (joiner) identity up as a send-capable participant.
     *
     * Completes the reserve -> Welcome -> join handshake begun by
     * [reserveKeyPackage]: given the Welcome the context creator minted for a
     * previously-reserved `KeyPackage`, this installs the joined MLS group,
     * derives the joiner's routing pseudonym (spec §9.10.4), persists the
     * initial keyed snapshot fail-closed, registers a context handle, and
     * records the joined context in the known-contexts discovery registry.
     * Without it a Welcome-joined node can DECRYPT but cannot SEND (no
     * handle-backed context).
     *
     * Local-identity custody of the JOINER ([identity]) is enforced exactly as
     * [contextCreate] enforces it for the creator: the joiner's routing
     * pseudonym is DERIVED from its locally-custodied identity (never
     * caller-supplied), so a non-custodied joiner (for example a DID-only
     * handle from [identityLoad]) hard-fails with `SCP-IDENT-1054` at the
     * derivation seam BEFORE the single-use `KeyPackage` is consumed.
     *
     * See [reserveKeyPackage] for the full reserve -> Welcome -> join example.
     *
     * The joiner supplies NO loose params or Welcome bytes (FFI-02 Option A):
     * the authoritative context id, creator DID, and the encrypted genesis
     * params + MLS Welcome all travel INSIDE the creator-signed, HPKE-sealed
     * [SealedInvitation] bundle ([SealedInvitation.enc] / [ciphertext]). The
     * runtime opens the bundle, verifies the creator signature, and derives all
     * authority from it — the bundle's `contextId` / `creatorDid` are untrusted
     * binding hints only. Build the [SealedInvitation] from the named fields the
     * inviter delivered (the `(enc, ciphertext)` produced by
     * [inviteMember]).
     *
     * @param identity The LOCAL (joiner) identity. Its custody derives the
     *   routing pseudonym AND opens the sealed bundle (split custody); passed
     *   separately from [SealedInvitation.creatorDid] so the two cannot be
     *   transposed.
     * @param sealed The creator-signed, HPKE-sealed [SealedInvitation] bundle
     *   produced by [inviteMember] on the creator side.
     * @param reservationId The opaque reservation id returned by
     *   [reserveKeyPackage] for the `KeyPackage` this Welcome addresses.
     *
     * Forwards to [NativeScp.contextJoinFromWelcome] on [inner].
     */
    suspend fun contextJoinFromWelcome(
        identity: Identity,
        sealed: SealedInvitation,
        reservationId: String,
    ): ContextHandle =
        inner.contextJoinFromWelcome(
            identity = identity,
            sealed = sealed,
            reservationId = reservationId,
        )

    /** Forwards to [NativeScp.contextLeave] on [inner]. */
    suspend fun contextLeave(
        handle: ContextHandle,
        identity: Identity,
    ) = inner.contextLeave(
        handle = handle,
        identity = identity,
    )

    /** Forwards to [NativeScp.contextMemberCount] on [inner]. */
    suspend fun contextMemberCount(handle: ContextHandle): ULong? = inner.contextMemberCount(handle = handle)

    /** Forwards to [NativeScp.contextMemberDids] on [inner]. */
    suspend fun contextMemberDids(handle: ContextHandle): List<String> = inner.contextMemberDids(handle = handle)

    /**
     * Forwards to [NativeScp.contextNodeList] on [inner] and decodes its JSON
     * text: the genesis member `node_list` the context committed (spec 05
     * §5.12.3.5), the governance state's `node_list` in force (§5.13.3), and
     * `params_hash`.
     *
     * Throws a `ContextError` when this instance does not serve the context.
     */
    suspend fun contextNodeList(handle: ContextHandle): ContextNodeLists =
        ContextNodeLists.fromBridge(inner.contextNodeList(handle = handle))

    /** Forwards to [NativeScp.contextMemberRole] on [inner]. */
    suspend fun contextMemberRole(
        handle: ContextHandle,
        did: String,
    ): String? =
        inner.contextMemberRole(
            handle = handle,
            did = did,
        )

    /**
     * Forwards to [NativeScp.contextSend] on [inner].
     *
     * Throws a `ContextError` with code `SCP-CTX-2095` when this is a
     * multi-member encrypted context and no peer has announced its routing ID
     * yet (§9.10.4): the send fails closed and is rolled back (no charge, no
     * event); retry once peers' pseudonym-announcement messages have arrived.
     * A lone-member send is a no-op; broadcast contexts are unaffected.
     */
    suspend fun contextSend(
        handle: ContextHandle,
        identity: Identity,
        payload: ByteArray,
        spendingUcanJwt: String?,
    ) = inner.contextSend(
        handle = handle,
        identity = identity,
        payload = payload,
        spendingUcanJwt = spendingUcanJwt,
    )

    /**
     * Reconnects [identity]'s contexts after an offline period, running the
     * ADR-029 six-phase reconnection protocol for each of [contextIds] flagged
     * `needsReconnect` (§23.11).
     *
     * The driver lives at the FFI relay-client layer (ADR-029
     * reconnection-driver addendum): it pulls relay-buffered messages via the
     * `TransportManager` and reaches actor-owned reconnection state through the
     * `Supervisor`. On success each context's `needsReconnect` flag is cleared.
     * Each context's offline tier is classified from the `last_relay_contact`
     * the instance stores for it. A context whose value is absent or cannot be
     * read is reported `failed` with a null `tier` and its own `failureCode`
     * (`SCP-TRANS-5102` absent, `SCP-TRANS-5103` unreadable) and keeps
     * `needsReconnect` set; the other contexts reconnect.
     * Forwards to [NativeScp.contextReconnect] on [inner].
     *
     * Catch-up integrity (§9.9.3, §23.7): equivocation where a peer reports the
     * **same** event count with a **different** Merkle root IS detected and
     * surfaced (`ReconnectReport.contexts[].equivocationsDetected`). However,
     * reconnection catch-up does NOT yet verify suffix integrity — the Merkle
     * consistency proof confirming that fetched events genuinely extend this
     * member's own history is specified separately. An equivocating relay that
     * keeps a member perpetually *behind* (never reaching equal count) is
     * therefore not yet detected on the catch-up path.
     */
    suspend fun reconnect(
        identity: Identity,
        contextIds: List<String>,
    ): ReconnectReport =
        inner.contextReconnect(
            identity = identity,
            contextIds = contextIds,
        )

    /**
     * Reserves a single-use MLS `KeyPackage` under [identity] — the first step
     * of the reserve -> Welcome -> join handshake for spawning into a context
     * from a creator-minted Welcome (ADR-049 Phase 2J).
     *
     * Only the PUBLIC `KeyPackage` bytes cross the FFI boundary
     * ([ReservedKeyPackage.keyPackagePublic]); the private signer state never
     * leaves the node. Hand `keyPackagePublic` to the context creator out of
     * band — the creator adds it to the MLS group and returns a Welcome — then
     * pass [ReservedKeyPackage.reservationId] back to [contextJoinFromWelcome]
     * so the fused consume matches this reservation. The `reservationId` is a
     * lookup key, not a capability: a bogus id simply fails the consume match.
     *
     * Local-identity custody is enforced (the same trust model as
     * [contextCreate]): [identity] MUST be a locally-custodied identity that
     * holds retained key material. A DID-only handle from [identityLoad] is
     * rejected with `SCP-IDENT-1054`.
     *
     * ```kotlin
     * // Step 1 (joiner): reserve a single-use KeyPackage under the joiner's
     * // own locally-custodied identity.
     * val joiner = scp.identityCreate(custody = CustodyType.ENCRYPTED_FILE)
     * val reservation = scp.reserveKeyPackage(joiner)
     *
     * // Hand reservation.keyPackagePublic to the creator out of band. The
     * // creator calls inviteMember(...), then destructures the sealed outcome
     * // to recover the SealedInvitation and hands it back:
     * val bundle = when (outcome) {
     *     is InviteMemberOutcome.Sealed -> outcome.bundle
     * }
     *
     * // Step 2 (joiner): open the sealed bundle and stand up as a send-capable
     * // participant under the joiner's own derived routing pseudonym.
     * val ctx = scp.contextJoinFromWelcome(
     *     identity = joiner,
     *     sealed = bundle,
     *     reservationId = reservation.reservationId,
     * )
     * ```
     *
     * Forwards to [NativeScp.reserveKeyPackage] on [inner].
     */
    suspend fun reserveKeyPackage(identity: Identity): ReservedKeyPackage = inner.reserveKeyPackage(identity = identity)

    /**
     * Invites a member to an existing context, producing a sealed, signed
     * invitation bundle (ADR-049 Phase 2J; FFI-02 Option A).
     *
     * The creator (or admin) seals the context's genesis params + Welcome for
     * the invitee under RFC 9180 HPKE, binding them to the invitee's
     * `KeyPackage`. Only a `SingleAdmin` context is supported today: the invite
     * is unilateral and returns [InviteMemberOutcome.Sealed] whose
     * [InviteMemberOutcome.Sealed.bundle] is the sealed [SealedInvitation] —
     * pass it straight to [contextJoinFromWelcome] (no re-assembly). A
     * voting-governed context THROWS (governed-context invitations are not yet
     * implemented) rather than returning an outcome.
     *
     * The invite routes through the actor's capability-checked governance gate,
     * which requires the inviter to hold the `governance:propose` capability
     * (that is the ONLY capability the invite gate enforces). The creator of a
     * `SingleAdmin` context holds the admin role, which grants every capability
     * in the context's ceiling, so the creator can invite only when that
     * ceiling includes `governance:propose`. The inviter's `#active` signing key
     * is resolved from its retained local custody (never crossing the FFI as raw
     * bytes) and wiped immediately after the invite is produced.
     *
     * @param identity The LOCAL inviting identity (creator / admin). Must be
     *   locally custodied; the invite is signed under its `#active` key. The
     *   inviter DID is taken from this handle, never a caller-supplied string,
     *   so it cannot be transposed with [inviteeDid].
     * @param contextId The context to invite into.
     * @param inviteeDid The DID being invited.
     * @param inviteeKeyPackage The invitee's TLS-serialized MLS `KeyPackage`
     *   (its [ReservedKeyPackage.keyPackagePublic] from [reserveKeyPackage]).
     *
     * The bundle carries the context's stored relay set (§5.12.3.1
     * `relay_urls`), which the runtime reads; the caller supplies none.
     *
     * Forwards to [NativeScp.inviteMember] on [inner].
     */
    suspend fun inviteMember(
        identity: Identity,
        contextId: String,
        inviteeDid: String,
        inviteeKeyPackage: ByteArray,
    ): InviteMemberOutcome =
        inner.inviteMember(
            identity = identity,
            contextId = contextId,
            inviteeDid = inviteeDid,
            inviteeKeyPackage = inviteeKeyPackage,
        )

    /**
     * Forwards to [NativeScp.contextSubscribe] on [inner].
     *
     * On an active context it throws [uniffi.scp.ScpException.Context] with code
     * `SCP-CTX-2147`, because the bridge has no path that delivers messages yet.
     * The listener is never called.
     */
    suspend fun contextSubscribe(
        handle: ContextHandle,
        listener: MessageListener,
    ) = inner.contextSubscribe(
        handle = handle,
        listener = listener,
    )

    /** Forwards to [NativeScp.createGovernanceCheckpoint] on [inner]. */
    @Suppress("LongParameterList")
    suspend fun createGovernanceCheckpoint(
        handle: ContextHandle,
        checkpointSeq: ULong,
        merkleRootHex: String,
        eventCount: ULong,
        lastEventHashHex: String,
        stateSnapshotHashHex: String,
        creatorDid: String,
        creatorSignatureHex: String,
    ): String =
        inner.createGovernanceCheckpoint(
            handle = handle,
            checkpointSeq = checkpointSeq,
            merkleRootHex = merkleRootHex,
            eventCount = eventCount,
            lastEventHashHex = lastEventHashHex,
            stateSnapshotHashHex = stateSnapshotHashHex,
            creatorDid = creatorDid,
            creatorSignatureHex = creatorSignatureHex,
        )

    /** Forwards to [NativeScp.economyAntispamEscalatedCost] on [inner]. */
    @Suppress("LongParameterList")
    fun economyAntispamEscalatedCost(
        contextId: String,
        senderDid: String,
        now: ULong,
        baseCost: ULong,
        thresholdsJson: String,
        floor: ULong?,
        cap: ULong?,
    ): ULong =
        inner.economyAntispamEscalatedCost(
            contextId = contextId,
            senderDid = senderDid,
            now = now,
            baseCost = baseCost,
            thresholdsJson = thresholdsJson,
            floor = floor,
            cap = cap,
        )

    /** Forwards to [NativeScp.economyAntispamRecord] on [inner]. */
    fun economyAntispamRecord(
        contextId: String,
        senderDid: String,
        timestamp: ULong,
    ) = inner.economyAntispamRecord(
        contextId = contextId,
        senderDid = senderDid,
        timestamp = timestamp,
    )

    /** Forwards to [NativeScp.economyAntispamVelocity] on [inner]. */
    fun economyAntispamVelocity(
        contextId: String,
        senderDid: String,
        now: ULong,
    ): ULong =
        inner.economyAntispamVelocity(
            contextId = contextId,
            senderDid = senderDid,
            now = now,
        )

    /** Forwards to [NativeScp.economyBudgetGrant] on [inner]. */
    fun economyBudgetGrant(
        contextId: String,
        did: String,
        amount: ULong,
    ) = inner.economyBudgetGrant(
        contextId = contextId,
        did = did,
        amount = amount,
    )

    /** Forwards to [NativeScp.economyBudgetRecordSpend] on [inner]. */
    fun economyBudgetRecordSpend(
        contextId: String,
        did: String,
        amount: ULong,
    ) = inner.economyBudgetRecordSpend(
        contextId = contextId,
        did = did,
        amount = amount,
    )

    /** Forwards to [NativeScp.economyBudgetRemaining] on [inner]. */
    fun economyBudgetRemaining(
        contextId: String,
        did: String,
    ): ULong =
        inner.economyBudgetRemaining(
            contextId = contextId,
            did = did,
        )

    /**
     * Forwards to [NativeScp.economyVerifyPaymentReceipts] on [inner].
     *
     * Verifies a batch of payment receipts against the configured payment
     * adapter. Maximum 10,000 receipts per call. Returns a JSON object
     * `{"all_valid": <bool>, "results": [...]}`; `all_valid` is vacuously
     * `true` for an empty batch. Each entry's `ok` means the adapter
     * *responded* — NOT that the payment is valid; scan `valid`/`all_valid`
     * for payment validity.
     */
    suspend fun economyVerifyPaymentReceipts(receiptsJson: String): String {
        return inner.economyVerifyPaymentReceipts(receiptsJson = receiptsJson)
    }

    /**
     * Forwards to [NativeScp.evaluateInvitation] on [inner].
     *
     * The `known_did` allowlist (the sole auto-accept trigger, §5.12.2) travels
     * inside [policyJson] -- the policy's `TrustRequirement` `KnownDid` variant.
     * There is no separate trusted-DID parameter.
     */
    fun evaluateInvitation(
        paramsJson: String,
        inviterDid: String,
        identityDid: String,
        policyJson: String?,
        spendingJson: String?,
    ): String =
        inner.evaluateInvitation(
            paramsJson = paramsJson,
            inviterDid = inviterDid,
            identityDid = identityDid,
            policyJson = policyJson,
            spendingJson = spendingJson,
        )

    /** Forwards to [NativeScp.eventLogCheckpoint] on [inner]. */
    suspend fun eventLogCheckpoint(
        handle: ContextHandle,
        identity: Identity,
        epoch: ULong,
    ): Checkpoint =
        inner.eventLogCheckpoint(
            handle = handle,
            identity = identity,
            epoch = epoch,
        )

    /**
     * Forwards to [NativeScp.eventLogCheckpointByDid] on [inner].
     *
     * Signs with [identity]'s key material and records [did] as the
     * checkpoint sender. The UniFFI bridge has no DID-keyed identity
     * registry, so [identity] supplies the key material while [did] names
     * the member the checkpoint is attributed to (ADR-048 §7 per-SDK idiom).
     */
    suspend fun eventLogCheckpointByDid(
        handle: ContextHandle,
        identity: Identity,
        did: String,
        epoch: ULong,
    ): Checkpoint =
        inner.eventLogCheckpointByDid(
            handle = handle,
            identity = identity,
            did = did,
            epoch = epoch,
        )

    /** Forwards to [NativeScp.eventLogQuery] on [inner]. */
    suspend fun eventLogQuery(
        handle: ContextHandle,
        filterJson: String?,
    ): List<Event> =
        inner.eventLogQuery(
            handle = handle,
            filterJson = filterJson,
        )

    /** Forwards to [NativeScp.eventLogVerify] on [inner]. */
    suspend fun eventLogVerify(
        handle: ContextHandle,
        claimJson: String,
    ): Proof =
        inner.eventLogVerify(
            handle = handle,
            claimJson = claimJson,
        )

    /** Forwards to [NativeScp.finalizeClose] on [inner]. */
    suspend fun finalizeClose(handle: ContextHandle) = inner.finalizeClose(handle = handle)

    /** Forwards to [NativeScp.getEconomicPolicy] on [inner]. */
    fun getEconomicPolicy(handle: ContextHandle): String? = inner.getEconomicPolicy(handle = handle)

    /**
     * Forwards to [NativeScp.governanceApprove] on [inner].
     *
     * Returns the bridge's JSON after [checkProposalResponse] checks every
     * name in it.
     *
     * @throws ScpException.Context with code `SCP-GOV-11040` when the response
     *   names a status, reason, or outcome this SDK version does not name.
     */
    suspend fun governanceApprove(
        handle: ContextHandle,
        voterDid: String,
        proposalIdHex: String,
    ): String =
        checkProposalResponse(
            inner.governanceApprove(
                handle = handle,
                voterDid = voterDid,
                proposalIdHex = proposalIdHex,
            ),
        )

    /**
     * Forwards to [NativeScp.governanceExecute] on [inner].
     *
     * Executes a previously-approved governance proposal BY ID. The runtime
     * resolves the authoritative proposal from the context actor's own
     * quorum-validated governance engine; the caller supplies no proposal,
     * action, status, or identity. The executor and consequence subject are
     * resolved from the tracked proposal's proposer.
     *
     * @return The outcome naming which action ran.
     * @throws ScpException.Context with code `SCP-GOV-11040` when the bridge
     *   reports an outcome this SDK version does not name.
     */
    suspend fun governanceExecute(
        handle: ContextHandle,
        proposalIdHex: String,
    ): GovernanceActionResult =
        GovernanceActionResult.fromBridge(
            inner.governanceExecute(
                handle = handle,
                proposalIdHex = proposalIdHex,
            ),
        )

    /** Forwards to [NativeScp.governanceGetProposal] on [inner]. */
    suspend fun governanceGetProposal(
        handle: ContextHandle,
        proposalIdHex: String,
    ): String =
        inner.governanceGetProposal(
            handle = handle,
            proposalIdHex = proposalIdHex,
        )

    /** Forwards to [NativeScp.governanceListProposals] on [inner]. */
    suspend fun governanceListProposals(handle: ContextHandle): String = inner.governanceListProposals(handle = handle)

    /**
     * Forwards to [NativeScp.governancePropose] on [inner].
     *
     * [actionJson] is the JSON of a governance action other than a child
     * context's creation: a child is proposed only through
     * [governanceProposeChild] or, by another parent,
     * [governanceCoProposeChild], and the bridge refuses a top-level
     * `CreateChildContext`, in any form, with [ScpException.Validation] code
     * `SCP-CTX-2040`.
     *
     * Returns the bridge's JSON after [checkProposalResponse] checks every
     * name in it.
     *
     * @throws ScpException.Context with code `SCP-GOV-11040` when the response
     *   names a status, reason, or outcome this SDK version does not name.
     */
    suspend fun governancePropose(
        handle: ContextHandle,
        proposerDid: String,
        actionJson: String,
    ): String =
        checkProposalResponse(
            inner.governancePropose(
                handle = handle,
                proposerDid = proposerDid,
                actionJson = actionJson,
            ),
        )

    /**
     * Forwards to [NativeScp.governanceProposeChild] on [inner]: proposes
     * creating the child context [proposal] describes (spec 05 §5.13.3), with
     * [handle]'s context one of its parents.
     *
     * [proposal] is the bridge's own [ChildContextProposal] record, whose
     * `params` the bridge lowers with the function that lowers
     * [contextCreate]'s. The core builds the child's `child_params` from it,
     * drawing the child's `context_metadata_key` itself, and derives the
     * action's `match_hash` (§5.9.1 item 7). Hand the response's
     * [ChildProposalResponse.childParams] to each other parent's proposer,
     * which passes it to [governanceCoProposeChild].
     *
     * @return The response's `proposalId`, `childParams` and `matchHash`.
     *   `childParams` holds the child's `context_metadata_key` and prints
     *   redacted.
     * @throws ScpException.Validation with `SCP-CTX-2040` when an identifier is
     *   not in its text form, `SCP-CTX-2048` when the child's operators,
     *   threshold or leaf operator fail §5.9.1 check 3, and the code
     *   [contextCreate] gives a refused `params`.
     * @throws ScpException.Context with `SCP-CTX-2047` when the child's parents
     *   omit this context, `SCP-CTX-2029` when the child's ceiling holds a
     *   capability this context's ceiling does not cover, and `SCP-GOV-11040`
     *   for a response this SDK version cannot read.
     */
    suspend fun governanceProposeChild(
        handle: ContextHandle,
        proposerDid: String,
        proposal: ChildContextProposal,
    ): ChildProposalResponse =
        checkChildProposalResponse(
            inner.governanceProposeChild(
                handle = handle,
                proposerDid = proposerDid,
                proposal = proposal,
            ),
        )

    /**
     * Forwards to [NativeScp.governanceCoProposeChild] on [inner]: proposes
     * creating the child whose `child_params` another parent's proposer handed
     * over (spec 05 §5.13.3 step 1), with [handle]'s context one more of its
     * parents.
     *
     * @param childParams The [ChildProposalResponse.childParams] of the other
     *   parent's [governanceProposeChild] response, or [ChildParams.fromHex] of
     *   the hexadecimal that parent's proposer sent. It holds the child's
     *   `context_metadata_key`.
     * @return The response's `proposalId`, `childParams` and `matchHash`; the
     *   `matchHash` equals the first proposer's.
     * @throws ScpException.Validation with `SCP-CTX-2048` when the bytes fail
     *   §5.9.1 check 3.
     * @throws ScpException.Context with `SCP-CTX-2047` when the child's parents
     *   omit this context, `SCP-CTX-2029` when the child's ceiling holds a
     *   capability this context's ceiling does not cover, and `SCP-GOV-11040`
     *   for a response this SDK version cannot read.
     */
    suspend fun governanceCoProposeChild(
        handle: ContextHandle,
        proposerDid: String,
        childParams: ChildParams,
    ): ChildProposalResponse =
        checkChildProposalResponse(
            inner.governanceCoProposeChild(
                handle = handle,
                proposerDid = proposerDid,
                childParamsHex = childParams.toHex(),
            ),
        )

    /**
     * Forwards to [NativeScp.governanceReject] on [inner].
     *
     * Returns the bridge's JSON after [checkProposalResponse] checks every
     * name in it.
     *
     * @throws ScpException.Context with code `SCP-GOV-11040` when the response
     *   names a status, reason, or outcome this SDK version does not name.
     */
    suspend fun governanceReject(
        handle: ContextHandle,
        voterDid: String,
        proposalIdHex: String,
    ): String =
        checkProposalResponse(
            inner.governanceReject(
                handle = handle,
                voterDid = voterDid,
                proposalIdHex = proposalIdHex,
            ),
        )

    /**
     * Forwards to [NativeScp.governanceWithdraw] on [inner].
     *
     * Returns the bridge's JSON after [checkProposalResponse] checks every
     * name in it.
     *
     * @throws ScpException.Context with code `SCP-GOV-11040` when the response
     *   names a status, reason, or outcome this SDK version does not name.
     */
    suspend fun governanceWithdraw(
        handle: ContextHandle,
        voterDid: String,
        proposalIdHex: String,
    ): String =
        checkProposalResponse(
            inner.governanceWithdraw(
                handle = handle,
                voterDid = voterDid,
                proposalIdHex = proposalIdHex,
            ),
        )

    /** Forwards to [NativeScp.handleDeregister] on [inner]. */
    fun handleDeregister(
        discoveryContextId: String,
        handle: String,
        did: String,
    ): String =
        inner.handleDeregister(
            discoveryContextId = discoveryContextId,
            handle = handle,
            did = did,
        )

    /** Forwards to [NativeScp.handleLookup] on [inner]. */
    fun handleLookup(
        discoveryContextId: String,
        handle: String,
        typeFilter: String?,
    ): String =
        inner.handleLookup(
            discoveryContextId = discoveryContextId,
            handle = handle,
            typeFilter = typeFilter,
        )

    /** Forwards to [NativeScp.handleRegister] on [inner]. */
    @Suppress("LongParameterList")
    fun handleRegister(
        discoveryContextId: String,
        handle: String,
        targetJson: String,
        registrantDid: String,
        description: String?,
        tags: List<String>?,
    ): String =
        inner.handleRegister(
            discoveryContextId = discoveryContextId,
            handle = handle,
            targetJson = targetJson,
            registrantDid = registrantDid,
            description = description,
            tags = tags,
        )

    /**
     * Adds an `#agent` signing key to [identity] (ADR-039).
     *
     * UniFFI exports `add_agent_key` as a method on the `Identity` object
     * rather than on `Scp` (`crates/scp-ffi/uniffi/src/bridge.rs`, `pub async
     * fn add_agent_key(self: Arc<Self>)`), so this forwarder calls
     * [uniffi.scp.Identity.addAgentKey] on [identity] instead of routing
     * through [inner]. ADR-048 §7 states that the Kotlin SDK surfaces a helper
     * as a method on `SCP` whatever the underlying export's shape is, so the
     * operation belongs here; [identityResolve] sits here on the same rule
     * while calling a UniFFI free function. The operation rewrites
     * [identity]'s own retained custody and DID document and takes no
     * instance argument, so no handle-affinity check applies to it.
     *
     * The method name matches the Python SDK's `SCP.identity_add_agent_key`
     * and the TypeScript SDK's `SCP.identityAddAgentKey`, and it matches the
     * `Identity/add_agent_key` row of
     * `.docs/standards/sdk-capability-matrix.json`.
     *
     * @param identity Identity handle from [identityCreate] or [identityLoad].
     * @return A new identity handle carrying the agent key.
     * @throws uniffi.scp.ScpException.Identity if [identity] already has an
     *   agent key, retains no key custody, or the DHT publish fails.
     */
    suspend fun identityAddAgentKey(identity: Identity): Identity = identity.addAgentKey()

    /** Forwards to [NativeScp.identityAttestDevice] on [inner]. */
    suspend fun identityAttestDevice(identity: Identity): String = inner.identityAttestDevice(identity = identity)

    /**
     * Forwards to [NativeScp.identityCreate] on [inner], sending
     * [CustodyType.rawValue].
     *
     * [custody] is required and typed: the caller names the key store, and
     * the compiler rejects a string outside the custody request vocabulary
     * (spec section 3.2.2). [CustodyType.OS_KEYSTORE] throws `SCP-IDENT-1003`,
     * because only a `KeyCustodyProvider` reaches the host key store; pass one
     * to [identityCreateWithCustody].
     *
     * The method sends no ADR-046 testing seed: spec section 3.2.2 answers a
     * seed with `SCP-VALID-7009` for every [CustodyType] entry, because only the
     * test-harness `in_memory` string, which this type does not carry, takes one.
     */
    suspend fun identityCreate(custody: CustodyType): Identity {
        return inner.identityCreate(custody = custody.rawValue, testingSeed = null)
    }

    /** Forwards to [NativeScp.identityCreateLinkAttestation] on [inner]. */
    @Suppress("LongParameterList")
    suspend fun identityCreateLinkAttestation(
        identity: Identity,
        platform: String,
        handle: String,
        proof: String,
        verificationMethod: String,
        platformId: String?,
    ): String =
        inner.identityCreateLinkAttestation(
            identity = identity,
            platform = platform,
            handle = handle,
            proof = proof,
            verificationMethod = verificationMethod,
            platformId = platformId,
        )

    /**
     * Forwards to [NativeScp.identityCreateWithAgentKey] on [inner], sending
     * [CustodyType.rawValue].
     *
     * [custody] is required and typed: the caller names the key store, and
     * the compiler rejects a string outside the custody request vocabulary
     * (spec section 3.2.2). [CustodyType.OS_KEYSTORE] throws `SCP-IDENT-1003`,
     * because only a `KeyCustodyProvider` reaches the host key store.
     */
    suspend fun identityCreateWithAgentKey(custody: CustodyType): Identity =
        inner.identityCreateWithAgentKey(
            custody = custody.rawValue,
        )

    /**
     * Forwards to [NativeScp.identityCreateWithCustody] on [inner]: the
     * `os_keystore` custody request (spec section 3.2.2). The identity it
     * returns reports `"os_keystore"` from `custodyType()`.
     */
    suspend fun identityCreateWithCustody(provider: KeyCustodyProvider): Identity =
        inner.identityCreateWithCustody(
            provider = provider,
        )

    /** Forwards to [NativeScp.identityExecuteCustodyMigration] on [inner]. */
    fun identityExecuteCustodyMigration(
        did: String,
        target: String,
        contextIds: List<String>,
    ): String =
        inner.identityExecuteCustodyMigration(
            did = did,
            target = target,
            contextIds = contextIds,
        )

    /** Forwards to [NativeScp.identityExecuteRecovery] on [inner]. */
    fun identityExecuteRecovery(
        did: String,
        tier: String,
        contextIds: List<String>,
    ): String =
        inner.identityExecuteRecovery(
            did = did,
            tier = tier,
            contextIds = contextIds,
        )

    /** Forwards to [NativeScp.identityLinkAttestations] on [inner]. */
    fun identityLinkAttestations(did: String): String = inner.identityLinkAttestations(did = did)

    /**
     * Forwards to [NativeScp.identityLoad] on [inner].
     *
     * An identity created with [identityCreateWithCustody] loads only
     * through [identityLoadWithCustody], which takes its provider: this
     * throws `SCP-IDENT-1003` for one (spec section 17.3).
     */
    suspend fun identityLoad(did: String): Identity = inner.identityLoad(did = did)

    /**
     * Forwards to [NativeScp.identityLoadWithCustody] on [inner]: loads an
     * identity created with [identityCreateWithCustody] on this instance's
     * storage, in this process or an earlier one, with the same [provider]
     * (spec section 17.3). The identity's keys, including keys its custody
     * minted earlier, sign through [provider].
     *
     * Throws `SCP-STORAGE-8000` when this instance's storage does not
     * persist; `SCP-IDENT-1002` when the storage holds no entry for [did];
     * `SCP-IDENT-1009` when the entry does not decode or names another DID;
     * `SCP-IDENT-1008` while this instance already holds the identity
     * loaded, or when [provider]'s identity key does not derive [did].
     */
    suspend fun identityLoadWithCustody(
        did: String,
        provider: KeyCustodyProvider,
    ): Identity =
        inner.identityLoadWithCustody(
            did = did,
            provider = provider,
        )

    /** Forwards to [NativeScp.identityMigrate] on [inner]. */
    suspend fun identityMigrate(identity: Identity): Identity = inner.identityMigrate(identity = identity)

    /**
     * Removes the `#agent` signing key from [identity] (ADR-039).
     *
     * UniFFI exports `remove_agent_key` as a method on the `Identity` object
     * rather than on `Scp`, so this forwarder calls
     * [uniffi.scp.Identity.removeAgentKey] on [identity] instead of routing
     * through [inner]. See [identityAddAgentKey] for why the operation carries
     * no instance argument.
     *
     * @param identity Identity handle from [identityCreate] or [identityLoad].
     * @return A new identity handle without an agent key.
     * @throws uniffi.scp.ScpException.Identity if [identity] has no agent key,
     *   retains no key custody, or the DHT publish fails.
     */
    suspend fun identityRemoveAgentKey(identity: Identity): Identity = identity.removeAgentKey()

    /** Forwards to [NativeScp.identityRemoveLinkAttestation] on [inner]. */
    fun identityRemoveLinkAttestation(
        did: String,
        attestationId: String,
    ): Boolean =
        inner.identityRemoveLinkAttestation(
            did = did,
            attestationId = attestationId,
        )

    /**
     * Forwards to [NativeScp.identityRemove] on [inner].
     *
     * Removes the DID from this instance's SCP-side identity registry.
     * Idempotent — succeeds silently when the DID is not present.
     */
    fun identityRemove(did: String) = inner.identityRemove(did = did)

    /**
     * Forwards to [NativeScp.identityRemoveIfPresent] on [inner].
     *
     * Returns `true` if the identity was found and removed, `false` if the
     * DID was not in the registry.
     */
    fun identityRemoveIfPresent(did: String): Boolean = inner.identityRemoveIfPresent(did = did)

    /**
     * Routes through the UniFFI-generated free function
     * [uniffi.scp.identityResolve]. ADR-048 §1 + §7 Kotlin bullet.
     */
    suspend fun identityResolve(did: String): DidDocument = uniffi.scp.identityResolve(did = did)

    /**
     * Rotates the `#agent` signing key on [identity] (ADR-039).
     *
     * UniFFI exports `rotate_agent_key` as a method on the `Identity` object
     * rather than on `Scp`, so this forwarder calls
     * [uniffi.scp.Identity.rotateAgentKey] on [identity] instead of routing
     * through [inner]. See [identityAddAgentKey] for why the operation carries
     * no instance argument.
     *
     * @param identity Identity handle from [identityCreate] or [identityLoad].
     * @return A new identity handle carrying the replacement agent key.
     * @throws uniffi.scp.ScpException.Identity if [identity] has no agent key
     *   to rotate, retains no key custody, or the DHT publish fails.
     */
    suspend fun identityRotateAgentKey(identity: Identity): Identity = identity.rotateAgentKey()

    /**
     * Routes through the UniFFI-generated free function
     * [uniffi.scp.identityVerifyDeviceAttestation]. ADR-048 §1 + §7
     * Kotlin bullet.
     */
    suspend fun identityVerifyDeviceAttestation(
        did: String,
        tokenBase64: String,
    ): Boolean =
        uniffi.scp.identityVerifyDeviceAttestation(
            did = did,
            tokenBase64 = tokenBase64,
        )

    /**
     * Verifies an identity link attestation per spec §3.5.4.
     *
     * Forwards to [NativeScp.identityVerifyLinkAttestation] on [inner], which
     * resolves an issuer's DID document through this instance's resolver
     * before any signature check (§3.5.4 step 1). GitHub issue #2335 finding 2
     * recorded the earlier route through the UniFFI free function
     * [uniffi.scp.identityVerifyLinkAttestation], which reaches no bridge
     * instance and now declines with `SCP-IDENT-1060`.
     *
     * [issuerPublicKeyHex] states which key a caller believes belongs to this
     * issuer; this method checks that statement against an issuer's resolved
     * document rather than trusting it.
     *
     * [referenceProof] reports what this caller did about a class 2
     * (`signed_post` / `dns_record`) proof resource, per §3.5.4 Class 2 step 2.
     * `"confirmed"` reports that this caller fetched the resource
     * `evidence.proof` names and found in it what step 2 requires (this
     * issuer's DID, plus the nonce for `signed_post`), which yields a `true` or
     * a `false`. `"not_fetched"` reports that this caller fetched nothing,
     * which raises `SCP-IDENT-1062` for a class 2 attestation. A class 1
     * (`did_control`) attestation ignores this argument. Any other string
     * raises `SCP-IDENT-1044`.
     */
    suspend fun identityVerifyLinkAttestation(
        attestationJson: String,
        issuerPublicKeyHex: String,
        referenceProof: String,
    ): Boolean =
        inner.identityVerifyLinkAttestation(
            attestationJson = attestationJson,
            issuerPublicKeyHex = issuerPublicKeyHex,
            referenceProof = referenceProof,
        )

    /** Forwards to [NativeScp.isLocalDid] on [inner]. */
    suspend fun isLocalDid(did: String): Boolean = inner.isLocalDid(did = did)

    /** Forwards to [NativeScp.mcpClientConnectSse] on [inner]. */
    suspend fun mcpClientConnectSse(
        url: String,
        authToken: String?,
    ): String = inner.mcpClientConnectSse(url = url, authToken = authToken)

    /**
     * Forwards to [NativeScp.mcpClientConnectStdio] on [inner].
     *
     * `command[0]` is validated against THIS instance's stdio allowlist
     * (per-instance — disabling enforcement on another [Scp] does not
     * affect this one). To permit a binary not in the default allowlist,
     * call [mcpConfigureStdioAllowlist] first; use [mcpGetStdioAllowlist]
     * to inspect the current state.
     */
    suspend fun mcpClientConnectStdio(command: List<String>): String = inner.mcpClientConnectStdio(command = command)

    /** Forwards to [NativeScp.mcpClientDisconnect] on [inner]. */
    suspend fun mcpClientDisconnect(handle: String) = inner.mcpClientDisconnect(handle = handle)

    /** Forwards to [NativeScp.mcpClientInvoke] on [inner]. */
    suspend fun mcpClientInvoke(
        handle: String,
        outletName: String,
        inputJson: String,
        contextId: String,
        invokerDid: String,
    ): McpInvokeResult =
        inner.mcpClientInvoke(
            handle = handle,
            outletName = outletName,
            inputJson = inputJson,
            contextId = contextId,
            invokerDid = invokerDid,
        )

    /** Forwards to [NativeScp.mcpClientListTools] on [inner]. */
    suspend fun mcpClientListTools(handle: String): List<McpOutletInfo> = inner.mcpClientListTools(handle = handle)

    /** Forwards to [NativeScp.mcpConfigureStdioAllowlist] on [inner]. */
    fun mcpConfigureStdioAllowlist(additionalBinaries: List<String>) =
        inner.mcpConfigureStdioAllowlist(
            additionalBinaries = additionalBinaries,
        )

    /**
     * Disable this instance's stdio allowlist (unrestricted mode).
     *
     * After calling this, **any** binary may be spawned by
     * [mcpClientConnectStdio] on this [Scp]. Other instances are
     * unaffected. Pass [iTrustAllCommands] = true to confirm
     * acknowledgement of the security implication; the call also writes
     * a warning via `println` for operator audit.
     */
    fun mcpDisableStdioAllowlist(iTrustAllCommands: Boolean = false) {
        require(iTrustAllCommands) {
            "Disabling the stdio allowlist allows any binary to be spawned by this Scp instance. " +
                "Pass iTrustAllCommands = true to confirm."
        }
        println(
            "[scp] MCP stdio allowlist enforcement disabled — arbitrary subprocess " +
                "spawning is now permitted on this instance",
        )
        inner.mcpDisableStdioAllowlist()
    }

    /** Forwards to [NativeScp.mcpGetStdioAllowlist] on [inner]. */
    fun mcpGetStdioAllowlist(): McpAllowlistState = inner.mcpGetStdioAllowlist()

    /** Forwards to [NativeScp.mcpResetStdioAllowlist] on [inner]. */
    fun mcpResetStdioAllowlist() = inner.mcpResetStdioAllowlist()

    /** Forwards to [NativeScp.mcpServerCreate] on [inner]. */
    suspend fun mcpServerCreate(config: McpServerConfig): String = inner.mcpServerCreate(config = config)

    /** Forwards to [NativeScp.mcpServerStop] on [inner]. */
    suspend fun mcpServerStop(handle: String) = inner.mcpServerStop(handle = handle)

    /** Forwards to [NativeScp.migrationState] on [inner]. */
    suspend fun migrationState(handle: ContextHandle): String? = inner.migrationState(handle = handle)

    /** Forwards to [NativeScp.petnameApplyEvent] on [inner]. */
    fun petnameApplyEvent(
        ownerDid: String,
        eventJson: String,
    ) = inner.petnameApplyEvent(
        ownerDid = ownerDid,
        eventJson = eventJson,
    )

    /** Forwards to [NativeScp.petnameContextCount] on [inner]. */
    fun petnameContextCount(ownerDid: String): UInt = inner.petnameContextCount(ownerDid = ownerDid)

    /** Forwards to [NativeScp.petnameDidCount] on [inner]. */
    fun petnameDidCount(ownerDid: String): UInt = inner.petnameDidCount(ownerDid = ownerDid)

    /** Forwards to [NativeScp.petnameGetForContext] on [inner]. */
    fun petnameGetForContext(
        ownerDid: String,
        contextId: String,
    ): String? =
        inner.petnameGetForContext(
            ownerDid = ownerDid,
            contextId = contextId,
        )

    /** Forwards to [NativeScp.petnameGetForDid] on [inner]. */
    fun petnameGetForDid(
        ownerDid: String,
        targetDid: String,
    ): String? =
        inner.petnameGetForDid(
            ownerDid = ownerDid,
            targetDid = targetDid,
        )

    /** Forwards to [NativeScp.petnameRemove] on [inner]. */
    fun petnameRemove(
        ownerDid: String,
        targetDid: String,
    ) = inner.petnameRemove(
        ownerDid = ownerDid,
        targetDid = targetDid,
    )

    /** Forwards to [NativeScp.petnameRemoveContext] on [inner]. */
    fun petnameRemoveContext(
        ownerDid: String,
        contextId: String,
    ) = inner.petnameRemoveContext(
        ownerDid = ownerDid,
        contextId = contextId,
    )

    /** Forwards to [NativeScp.petnameResolveContext] on [inner]. */
    fun petnameResolveContext(
        ownerDid: String,
        name: String,
    ): String =
        inner.petnameResolveContext(
            ownerDid = ownerDid,
            name = name,
        )

    /** Forwards to [NativeScp.petnameResolveDid] on [inner]. */
    fun petnameResolveDid(
        ownerDid: String,
        name: String,
    ): String =
        inner.petnameResolveDid(
            ownerDid = ownerDid,
            name = name,
        )

    /** Forwards to [NativeScp.petnameSet] on [inner]. */
    fun petnameSet(
        ownerDid: String,
        targetDid: String,
        name: String,
    ) = inner.petnameSet(
        ownerDid = ownerDid,
        targetDid = targetDid,
        name = name,
    )

    /** Forwards to [NativeScp.petnameSetContext] on [inner]. */
    fun petnameSetContext(
        ownerDid: String,
        contextId: String,
        name: String,
    ) = inner.petnameSetContext(
        ownerDid = ownerDid,
        contextId = contextId,
        name = name,
    )

    /** Forwards to [NativeScp.provenanceAttach] on [inner]. */
    @Suppress("LongParameterList")
    fun provenanceAttach(
        sourceContextId: String,
        sourceType: String,
        memoryScopeStr: String,
        members: List<String>,
        targetContextId: String,
        actorDid: String,
        existingChainDepth: UByte?,
    ): String =
        inner.provenanceAttach(
            sourceContextId = sourceContextId,
            sourceType = sourceType,
            memoryScopeStr = memoryScopeStr,
            members = members,
            targetContextId = targetContextId,
            actorDid = actorDid,
            existingChainDepth = existingChainDepth,
        )

    /** Forwards to [NativeScp.registerLocalDid] on [inner]. */
    suspend fun registerLocalDid(did: String) = inner.registerLocalDid(did = did)

    /** Forwards to [NativeScp.restoreAllContexts] on [inner]. */
    suspend fun restoreAllContexts(): String = inner.restoreAllContexts()

    /** Forwards to [NativeScp.restoreContext] on [inner]. */
    suspend fun restoreContext(contextId: String) = inner.restoreContext(contextId = contextId)

    /** Forwards to [NativeScp.scopeDeregister] on [inner]. */
    fun scopeDeregister(
        scopeContextId: String,
        name: String,
        did: String,
    ): String =
        inner.scopeDeregister(
            scopeContextId = scopeContextId,
            name = name,
            did = did,
        )

    /** Forwards to [NativeScp.scopeLookup] on [inner]. */
    fun scopeLookup(
        scopeContextId: String,
        name: String,
    ): String =
        inner.scopeLookup(
            scopeContextId = scopeContextId,
            name = name,
        )

    /** Forwards to [NativeScp.scopeRegister] on [inner]. */
    @Suppress("LongParameterList")
    fun scopeRegister(
        scopeContextId: String,
        name: String,
        targetContextId: String,
        relayUrls: List<String>,
        registrantDid: String,
        description: String?,
        tags: List<String>?,
    ): String =
        inner.scopeRegister(
            scopeContextId = scopeContextId,
            name = name,
            targetContextId = targetContextId,
            relayUrls = relayUrls,
            registrantDid = registrantDid,
            description = description,
            tags = tags,
        )

    /** Forwards to [NativeScp.setEconomicPolicy] on [inner]. */
    fun setEconomicPolicy(
        handle: ContextHandle,
        policyJson: String,
    ) = inner.setEconomicPolicy(
        handle = handle,
        policyJson = policyJson,
    )

    /**
     * Routes through the UniFFI-generated free function
     * [uniffi.scp.syncClassifyOffline]. ADR-048 §1 + §7 Kotlin bullet.
     */
    fun syncClassifyOffline(
        lastRelayContact: ULong,
        now: ULong,
    ): String =
        uniffi.scp.syncClassifyOffline(
            lastRelayContact = lastRelayContact,
            now = now,
        )

    /**
     * Routes through the UniFFI-generated free function
     * [uniffi.scp.syncClassifyOfflineCustom]. ADR-048 §1 + §7 Kotlin
     * bullet.
     */
    fun syncClassifyOfflineCustom(
        lastRelayContact: ULong,
        now: ULong,
        tier1ThresholdSecs: ULong,
        tier2ThresholdSecs: ULong,
    ): String =
        uniffi.scp.syncClassifyOfflineCustom(
            lastRelayContact = lastRelayContact,
            now = now,
            tier1ThresholdSecs = tier1ThresholdSecs,
            tier2ThresholdSecs = tier2ThresholdSecs,
        )

    /**
     * Routes through the UniFFI-generated free function
     * [uniffi.scp.syncGetPolicy]. ADR-048 §1 + §7 Kotlin bullet.
     */
    fun syncGetPolicy(): SyncPolicyResult = uniffi.scp.syncGetPolicy()

    /** Forwards to [NativeScp.tombstoneMigratedContext] on [inner]. */
    suspend fun tombstoneMigratedContext(handle: ContextHandle) = inner.tombstoneMigratedContext(handle = handle)

    /** Forwards to [NativeScp.outletInterfaceAccept] on [inner]. */
    internal suspend fun outletInterfaceAccept(
        handle: ContextHandle,
        interfaceJson: String,
    ): String =
        inner.outletInterfaceAccept(
            handle = handle,
            interfaceJson = interfaceJson,
        )

    /** Forwards to [NativeScp.outletInterfaceExpose] on [inner]. */
    internal suspend fun outletInterfaceExpose(
        handle: ContextHandle,
        outletId: String,
        targetContextId: String,
        rateLimitJson: String?,
    ): String =
        inner.outletInterfaceExpose(
            handle = handle,
            outletId = outletId,
            targetContextId = targetContextId,
            rateLimitJson = rateLimitJson,
        )

    /** Forwards to [NativeScp.outletInterfaceRevoke] on [inner]. */
    internal suspend fun outletInterfaceRevoke(
        handle: ContextHandle,
        interfaceIdHex: String,
    ): String =
        inner.outletInterfaceRevoke(
            handle = handle,
            interfaceIdHex = interfaceIdHex,
        )

    /**
     * Forwards to [NativeScp.outletInvokeCrossContext] on [inner]; the target
     * is its context id, whose lifecycle the bridge reads from the actor.
     */
    @Suppress("LongParameterList")
    internal suspend fun outletInvokeCrossContext(
        sourceHandle: ContextHandle,
        targetContextId: String,
        outletId: String,
        inputJson: String,
        identity: Identity,
        ucanToken: String,
        chainDepth: UByte,
        proofTokens: List<String>?,
    ): String =
        inner.outletInvokeCrossContext(
            sourceHandle = sourceHandle,
            targetContextId = targetContextId,
            outletId = outletId,
            inputJson = inputJson,
            identity = identity,
            ucanToken = ucanToken,
            chainDepth = chainDepth,
            proofTokens = proofTokens,
        )

    /**
     * Runs the §6.2.4 atomic cross-context outlet-invocation saga (ADR-049 §3a).
     *
     * Forwards 1:1 to [NativeScp.outletInvokeCrossContextSaga] on [inner]. The
     * call blocks until the saga reaches a terminal state: it returns a
     * [SagaResult] on commit (carrying the supervisor-minted `sagaId` plus the
     * target's signed receipt and captured output, each `null` when absent and
     * never synthesized), or throws a typed [uniffi.scp.ScpException] for a
     * non-committed terminal — `ScpException.SagaAborted` (carries an
     * optional `retryAfterMs` back-off hint),
     * `ScpException.SagaNeedsRepair` (commit retries exhausted; carries
     * the durable `sagaId` operator-repair handle), or `ScpException.SagaBusy`
     * (the participant context set is contended; carries the
     * `contendedContext` id). Bridge-surfaced `ScpException.Validation` and
     * `ScpException.Permission` errors also propagate unchanged.
     *
     * This is a flat 1:1 forward: the caller principal is bound to the
     * authenticated FFI identity inside the bridge, and all argument
     * validation (including the asserted-nonce hex and the u64/u8 numeric
     * bounds enforced by [ULong]/[UByte]) is performed by the Rust core. The
     * 9-argument arity is dictated by the bridge op.
     *
     * @param sourceHandle The calling (source) context handle.
     * @param targetHandle The context holding the outlet to invoke.
     * @param callerDid The invoking principal's DID.
     * @param outletRegistrationId The target outlet's cross-context registration id.
     * @param inputJson JSON-encoded outlet input.
     * @param assertedNonceHex The asserted replay-protection nonce as hex.
     * @param timestampMs The invocation timestamp in milliseconds.
     * @param chainDepth Current cross-context chain depth (0 for first hop).
     * @param ucanProofId Optional UCAN proof id for delegation-chain traversal.
     */
    @Suppress("LongParameterList")
    suspend fun outletInvokeCrossContextSaga(
        sourceHandle: ContextHandle,
        targetHandle: ContextHandle,
        callerDid: String,
        outletRegistrationId: String,
        inputJson: String,
        assertedNonceHex: String,
        timestampMs: ULong,
        chainDepth: UByte,
        ucanProofId: String?,
    ): SagaResult =
        inner.outletInvokeCrossContextSaga(
            sourceHandle = sourceHandle,
            targetHandle = targetHandle,
            callerDid = callerDid,
            outletRegistrationId = outletRegistrationId,
            inputJson = inputJson,
            assertedNonceHex = assertedNonceHex,
            timestampMs = timestampMs,
            chainDepth = chainDepth,
            ucanProofId = ucanProofId,
        )

    /**
     * Opens the §5.4.5 / §6.2.4 cross-context STREAMING outlet-invocation saga
     * (SCP-OUT-047) and returns its [StreamingSagaHandle].
     *
     * The STREAMING sibling of [outletInvokeCrossContextSaga]. Where the unary
     * saga BLOCKS until `Committed` and returns the result inline, this returns
     * its chunk receiver PROMPTLY at the Commit-transition and reaches `Committed`
     * ASYNCHRONOUSLY at seal-close (the ADR-049 §3a streaming wait-model
     * amendment) — an LLM stream can exceed the unary bound, so the credit ceiling
     * bounds chunk COUNT, not wall-clock.
     *
     * The returned handle exposes `suspend fun aggregate(): Aggregate` (the
     * primary drain) and `fun asFlow(): Flow<OutletStreamChunk>` (the same shared
     * drain); the streaming FFI ops are wrapped BEHIND it. This method performs no
     * I/O and does not block — the saga opens LAZILY on the first
     * [StreamingSagaHandle.aggregate] / [StreamingSagaHandle.asFlow] collection,
     * where an open rejection (the §6.2.4 caller-principal binding, a typed
     * [ScpException] `Saga*` terminal, or an input/UCAN rejection) surfaces, and
     * the receiver is never handed out.
     *
     * There is NO live control plane (grantCredit / cancel) for the cross-context
     * saga stream — per §6.2.5 / SCP-OUT-046 the credit window is fixed at open via
     * [estimatedChunkCount] (cancel_ack_ceiling = u64::MAX). The `u64`/`u8` numeric
     * bounds are enforced by [ULong]/[UByte] by construction, so all argument
     * validation lives in the Rust core (mirroring the unary sibling).
     *
     * @param sourceHandle The calling (source) context handle.
     * @param targetHandle The context holding the outlet to invoke.
     * @param callerDid The invoking principal's DID (bound to the bridge principal).
     * @param outletRegistrationId The target outlet's cross-context registration id.
     * @param inputJson JSON-encoded outlet input.
     * @param assertedNonceHex The asserted replay-protection nonce as hex.
     * @param timestampMs The invocation timestamp in milliseconds.
     * @param chainDepth Current cross-context chain depth (0 for first hop).
     * @param ucanToken The invocation UCAN authorizing the outlet call.
     * @param proofTokens Optional UCAN delegation-chain proof tokens.
     * @param ucanProofId Optional id of the spending UCAN proof.
     * @param timeoutMs Optional per-stream timeout in milliseconds.
     * @param estimatedChunkCount Optional invoker-declared billable-chunk ceiling.
     */
    @Suppress("LongParameterList")
    fun outletInvokeCrossContextStreamingSaga(
        sourceHandle: ContextHandle,
        targetHandle: ContextHandle,
        callerDid: String,
        outletRegistrationId: String,
        inputJson: String,
        assertedNonceHex: String,
        timestampMs: ULong,
        chainDepth: UByte,
        ucanToken: String,
        proofTokens: List<String>? = null,
        ucanProofId: String? = null,
        timeoutMs: UInt? = null,
        estimatedChunkCount: UInt? = null,
    ): StreamingSagaHandle =
        StreamingSagaHandle(
            native = ScpStreamingSagaNative(inner, sourceHandle, targetHandle),
            params =
                StreamingSagaOpenParams(
                    callerDid = callerDid,
                    outletRegistrationId = outletRegistrationId,
                    inputJson = inputJson,
                    assertedNonceHex = assertedNonceHex,
                    timestampMs = timestampMs,
                    chainDepth = chainDepth,
                    ucanToken = ucanToken,
                    proofTokens = proofTokens,
                    ucanProofId = ucanProofId,
                    timeoutMs = timeoutMs,
                    estimatedChunkCount = estimatedChunkCount,
                ),
        )

    /**
     * Drives the key-bearing in-session reconnect/repair truncated-close for a
     * cross-context streaming saga (SCP-OUT-046 #136 AC7, SCP-OUT-047).
     *
     * This is IN-SESSION reconnect/repair of a seal that stalled or went
     * `NeedsRepair` while THIS bridge process is still alive (e.g. a client
     * reconnects to the same live node). The saga registry is per-instance and
     * in-memory, so this does NOT survive a process/node restart — cross-restart
     * recovery replays the durable saga journal via a separate operator path, not
     * this surface.
     *
     * Forwards 1:1 to [NativeScp.outletStreamingSagaRecoverTruncatedClose] on
     * [inner]. On FFI reconnect this authenticates the caller, surfaces the target
     * context's Active Signing Key (resolved per-call from custody), and seals a
     * witness-absent durable prefix to resolve the saga `Committed` — WITHOUT
     * re-opening the stream or re-invoking the outlet executor.
     *
     * [callerDid] MUST be an identity hosted by this bridge instance (the §6.2.4
     * channel-authenticated principal) AND the invoker pinned at open — recovery is
     * money-moving, so a hosted-but-non-invoker caller is rejected with a typed
     * `ScpException.Permission` (`SCP-PERM-3001`, the SAME invoker gate the
     * same-context grant/cancel/terminate siblings enforce) BEFORE the signing key
     * is resolved. An unknown [sagaId] or non-hosted [callerDid] surfaces
     * `ScpException.Context`; a seal that cannot complete surfaces
     * `ScpException.SagaNeedsRepair`.
     *
     * @param sagaId The durable supervisor-minted saga id to recover.
     * @param callerDid The invoker DID (channel-authenticated, invoker-pinned).
     */
    suspend fun recoverStreamingSagaTruncatedClose(
        sagaId: String,
        callerDid: String,
    ) = inner.outletStreamingSagaRecoverTruncatedClose(sagaId = sagaId, callerDid = callerDid)

    /**
     * Forwards to [NativeScp.outletRegister] on [inner], which throws
     * `SCP-OUTLET-6036` after validating until SCP-342 builds the outlet Commit.
     */
    internal suspend fun outletRegister(
        handle: ContextHandle,
        definition: OutletDefinition,
    ): String =
        inner.outletRegister(
            handle = handle,
            definition = definition,
        )

    /** Forwards to [NativeScp.outletSessionClose] on [inner]. */
    internal suspend fun outletSessionClose(
        handle: ContextHandle,
        sessionId: String,
    ) = inner.outletSessionClose(
        handle = handle,
        sessionId = sessionId,
    )

    /** Forwards to [NativeScp.outletSessionCreate] on [inner]. */
    internal suspend fun outletSessionCreate(
        handle: ContextHandle,
        outletId: String,
        sourceContextId: String,
        ttlSeconds: ULong?,
    ): String =
        inner.outletSessionCreate(
            handle = handle,
            outletId = outletId,
            sourceContextId = sourceContextId,
            ttlSeconds = ttlSeconds,
        )

    /** Forwards to [NativeScp.outletSessionInvoke] on [inner]. */
    @Suppress("LongParameterList")
    internal suspend fun outletSessionInvoke(
        handle: ContextHandle,
        sessionId: String,
        inputJson: String,
        identity: Identity,
        ucanToken: String,
        proofTokens: List<String>?,
    ): String =
        inner.outletSessionInvoke(
            handle = handle,
            sessionId = sessionId,
            inputJson = inputJson,
            identity = identity,
            ucanToken = ucanToken,
            proofTokens = proofTokens,
        )

    /** Forwards to [NativeScp.outletVerify] on [inner]. */
    internal suspend fun outletVerify(
        handle: ContextHandle,
        outletId: String,
    ): OutletVerificationResult =
        inner.outletVerify(
            handle = handle,
            outletId = outletId,
        )

    /**
     * Forwards to [NativeScp.outletGet] on [inner]: one `OutletRegistrationTerms`
     * JSON object, or `SCP-OUTLET-6002` when the context holds no outlet [outletId].
     */
    internal suspend fun outletGet(
        handle: ContextHandle,
        outletId: String,
    ): String =
        inner.outletGet(
            handle = handle,
            outletId = outletId,
        )

    /** Forwards to [NativeScp.outletList] on [inner]: one terms JSON object per registered outlet. */
    internal suspend fun outletList(handle: ContextHandle): List<String> = inner.outletList(handle = handle)

    /** Forwards to [NativeScp.outletInterfaceList] on [inner]: one `OutletInterface` JSON object per interface. */
    internal suspend fun outletInterfaceList(handle: ContextHandle): List<String> {
        return inner.outletInterfaceList(handle = handle)
    }

    /**
     * Forwards to [NativeScp.outletUpdate] on [inner], which validates
     * [definition] and then throws `SCP-OUTLET-6036` before any name lookup
     * until SCP-342 builds the outlet Commit.
     */
    internal suspend fun outletUpdate(
        handle: ContextHandle,
        definition: OutletDefinition,
    ): String = inner.outletUpdate(handle = handle, definition = definition)

    /**
     * Forwards to [NativeScp.outletDeregister] on [inner], which validates
     * [outletId] and then throws `SCP-OUTLET-6036` before any lookup until
     * SCP-342 builds the outlet Commit.
     */
    internal suspend fun outletDeregister(
        handle: ContextHandle,
        outletId: String,
    ) = inner.outletDeregister(handle = handle, outletId = outletId)

    /** Forwards to [NativeScp.transportConnect] on [inner]. */
    suspend fun transportConnect(relayUrl: String): TransportManager = inner.transportConnect(relayUrl = relayUrl)

    /** Forwards to [NativeScp.transportDisconnect] on [inner]. */
    suspend fun transportDisconnect(manager: TransportManager) = inner.transportDisconnect(manager = manager)

    /** Forwards to [NativeScp.transportStatus] on [inner]. */
    suspend fun transportStatus(manager: TransportManager): TransportStatus = inner.transportStatus(manager = manager)

    /**
     * Issues a challenge request for [CreateChallengeConfig.capabilityUri],
     * signed by [CreateChallengeConfig.verifier]'s `#active` key through
     * custody (spec 07 §7.3.4 step 1, ADR-017).
     *
     * The challenger writes the test cases with their expected outputs. The
     * returned request carries each case without its expected output; the
     * challenger's ledger keeps the expected outputs to grade with. The
     * capability definition sets the pass threshold, the retries and the
     * cooldown; [CreateChallengeConfig.policy] may only tighten them, on any
     * URI. The `CustomEval` cases' one evaluator context goes to the bridge
     * as the context whose outlets grade them.
     *
     * @throws IllegalArgumentException when the returned request is malformed.
     * @throws uniffi.scp.ScpException.Validation with code `SCP-VALID-7001`,
     *   before any bridge call, when `CustomEval` cases name two evaluator
     *   contexts; with [CHALLENGE_SUITE_BELOW_MINIMUM_CODE] when the suite has
     *   fewer cases than the definition's minimum, `SCP-VALID-7002` for
     *   malformed test cases, [POLICY_OUTSIDE_DEFINITION_CODE] for a policy
     *   looser than the definition, [SELF_CHALLENGE_CODE] when the subject is
     *   the verifier, [EVALUATOR_UNAVAILABLE_CODE] for a `CustomEval` outlet
     *   that cannot run, [CHALLENGE_WINDOW_OPEN_CODE] while the verifier's
     *   last challenge to the subject is in its window, and
     *   [NON_CANONICAL_IDENTIFIER_CODE] for a DID that is not canonical.
     */
    suspend fun trustCreateChallenge(config: CreateChallengeConfig): ChallengeRequest =
        decodeChallengeRequestJson(
            inner
                .trustCreateChallenge(
                    verifier = config.verifier,
                    subject = config.subject,
                    capabilityUri = config.capabilityUri,
                    testCasesJson = encodeTestCasesJson(config.testCases),
                    contextId = config.contextId,
                    windowSecs = config.windowSecs,
                    evaluatorContextId = evaluatorContextOf(config.testCases),
                    policy = config.policy,
                ).requestJson,
        )

    /**
     * Answers [request] for [attempt], signed by [subject]'s `#active` key
     * (spec 07 §7.3.4 step 2, ADR-017).
     *
     * The challenger's signature on [request] is checked against the key this
     * instance's DID resolver returns before anything is signed.
     *
     * @param subject The challenged identity.
     * @param request The signed request, as the challenger sent it.
     * @param outputs One output per case.
     * @param attempt The attempt number, starting at 1.
     * @throws IllegalArgumentException on a malformed [request] before any
     *   bridge call, or when the returned response is malformed.
     * @throws uniffi.scp.ScpException.Validation when the request's signature,
     *   subject or window does not hold.
     * @throws uniffi.scp.ScpException.Identity with code `SCP-IDENT-1033` when
     *   this instance has no DID resolver.
     */
    suspend fun trustRespondToChallenge(
        subject: Identity,
        request: ChallengeRequest,
        outputs: List<TestOutput>,
        attempt: UInt,
    ): ChallengeResponse =
        decodeChallengeResponseJson(
            inner.trustRespondToChallenge(
                subject = subject,
                requestJson = encodeChallengeRequestJson(request),
                outputsJson = encodeTestOutputsJson(outputs),
                attempt = attempt,
            ),
        )

    /**
     * Routes through the UniFFI-generated free function
     * [uniffi.scp.trustQueryScore]. ADR-048 §1 + §7 Kotlin bullet.
     */
    fun trustQueryScore(
        did: String,
        contextId: String,
    ): TrustScoreResult =
        uniffi.scp.trustQueryScore(
            did = did,
            contextId = contextId,
        )

    /**
     * Verifies an attestation's Ed25519 signature, evidence, expiry, its own
     * revocation status, and this instance's revocation list for [contextId]
     * (ADR-017, §7.4.4). Takes the typed attestation envelope
     * ([CachedAttestationEnvelope]) and serializes it to the serde wire shape
     * internally (ADR-058), then forwards to [NativeScp.trustVerifyAttestation]
     * on [inner]. A revocation list that cannot be read throws; it never reads
     * as `valid = false`.
     */
    suspend fun trustVerifyAttestation(
        contextId: String,
        attestation: CachedAttestationEnvelope,
    ): AttestationVerificationResult =
        inner.trustVerifyAttestation(
            contextId = contextId,
            attestationJson = encodeAttestationJson(attestation),
        )

    /**
     * Grades [response] to [request] and returns the record, signed by
     * [verifier]'s `#active` key (spec 07 §7.3.4 steps 3 and 4, ADR-017).
     *
     * Both signatures are checked first. The challenger's ledger then checks
     * the attempt number, the cooldown and the window, grades each case against
     * its stored expected output, and signs a record for the attempt, pass or
     * fail. The
     * record is also written to this instance's trust store;
     * [GradedChallenge.trustStoreError] says why when that write failed.
     *
     * @param verifier The identity that issued [request].
     * @param request The signed request.
     * @param response The subject's signed response.
     * @throws IllegalArgumentException on a malformed [request] or [response]
     *   before any bridge call, or when the returned record is malformed.
     * @throws uniffi.scp.ScpException.Validation when a signature or the
     *   attempt does not hold, and with a code [isRetryable] accepts
     *   ([GRADING_CAPACITY_EXHAUSTED_CODE], [GRADING_LEASE_LOST_CODE],
     *   [GRADING_IN_PROGRESS_CODE], [COOLDOWN_ACTIVE_CODE],
     *   [CHALLENGE_NOT_YET_GRADABLE_CODE]) for a grading that used no attempt.
     */
    suspend fun trustGradeResponse(
        verifier: Identity,
        request: ChallengeRequest,
        response: ChallengeResponse,
    ): GradedChallenge {
        val graded =
            inner.trustGradeResponse(
                verifier = verifier,
                requestJson = encodeChallengeRequestJson(request),
                responseJson = encodeChallengeResponseJson(response),
            )
        return GradedChallenge(
            record = decodeChallengeVerificationJson(graded.recordJson),
            caseResults = decodeCaseResultsJson(graded.reasonsJson),
            trustStoreError = graded.trustStoreError,
        )
    }

    /**
     * Read-only, structured counterpart to [ucanValidate].
     *
     * Runs the same 11-step ADR-016 validation pipeline but, instead of throwing
     * at the first failing stage, returns a [CapabilityValidation] of six
     * per-stage booleans (spec §7.2.4, ADR-059). The probe never records the
     * token's nonce, so calling it does not consume the token.
     * Capability/signature/expiry outcomes are reported via the booleans; only
     * malformed FFI inputs (bad handle / token / capability) throw.
     *
     * NOT AN AUTHORIZATION DECISION: this is a diagnostic, never a gate. A
     * no-capability (intrinsic-validity) result skips the invoked-capability
     * grant-match, so [CapabilityValidation.allValid] returning `true` does NOT
     * establish the token grants any particular capability.
     *
     * FAIL CLOSED: [presentingAgentDid] is required by the bridge (no silent
     * security default). Omitting it makes the bridge reject the call rather than
     * defaulting the presenting agent to the token's own `aud` — which would make
     * the step-5 audience check the tautology `aud == aud` and inflate trust. It
     * precedes [capability] because it is mandatory while [capability] is optional.
     *
     * @param capability Optional challenge capability URI. Omit it (or pass
     *   `null`) to evaluate the token's INTRINSIC validity with no
     *   invoked-capability grant-match challenge — the mode [evaluateTrust] uses.
     */
    suspend fun ucanEvaluate(
        handle: ContextHandle,
        token: String,
        presentingAgentDid: String,
        capability: String? = null,
        proofTokens: List<String>? = null,
    ): CapabilityValidation =
        CapabilityValidation.fromRecord(
            inner.ucanEvaluate(
                handle = handle,
                token = token,
                capability = capability,
                presentingAgentDid = presentingAgentDid,
                proofTokens = proofTokens,
            ),
        )

    /**
     * Computes the participation record (§7.3.2) for a subject in a context.
     *
     * The shared Rust core gathers the FULL context event log and flattens the
     * participation facts ONCE (`Supervisor::participation_record`), and the
     * UniFFI bridge sources the subject's accessible, currently-valid
     * attestations from its own persistent trust store (seeded by
     * [cachedAttestations]). The SDK RECEIVES the flattened [BehavioralRecord] —
     * it never re-aggregates event-log collections, so every binding observes
     * identical facts for the same context/subject.
     *
     * `attestationCount` is a credential-layer fact (§7.4): NOT a context-event
     * count, NOT Merkle-anchored, and verifier-relative. Pass the subject's
     * accessible attestations as [cachedAttestations] to populate it; the default
     * (empty) honestly reports only what the bridge's trust store already holds.
     *
     * SECURITY: `attestationCount` is authentic-but-self-mintable — an issuer is
     * self-certifying, so a subject can mint endorsements from DIDs it controls.
     * It MUST NOT be a sole trust or admission factor; use the
     * threshold/independence path (§7.3.5) for Sybil resistance.
     *
     * An empty event log surfaces as [uniffi.scp.ScpException.Context] carrying
     * [NO_PARTICIPATION_FACTS_CODE]; callers wanting the empty-log case as a
     * zeroed record (rather than an exception) should use [evaluateTrust].
     */
    suspend fun participationRecord(
        contextId: String,
        subjectDid: String,
        cachedAttestations: List<CachedAttestation> = emptyList(),
    ): BehavioralRecord =
        BehavioralRecord.fromView(
            inner.participationRecord(
                contextId = contextId,
                subjectDid = subjectDid,
                cachedAttestationsJson = encodeCachedAttestationsJson(cachedAttestations),
            ),
        )

    /**
     * Evaluate the trustworthiness of a participant within a context
     * (spec §7.2.4, ADR-059). The protocol provides the data, not the verdict.
     *
     * - Layer 1 — protocol enforcement: each supplied capability token is run
     *   through the read-only [ucanEvaluate] diagnostic, yielding six per-stage
     *   booleans AND-combined across the token set (one token failing a stage
     *   makes that aggregate field `false`). This never inspects error prose. The
     *   subject is passed as the presenting agent (audience check against the DID
     *   under assessment) with no challenge capability (intrinsic-validity mode).
     *   With no tokens supplied, every field stays `false`.
     * - Layer 2 — behavioral validation: RECEIVES the subject's participation
     *   facts (§7.3.2) from the shared Rust core via [participationRecord]. A
     *   context with no convergent events yet (an empty event log) is folded into
     *   a zeroed [BehavioralRecord], branching on the STRUCTURED
     *   [NO_PARTICIPATION_FACTS_CODE] — never on error prose. Any other error
     *   propagates.
     *
     * The evaluation is labeled with the context the layers were computed against
     * — the handle's resolved [ContextHandle.contextId] — so it is never silently
     * mislabeled.
     *
     * SECURITY: the behavioral record's `attestationCount` (and any challenge
     * results, where consumed) are authentic-but-self-mintable signals — an
     * issuer/verifier is self-certifying, so a subject can mint them from DIDs it
     * controls. They MUST NOT be a sole trust or admission factor; use the
     * threshold/independence path (§7.3.5) for Sybil resistance.
     */
    suspend fun evaluateTrust(
        handle: ContextHandle,
        subjectDid: String,
        capabilityTokens: List<String> = emptyList(),
    ): TrustEvaluation {
        // Layer 1: AND-combine the structured per-stage booleans across tokens.
        // With no tokens every field stays false (no stage was observed to pass).
        var capabilityValidation =
            CapabilityValidation(
                tokensValid = false,
                signaturesValid = false,
                withinCeiling = false,
                nonceValid = false,
                notRevoked = false,
                timeBoundsValid = false,
            )
        if (capabilityTokens.isNotEmpty()) {
            var tokensValid = true
            var signaturesValid = true
            var withinCeiling = true
            var nonceValid = true
            var notRevoked = true
            var timeBoundsValid = true
            for (token in capabilityTokens) {
                val perToken = ucanEvaluate(handle = handle, token = token, presentingAgentDid = subjectDid)
                tokensValid = tokensValid && perToken.tokensValid
                signaturesValid = signaturesValid && perToken.signaturesValid
                withinCeiling = withinCeiling && perToken.withinCeiling
                nonceValid = nonceValid && perToken.nonceValid
                notRevoked = notRevoked && perToken.notRevoked
                timeBoundsValid = timeBoundsValid && perToken.timeBoundsValid
            }
            capabilityValidation =
                CapabilityValidation(
                    tokensValid = tokensValid,
                    signaturesValid = signaturesValid,
                    withinCeiling = withinCeiling,
                    nonceValid = nonceValid,
                    notRevoked = notRevoked,
                    timeBoundsValid = timeBoundsValid,
                )
        }

        // Label the evaluation with the SAME context the layers were computed
        // against (the handle's canonical id), and key the participation-record
        // lookup off it too.
        val resolvedContextId = handle.contextId()

        // Layer 2: behavioral record RECEIVED from the shared Rust core. An empty
        // event log (SCP-CTX-2076) is folded into a zeroed record — branching on
        // the STRUCTURED code, never error prose. No cached attestations are
        // supplied, so attestationCount reflects only the bridge's own trust
        // store (verifier-relative, §7.4).
        val behavioralRecord =
            try {
                participationRecord(contextId = resolvedContextId, subjectDid = subjectDid)
            } catch (e: uniffi.scp.ScpException.Context) {
                if (e.code != NO_PARTICIPATION_FACTS_CODE) throw e
                BehavioralRecord.zeroed(subjectDid = subjectDid)
            }

        return TrustEvaluation(
            subjectDid = subjectDid,
            contextId = resolvedContextId,
            capabilityValidation = capabilityValidation,
            behavioralRecord = behavioralRecord,
        )
    }

    /** Forwards to [NativeScp.ucanDelegate] on [inner]. */
    suspend fun ucanDelegate(
        handle: ContextHandle,
        delegatorDid: String,
        delegateeDid: String,
        parentToken: String,
        capabilities: List<String>,
    ): UcanToken =
        inner.ucanDelegate(
            handle = handle,
            delegatorDid = delegatorDid,
            delegateeDid = delegateeDid,
            parentToken = parentToken,
            capabilities = capabilities,
        )

    /** Forwards to [NativeScp.ucanMint] on [inner]. */
    suspend fun ucanMint(
        handle: ContextHandle,
        memberDid: String,
        capabilities: List<String>,
        proofs: List<String>?,
    ): UcanToken =
        inner.ucanMint(
            handle = handle,
            memberDid = memberDid,
            capabilities = capabilities,
            proofs = proofs,
        )

    /**
     * Forwards to [NativeScp.ucanRevoke] on [inner], which refuses every
     * revocation: a revocation travels as a Commit carrying a `TokenRevoked`
     * leaf, and no code builds that Commit until SCP-055. Throws
     * `ScpException.Context` with `SCP-CTX-2023` when the context is not
     * active, and otherwise `ScpException.Permission` with `SCP-PERM-3031`;
     * nothing is revoked.
     */
    suspend fun ucanRevoke(
        handle: ContextHandle,
        token: String,
        revokerDid: String,
    ) = inner.ucanRevoke(
        handle = handle,
        token = token,
        revokerDid = revokerDid,
    )

    /**
     * Forwards to [NativeScp.ucanValidate] on [inner].
     *
     * [presentingAgentDid] is REQUIRED: the bridge fails closed on an absent
     * presenter rather than defaulting to the token's own `aud` (which would
     * make the audience check the tautology `aud == aud` and inflate trust).
     */
    suspend fun ucanValidate(
        handle: ContextHandle,
        token: String,
        capability: String,
        presentingAgentDid: String,
        proofTokens: List<String>?,
    ) = inner.ucanValidate(
        handle = handle,
        token = token,
        capability = capability,
        presentingAgentDid = presentingAgentDid,
        proofTokens = proofTokens,
    )

    /**
     * Verify participation profiles against admission requirements
     * (spec §7.3.2.1). Serializes the typed [RequireParticipation] /
     * [ParticipationProfile] values to the serde wire shape (ADR-058) and
     * routes through the UniFFI-generated free function
     * [uniffi.scp.verifyParticipationRequirements] unchanged. ADR-048 §1 + §7
     * Kotlin bullet.
     *
     * [expectedSubject] is the DID of the agent being admitted: only
     * profiles whose signed `subject_did` equals it contribute to any
     * threshold, freshness, or distinct-signer accounting, closing
     * cross-subject participation-profile replay.
     *
     * Returns normally when all requirements are satisfied; the bridge
     * throws on any failed requirement or malformed input.
     *
     * Security caveat — authenticity is not authorization: this verifies
     * signatures over the subject binding, not signer *legitimacy*. Because
     * `signer_public_key` is self-certifying, a subject can present
     * genuinely-signed profiles from signers it controls (inflating
     * `min_contexts`). Callers MUST establish signer legitimacy separately
     * (trusted-signer set, context-membership proof, or the §7.3.5
     * threshold/independence path) and MUST NOT treat success as authorization.
     */
    fun verifyParticipationRequirements(
        expectedSubject: String,
        requirements: List<RequireParticipation>,
        profiles: List<ParticipationProfile>,
    ) {
        uniffi.scp.verifyParticipationRequirements(
            expectedSubject = expectedSubject,
            requirementsJson = encodeRequireParticipationJson(requirements),
            profileJson = encodeParticipationProfileJson(profiles),
        )
    }

    /**
     * Verifies that an agent meets a context's capability requirements for
     * admission (spec 07 §7.3.4.4). Serializes the agent capability URIs and
     * the typed [ChallengeVerification] records to the serde wire shape
     * (ADR-058) and forwards to [NativeScp.checkCapabilityRequirements] on
     * [inner].
     *
     * The requirements are the ones the context's governance holds at the time
     * of the call, set through [TypedContextParams.capabilityRequirements];
     * the caller cannot supply them. A `ChallengeVerified` requirement is met only by a passing
     * record signed by one of its trusted verifiers, for [subjectDid] and
     * [contextId], within the requirement's retry cap. Each
     * record's signature is checked against the verifier's `#active` key,
     * resolved through this instance's DID resolver.
     *
     * Returns normally when all requirements are satisfied.
     *
     * @throws IllegalArgumentException on a malformed record before any bridge
     *   call.
     * @throws uniffi.scp.ScpException.Validation with code `SCP-VALID-7076`
     *   for an unmet requirement, `SCP-VALID-7000` for a malformed DID, and
     *   [NON_CANONICAL_IDENTIFIER_CODE] for a DID that is not canonical.
     * @throws uniffi.scp.ScpException.Identity with code `SCP-IDENT-1033` when
     *   a record must be verified and this instance has no DID resolver.
     */
    suspend fun checkCapabilityRequirements(
        contextId: String,
        subjectDid: String,
        agentCapabilities: List<String>,
        challengeVerifications: List<ChallengeVerification>,
    ) {
        inner.checkCapabilityRequirements(
            contextId = contextId,
            subjectDid = subjectDid,
            agentCapabilitiesJson = encodeAgentCapabilitiesJson(agentCapabilities),
            challengeVerificationsJson = encodeChallengeVerificationsJson(challengeVerifications),
        )
    }

    companion object {
        /**
         * Constructs an [SCP] with an explicit storage configuration.
         *
         * Honors both [StorageConfig.InMemory] (encrypted in-memory,
         * ephemeral) and [StorageConfig.Sqlite] (SQLCipher-encrypted
         * on-disk, persistent). Prefer [withSqlite] when callers have a
         * directory and a raw key handy — it constructs the enum variant
         * for you.
         */
        fun withStorage(config: StorageConfig): SCP = SCP(NativeScp.withStorage(config))

        /**
         * Constructs an [SCP] backed by SQLCipher-encrypted on-disk storage.
         *
         * Convenience wrapper over [withStorage] for the common case:
         * given a directory and a raw encryption key, returns an [SCP]
         * whose underlying `UniffiBridgeInstance` persists context
         * snapshots and event log entries under `{dir}/scp.db`.
         *
         * The Rust bridge zeroizes its own copy of [key] after SQLCipher
         * consumes it internally; callers should zero their copy too
         * once the call returns. The directory is created implicitly
         * when SQLCipher opens the database file.
         *
         * @param dir Directory the database file is created in. Passed
         *   to the Rust side as `dir.absolutePath`.
         * @param key Raw encryption key material (typically 32 bytes).
         *   Callers are responsible for zeroizing their reference.
         */
        fun withSqlite(
            dir: File,
            key: ByteArray,
        ): SCP =
            SCP(
                NativeScp.withStorage(
                    StorageConfig.Sqlite(
                        path = dir.absolutePath,
                        key = SqliteKeyMaterial.Raw(key = key),
                    ),
                ),
            )

        /**
         * Constructs an [SCP] backed by SQLCipher-encrypted on-disk storage
         * whose key is derived from a passphrase via Argon2id (spec §17.6).
         *
         * Convenience wrapper over [withStorage] carrying
         * [SqliteKeyMaterial.Passphrase]. The passphrase derives the same
         * SQLCipher key on every open via a persisted per-database salt
         * sidecar (`{dir}/scp.salt`), so the same passphrase re-opens the
         * same database across restarts. The raw-key and passphrase paths
         * are mutually exclusive — the [SqliteKeyMaterial] sum type enforces
         * "exactly one".
         *
         * **Fail closed (spec §17.6):** if the database cannot be opened
         * (wrong passphrase against an existing DB, permission denied,
         * corrupt file, or a salt-sidecar fail-closed condition) this throws
         * `ScpException.Context` rather than silently degrading to in-memory
         * storage.
         *
         * The passphrase crosses the UniFFI boundary as a `String`; the Rust
         * side moves it into zeroizing memory before deriving the key.
         *
         * @param dir Directory the database (and salt sidecar) files live in.
         *   Passed to the Rust side as `dir.absolutePath`.
         * @param passphrase Human-chosen passphrase.
         */
        fun withSqlite(
            dir: File,
            passphrase: String,
        ): SCP =
            SCP(
                NativeScp.withStorage(
                    StorageConfig.Sqlite(
                        path = dir.absolutePath,
                        key = SqliteKeyMaterial.Passphrase(passphrase = passphrase),
                    ),
                ),
            )

        // Storage selection is mandatory (spec §17.6): the only
        // construction paths are [withStorage] / [withSqlite], both backed
        // by the typed `StorageConfig` enum. There is no zero-argument
        // factory that silently selects a backend.
    }
}
