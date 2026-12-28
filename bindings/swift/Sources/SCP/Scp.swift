import Foundation

// SCP — the SDK-level caller-owned bridge instance (ADR-048).
//
// Each `SCP` wraps an independent UniFFI `Scp` object (from the regenerated
// bindings), which owns its own `UniffiBridgeInstance` — registries,
// transport, context manager. Callers construct explicit instances for
// multi-identity apps and for parallel-safe tests; the free-function façade
// has been deleted in Phase 4 PR 4 (ADR-048 demolition) — callers must
// construct an `SCP` explicitly.
//
// Persistence: Phase 4 PR 3 wired the real `ContextPersistence` trait
// through UniFFI via `StorageConfig.sqlite(path:, key:)`. The
// ``SCP/withStorage(sqliteDir:key:)`` convenience constructor exposes
// that variant with Swift-native `URL` and `Data` types. Closes #1260
// and #1491; the Phase 4 auto-reconnect-on-resume transport fix closes
// #1678.

/// Caller-owned SCP instance — the preferred SDK entry point.
///
/// Storage selection is MANDATORY (spec §17.6): construct via
/// ``init(storage:)`` / ``withStorage(_:)`` — there is no zero-argument
/// `SCP()` initializer.
///
/// ```swift
/// let scp = try SCP(storage: .inMemory)          // explicit dev/test storage
/// try await scp.shutdown(timeout: 5.0)           // graceful shutdown
/// ```
///
/// Each `SCP` wraps an independent UniFFI `Scp` handle. Handles minted
/// by one instance are rejected by others via
/// `HandleAffinityError` at the FFI boundary.
///
/// `SCP` is `@unchecked Sendable` because its internal `Scp` handle is
/// `Arc`-shared on the Rust side, and the public API only exposes
/// reads (`instanceId`) and thread-safe lifecycle methods.
public final class SCP: @unchecked Sendable {
    /// The UniFFI-generated `Scp` opaque object. `internal` so other SDK
    /// files can dispatch through it without exposing the raw opaque type
    /// to consumers.
    let inner: Scp

    /// Wraps an already-existing UniFFI `Scp` handle. Internal — used by
    /// the `withStorage(_:)` factories so they can reuse the stored-handle
    /// path without leaking the opaque type.
    init(inner: Scp) {
        self.inner = inner
    }

    /// Constructs an `SCP` with an explicit storage configuration.
    ///
    /// Storage selection is MANDATORY (spec §17.6): this throwing
    /// initializer is the sole public way to construct an `SCP`. There is
    /// no zero-argument `SCP()` initializer — a missing storage selection
    /// is a compile error.
    ///
    /// Pass ``StorageConfig/inMemory`` for development/test or
    /// ``StorageConfig/sqlite(path:key:)`` for production; callers who want
    /// a Swift-native `URL` + `Data` surface over the SQLite variant should
    /// prefer ``SCP/withStorage(sqliteDir:key:)``.
    ///
    /// - Throws: ``ScpError`` if a durable backend cannot be opened
    ///   (FAIL CLOSED, spec §17.6).
    public init(storage: StorageConfig) throws {
        inner = try Scp.withStorage(config: storage)
    }

    /// Constructs an `SCP` with an explicit storage configuration.
    ///
    /// Convenience static factory over ``init(storage:)`` —
    /// ``StorageConfig/inMemory`` for development/test or
    /// ``StorageConfig/sqlite(path:key:)`` for production.
    public static func withStorage(_ config: StorageConfig) throws -> SCP {
        try SCP(inner: Scp.withStorage(config: config))
    }

    /// Constructs an `SCP` backed by a `SQLCipher`-encrypted database at
    /// `{sqliteDir}/scp.db`.
    ///
    /// Convenience façade over ``withStorage(_:)`` with the
    /// ``StorageConfig/sqlite(path:key:)`` variant. Accepts Swift-native
    /// `URL` and `Data` and forwards to the UniFFI-generated
    /// `Scp.withStorage(config:)` constructor.
    ///
    /// The raw key material is copied once to cross the UniFFI boundary as
    /// `Vec<u8>`. The Rust side zeroes its copy after `SQLCipher` has
    /// consumed it; callers should zero their own `key` copy after this
    /// call returns — Foundation's `Data` does not guarantee zeroization
    /// on deallocation.
    ///
    /// FAIL CLOSED (spec §17.6): if the underlying database cannot be opened
    /// (bad key, unreadable directory, corrupt file) the call throws rather
    /// than silently degrading to an in-memory instance.
    ///
    /// - Parameters:
    ///   - sqliteDir: Directory the `scp.db` file lives in. The path is
    ///     passed through `std::path::PathBuf` on the Rust side, so
    ///     percent-encoded / non-UTF-8 paths must be converted before
    ///     calling.
    ///   - key: Raw encryption key material. Typically 32 bytes
    ///     (`SQLCipher` derives the final key via PBKDF2). Callers should
    ///     zero their copy after this call returns.
    /// - Returns: A fresh `SCP` wrapping a persistent bridge instance.
    /// - Throws: ``ScpError/context`` if the database cannot be opened.
    public static func withStorage(sqliteDir: URL, key: Data) throws -> SCP {
        try SCP(
            inner: Scp.withStorage(
                config: .sqlite(path: sqliteDir.path, key: .raw(key: key))
            )
        )
    }

    /// Constructs an `SCP` backed by a `SQLCipher`-encrypted database at
    /// `{sqliteDir}/scp.db`, with the encryption key derived from a
    /// passphrase via Argon2id (spec §17.6).
    ///
    /// Convenience façade over ``withStorage(_:)`` with the
    /// ``StorageConfig/sqlite(path:key:)`` variant carrying
    /// ``SqliteKeyMaterial/passphrase(passphrase:)``. The passphrase derives
    /// the same `SQLCipher` key on every open via a per-database salt sidecar
    /// (`{sqliteDir}/scp.salt`), so the same passphrase re-opens the same
    /// database across restarts.
    ///
    /// The passphrase crosses the UniFFI boundary as a `String`; the Rust
    /// side moves it into zeroizing memory before deriving the key. Callers
    /// should not retain the passphrase longer than necessary.
    ///
    /// - Parameters:
    ///   - sqliteDir: Directory the `scp.db` (and `scp.salt`) files live in.
    ///   - passphrase: Human-chosen passphrase. Mutually exclusive with the
    ///     raw-key path — the ``SqliteKeyMaterial`` sum type enforces this.
    /// - Returns: A fresh `SCP` wrapping a persistent bridge instance.
    /// - Throws: ``ScpError/context`` if the database cannot be opened (bad
    ///   passphrase against an existing DB, permission denied, corrupt file,
    ///   or a salt-sidecar fail-closed condition). FAIL CLOSED (spec §17.6):
    ///   the bridge never silently degrades to in-memory on a failed open.
    public static func withStorage(sqliteDir: URL, passphrase: String) throws -> SCP {
        try SCP(
            inner: Scp.withStorage(
                config: .sqlite(
                    path: sqliteDir.path,
                    key: .passphrase(passphrase: passphrase)
                )
            )
        )
    }

    /// The monotonic identifier for this bridge instance, unique per
    /// process. Used by the FFI handle-affinity check.
    public var instanceId: UInt64 {
        inner.instanceId()
    }

    /// Suspends this bridge instance (mobile/desktop backgrounding).
    ///
    /// Flushes every context snapshot to storage, then disconnects the
    /// transport. Transport-dependent operations fail until ``resume()`` is
    /// called.
    ///
    /// `timeout` bounds the whole call, clamped as ``shutdown(timeout:)``
    /// clamps its deadline. A flush that misses it fails the suspend with
    /// `SCP-STORAGE-8014` and leaves the instance running. The suspend runs
    /// to completion, or reverts, even when the calling task is cancelled.
    ///
    /// On iOS, call it inside a background task: take an identifier from
    /// `UIApplication.shared.beginBackgroundTask(expirationHandler:)` when
    /// the scene enters the background, await `suspend(timeout:)` with a
    /// `timeout` below `backgroundTimeRemaining`, then call
    /// `endBackgroundTask(_:)`, so the process is not frozen mid-flush.
    ///
    /// The method is `async throws` because the underlying Rust
    /// `Scp::suspend` is `pub async fn`: the flush runs on the shared tokio
    /// runtime, and its failure reaches this caller.
    ///
    /// - Parameter timeout: Maximum seconds the suspend may take. Defaults
    ///   to `5.0`, as ``shutdown(timeout:)``'s does.
    /// - Throws: ``ScpError/Storage(msg:code:)`` with `SCP-STORAGE-8014` when
    ///   a context snapshot did not persist or the flush missed `timeout`;
    ///   the instance stays running with its transport connected, and a
    ///   retried call flushes again. ``ScpError/Transport(msg:code:)`` with
    ///   `SCP-TRANS-5001` if the transport lock is poisoned; the instance
    ///   stays running.
    public func suspend(timeout: TimeInterval = 5.0) async throws {
        try await inner.suspend(timeoutMillis: Self.clampedMillis(timeout))
    }

    /// Resumes a suspended bridge instance.
    ///
    /// Clears the suspended flag, then performs any per-bridge async work
    /// chained by the UniFFI `BridgeInstanceCore::resume` override:
    ///
    /// - Reconnects every relay URL captured in the pending-URL set at
    ///   suspend time (see #1678).
    /// - Rehydrates any persisted contexts written by the PR 3 SQLite
    ///   persistence path (see #1260 / #1491).
    ///
    /// The method is `async throws` because the underlying Rust
    /// `Scp::resume` is `pub async fn`; UniFFI generates a Swift
    /// `async throws` method that awaits the Rust future on the shared
    /// tokio runtime.
    ///
    /// - Throws: ``ScpError/Context(msg:code:)`` if the instance has been
    ///   permanently shut down, or ``ScpError/Transport(msg:code:)`` if a
    ///   pending relay URL could not be reconnected.
    public func resume() async throws {
        try await inner.resume()
    }

    /// Shuts down this instance with a graceful deadline (seconds).
    ///
    /// Awaits in-flight tasks up to `timeout` seconds, aborts any
    /// remaining tasks, then runs typed-field cleanup. Permanent. Throws
    /// ``ScpError/Storage(msg:code:)`` with `SCP-STORAGE-8005` when the
    /// durable store still holds its advisory lock after the call, or with
    /// `SCP-STORAGE-8015` when the store was released but a context snapshot
    /// did not persist within `timeout`. The instance is shut down either
    /// way; an unflushed context restores from its last persisted snapshot.
    ///
    /// Fractional seconds (e.g. `0.25`) are preserved to millisecond
    /// resolution before crossing the UniFFI boundary — the native
    /// side takes a `u64` millisecond count.
    ///
    /// `timeout` is clamped defensively:
    /// - `NaN` or values `<= 0` → `0` (abort in-flight tasks immediately).
    /// - `.infinity` or values that would overflow `UInt64` milliseconds
    ///   → `UInt64.max` (effectively unbounded).
    /// - Finite values in range → rounded to the nearest millisecond.
    ///
    /// A process that exits without a completed `shutdown` loses what the
    /// instance had not persisted. At exit the instance's connection fence
    /// refuses every later store operation, waits for an operation already
    /// running (interrupting it after 1 s), and when one is still running
    /// 10 s after exit began ends the process with status 70; the
    /// transaction that operation had in progress is lost. ``AppleStorage``
    /// connections are outside the fence (persistence spec §17.6,
    /// Connections at Process Exit).
    ///
    /// - Parameter timeout: Maximum wall-clock duration to wait for
    ///   in-flight tasks, expressed as a ``Foundation/TimeInterval``
    ///   (`Double` seconds). Defaults to `5.0`.
    public func shutdown(timeout: TimeInterval = 5.0) async throws {
        try await inner.shutdown(timeoutMillis: Self.clampedMillis(timeout))
    }

    /// `timeout` seconds as the `UInt64` millisecond count the UniFFI
    /// boundary takes, clamped as ``shutdown(timeout:)`` documents.
    static func clampedMillis(_ timeout: TimeInterval) -> UInt64 {
        if timeout.isNaN || timeout <= 0 {
            0
        } else if timeout.isInfinite || timeout >= Double(UInt64.max) / 1000.0 {
            // `>=` (not `>`): `Double(UInt64.max) == 2^64` due to IEEE-754
            // rounding (`Double` has 53 bits of mantissa, `UInt64` has 64),
            // so any `timeout` that is *exactly* the rounded boundary lands
            // on the "cast would overflow" side of `UInt64(x)`. A strict
            // `>` would miss that single exact value and trap in the
            // fallthrough cast. Clamping to `UInt64.max` there is correct
            // and bounded.
            UInt64.max
        } else {
            UInt64((timeout * 1000).rounded())
        }
    }

    /// Shuts down this instance with a graceful deadline (milliseconds).
    ///
    /// Millisecond-granularity overload; forwards directly to the UniFFI
    /// `Scp.shutdown(timeoutMillis:)` method. Prefer this variant in
    /// tests and fixtures that want an exact millisecond deadline.
    public func shutdown(timeoutMillis: UInt64) async throws {
        try await inner.shutdown(timeoutMillis: millisClamp(timeoutMillis))
    }

    @inline(__always)
    private func millisClamp(_ value: UInt64) -> UInt64 {
        value
    }
}

// MARK: - Bridge method forwarding (ADR-048 PR 4 — demolition Phase C)

// Every UniFFI `Scp` method is forwarded through the `inner` handle so
// that callers write `scp.identityCreate(...)` as an idiomatic Swift
// method call. No state is shared with any other `SCP` instance.

/// Module-scope forwarder to the generated free `broadcastOpenKey` UniFFI
/// function. At module scope no instance/extension method shadows the global
/// name, so this bare call binds to the real binding (not a recursive
/// self-call). The SCP wrapper type's `broadcastOpenKey` method delegates here.
private func ffiBroadcastOpenKey(sealedJson: String, wrappingSecret: Data) throws -> Data {
    try broadcastOpenKey(sealedJson: sealedJson, wrappingSecret: wrappingSecret)
}

public extension SCP {
    /// Forwards to ``Scp/accessKeyGenerate`` on ``inner``.
    func accessKeyGenerate(contextId: String, memberDid: String, callerDid: String) async throws {
        try await inner.accessKeyGenerate(contextId: contextId, memberDid: memberDid, callerDid: callerDid)
    }

    /// Forwards to ``Scp/accessKeyRestore`` on ``inner``.
    func accessKeyRestore(contextId: String, memberDid: String, callerDid: String) async throws {
        try await inner.accessKeyRestore(contextId: contextId, memberDid: memberDid, callerDid: callerDid)
    }

    /// Forwards to ``Scp/accessKeyRevoke`` on ``inner``.
    func accessKeyRevoke(contextId: String, memberDid: String, callerDid: String) async throws {
        try await inner.accessKeyRevoke(contextId: contextId, memberDid: memberDid, callerDid: callerDid)
    }

    /// Forwards to ``Scp/addCheckpointCosignature`` on ``inner``.
    func addCheckpointCosignature(handle: ContextHandle, checkpointJson: String, signerDid: String, signatureHex: String) async throws -> String {
        try await inner.addCheckpointCosignature(handle: handle, checkpointJson: checkpointJson, signerDid: signerDid, signatureHex: signatureHex)
    }

    /// Forwards to ``Scp/addressResolve`` on ``inner``.
    func addressResolve(ownerDid: String, address: String, knownContextsJson: String?) throws -> String {
        try inner.addressResolve(ownerDid: ownerDid, address: address, knownContextsJson: knownContextsJson)
    }

    // swiftlint:disable function_parameter_count
    /// Forwards to ``Scp/aggregateTrustInput`` on ``inner``.
    func aggregateTrustInput(contextId: String, subjectDid: String, eventsJson: String, merkleRootJson: String, consequenceRulesJson: String, thresholdRequirementsJson: String, attestorSetsJson: String, cachedAttestationsJson: String, challengeResultsJson: String) async throws -> String {
        try await inner.aggregateTrustInput(contextId: contextId, subjectDid: subjectDid, inputs: TrustAggregationInputs(eventsJson: eventsJson, merkleRootJson: merkleRootJson, consequenceRulesJson: consequenceRulesJson, thresholdRequirementsJson: thresholdRequirementsJson, attestorSetsJson: attestorSetsJson, cachedAttestationsJson: cachedAttestationsJson, challengeResultsJson: challengeResultsJson))
    }

    // swiftlint:enable function_parameter_count

    /// Forwards to ``Scp/broadcastAdmission`` on ``inner``.
    func broadcastAdmission(handle: ContextHandle) async -> String? {
        await inner.broadcastAdmission(handle: handle)
    }

    /// Forwards to ``Scp/broadcastBlockSubscriber`` on ``inner``.
    func broadcastBlockSubscriber(handle: ContextHandle, subscriberDid: String, blockerDid: String) async throws {
        try await inner.broadcastBlockSubscriber(handle: handle, subscriberDid: subscriberDid, blockerDid: blockerDid)
    }

    /// Forwards to ``Scp/broadcastHandleKeyRequest`` on ``inner``.
    func broadcastHandleKeyRequest(handle: ContextHandle, authorDid: String, requesterDid: String, wrappingPubkey: Data) async throws -> String? {
        try await inner.broadcastHandleKeyRequest(handle: handle, authorDid: authorDid, requesterDid: requesterDid, wrappingPubkey: wrappingPubkey)
    }

    /// Forwards to the free ``broadcastOpenKey`` UniFFI binding.
    ///
    /// Opens an HPKE-sealed broadcast key (§5.14.2) using the subscriber's
    /// 32-byte DHKEM(P-256) ``wrappingSecret`` scalar, returning the raw 32-byte AES-256
    /// broadcast key. ``sealedJson`` is the JSON returned by
    /// ``broadcastHandleKeyRequest`` on grant.
    func broadcastOpenKey(sealedJson: String, wrappingSecret: Data) throws -> Data {
        // Routes through the module-scope forwarder because the generated
        // `broadcastOpenKey` is a free function whose name the SCP module shares
        // with this wrapper type — an in-method bare call would self-recurse.
        try ffiBroadcastOpenKey(sealedJson: sealedJson, wrappingSecret: wrappingSecret)
    }

    /// Forwards to ``Scp/broadcastIsSubscriber`` on ``inner``.
    func broadcastIsSubscriber(handle: ContextHandle, did: String) async -> Bool {
        await inner.broadcastIsSubscriber(handle: handle, did: did)
    }

    /// Forwards to ``Scp/broadcastPublish`` on ``inner``.
    func broadcastPublish(handle: ContextHandle, identity: Identity, payload: Data) async throws {
        try await inner.broadcastPublish(handle: handle, identity: identity, payload: payload)
    }

    /// Validates the asset's path and content type and the deploy ID (spec
    /// §18.11.9, SCP-297), then forwards to ``Scp/broadcastPublishAsset`` on
    /// ``inner``.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` with `SCP-VALID-7500`,
    ///   `SCP-VALID-7501` or `SCP-VALID-7502` before any bridge call when the
    ///   path, the content type or the deploy ID is invalid.
    func broadcastPublishAsset(handle: ContextHandle, identity: Identity, asset: AssetEntry, deployId: String?) async throws -> PublishResult {
        try validateAsset(asset)
        if let deployId {
            try validateDeployId(deployId)
        }
        return try await inner.broadcastPublishAsset(handle: handle, identity: identity, asset: asset, deployId: deployId)
    }

    /// Validates every asset's path and content type and the deploy ID (spec
    /// §18.11.9, SCP-297), then forwards to ``Scp/broadcastPublishAssets`` on
    /// ``inner``.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` with `SCP-VALID-7500`,
    ///   `SCP-VALID-7501` or `SCP-VALID-7502` before any bridge call when a
    ///   path, a content type or the deploy ID is invalid.
    func broadcastPublishAssets(handle: ContextHandle, identity: Identity, assets: [AssetEntry], deployId: String?) async throws -> BatchPublishResult {
        for asset in assets {
            try validateAsset(asset)
        }
        if let deployId {
            try validateDeployId(deployId)
        }
        return try await inner.broadcastPublishAssets(handle: handle, identity: identity, assets: assets, deployId: deployId)
    }

    /// Forwards to ``Scp/broadcastSubscribe`` on ``inner``.
    ///
    /// For a GATED broadcast context, `messagesReadUcanJwt` must carry the
    /// `messages:read` UCAN JWT issued to `subscriberDid` by the context
    /// admin/creator (spec §5.14.4); the full UCAN validation pipeline runs on it.
    /// It is unused for an OPEN context.
    func broadcastSubscribe(
        handle: ContextHandle,
        subscriberDid: String,
        messagesReadUcanJwt: String? = nil
    ) async throws {
        try await inner.broadcastSubscribe(
            handle: handle,
            subscriberDid: subscriberDid,
            messagesReadUcanJwt: messagesReadUcanJwt
        )
    }

    /// Forwards to ``Scp/broadcastSubscriberCount`` on ``inner``.
    func broadcastSubscriberCount(handle: ContextHandle) async -> UInt64? {
        await inner.broadcastSubscriberCount(handle: handle)
    }

    /// Forwards to ``Scp/broadcastUnblockSubscriber`` on ``inner``.
    func broadcastUnblockSubscriber(handle: ContextHandle, subscriberDid: String, unblockerDid: String) async throws {
        try await inner.broadcastUnblockSubscriber(handle: handle, subscriberDid: subscriberDid, unblockerDid: unblockerDid)
    }

    /// Forwards to ``Scp/broadcastUnsubscribe`` on ``inner``.
    func broadcastUnsubscribe(handle: ContextHandle, subscriberDid: String, rotateKeys: Bool) async throws {
        try await inner.broadcastUnsubscribe(handle: handle, subscriberDid: subscriberDid, rotateKeys: rotateKeys)
    }

    /// Forwards to ``Scp/configureLocalTransport`` on ``inner``.
    func configureLocalTransport(localDid: String) throws {
        try inner.configureLocalTransport(localDid: localDid)
    }

    /// Forwards to ``Scp/configureRelayTransport`` on ``inner``.
    func configureRelayTransport(relayUrl: String, localDid: String) async throws {
        try await inner.configureRelayTransport(relayUrl: relayUrl, localDid: localDid)
    }

    /// Forwards to ``Scp/contextClose`` on ``inner``.
    func contextClose(handle: ContextHandle, identity: Identity) async throws {
        try await inner.contextClose(handle: handle, identity: identity)
    }

    /// Forwards to ``Scp/contextCreate`` on ``inner``.
    func contextCreate(identity: Identity, params: ContextParams) async throws -> ContextHandle {
        try await inner.contextCreate(identity: identity, params: params)
    }

    /// Forwards to ``Scp/contextDrainEvents`` on ``inner``.
    func contextDrainEvents(handle: ContextHandle) async -> [String] {
        await inner.contextDrainEvents(handle: handle)
    }

    /// Forwards to ``Scp/contextExport`` on ``inner``.
    func contextExport(handle: ContextHandle) async throws -> Data {
        try await inner.contextExport(handle: handle)
    }

    /// Forwards to ``Scp/contextHandleTtlExpiry`` on ``inner``.
    func contextHandleTtlExpiry(handle: ContextHandle) async throws {
        try await inner.contextHandleTtlExpiry(handle: handle)
    }

    /// Forwards to ``Scp/contextImport`` on ``inner``.
    ///
    /// `importerIdentity` supplies the §9.10.4 per-context pseudonym
    /// derivation material so the importing member routes under its OWN routing
    /// ID rather than inheriting the exporter's local-instance pseudonym.
    func contextImport(data: Data, importerIdentity: Identity) async throws -> String {
        try await inner.contextImport(data: data, importerIdentity: importerIdentity)
    }

    /// Forwards to ``Scp/contextIsMember`` on ``inner``.
    func contextIsMember(handle: ContextHandle, did: String) async -> Bool {
        await inner.contextIsMember(handle: handle, did: did)
    }

    /// Forwards to ``Scp/contextJoin`` on ``inner``.
    func contextJoin(handle: ContextHandle, identity: Identity, spendingUcanJwt: String?) async throws {
        try await inner.contextJoin(handle: handle, identity: identity, spendingUcanJwt: spendingUcanJwt)
    }

    /// Forwards to ``Scp/contextJoinFromWelcome`` on ``inner``.
    ///
    /// Low-level forwarder returning the raw ``ContextHandle``. Prefer
    /// ``Context/joinFromWelcome(scp:identity:sealed:reservationId:)``,
    /// which wraps the handle in a live ``Context`` (mirroring how
    /// ``Context/create(scp:identity:params:)`` relates to ``contextCreate(identity:params:)``).
    ///
    /// The joiner supplies NO loose `params`/`welcomeBytes` (FFI-02 Option A):
    /// the authoritative genesis params + MLS Welcome travel INSIDE the signed,
    /// HPKE-sealed ``SealedInvitation`` bundle, which the native core opens and
    /// authenticates. `sealed.contextId` / `sealed.creatorDid` are UNTRUSTED
    /// binding hints only — authority derives from the signed bundle.
    func contextJoinFromWelcome(
        identity: Identity,
        sealed: SealedInvitation,
        reservationId: String
    ) async throws -> ContextHandle {
        try await inner.contextJoinFromWelcome(
            identity: identity,
            sealed: sealed,
            reservationId: reservationId
        )
    }

    /// Invites a member to an existing context, producing a sealed, signed
    /// invitation bundle (ADR-049 Phase 2J; FFI-02 Option A). Forwards to
    /// ``Scp/inviteMember`` on ``inner``.
    ///
    /// The creator (or admin) seals the context's genesis params + MLS Welcome
    /// for the invitee under RFC 9180 HPKE, binding them to the invitee's
    /// `KeyPackage`. Only a `SingleAdmin` context is supported today: the invite
    /// is unilateral and returns the native ``InviteMemberOutcome`` enum's
    /// ``InviteMemberOutcome/sealed(bundle:delivered:)`` case, whose `bundle` is
    /// the sealed ``SealedInvitation`` — pass it straight to
    /// ``Context/joinFromWelcome(scp:identity:sealed:reservationId:)`` (no
    /// re-assembly). A voting-governed context THROWS ``ScpError/Context(msg:code:)``
    /// (governed-context invitations are not yet implemented).
    ///
    /// The invite routes through the actor governance gate, which requires the
    /// inviter to hold the `governance:propose` capability. The creator of a
    /// `SingleAdmin` context holds the admin role, which grants every
    /// capability in the context's ceiling, so the creator can invite only
    /// when that ceiling includes `governance:propose`.
    ///
    /// The bundle carries the context's stored relay set (§5.12.3.1
    /// `relay_urls`), which the runtime reads; the caller supplies none.
    ///
    /// ```swift
    /// let outcome = try await scp.inviteMember(
    ///     identity: creator,
    ///     contextId: ctx.contextId,
    ///     inviteeDid: invitee.did(),
    ///     inviteeKeyPackage: reservation.keyPackagePublic
    /// )
    /// // Destructure the native `.sealed` case; `bundle` is directly usable as
    /// // the join input — no manual re-assembly:
    /// guard case let .sealed(bundle, _) = outcome else { return }
    /// let joined = try await joinerScp.contextJoinFromWelcome(
    ///     identity: invitee,
    ///     sealed: bundle,
    ///     reservationId: reservationId
    /// )
    /// ```
    ///
    /// - Parameters:
    ///   - identity: The LOCAL inviting ``Identity`` (creator / admin). MUST be
    ///     locally custodied — the invite is signed under its `#active` key; a
    ///     DID-only handle fails closed with `"SCP-IDENT-1054"`.
    ///   - contextId: The context to invite the member into.
    ///   - inviteeDid: The DID of the member being invited.
    ///   - inviteeKeyPackage: The invitee's PUBLIC MLS `KeyPackage` bytes (from
    ///     the invitee's ``reserveKeyPackage(identity:)``).
    /// - Returns: The native ``InviteMemberOutcome`` — the `.sealed` case
    ///   carrying the sealed `bundle` and the `delivered` flag.
    /// - Throws: ``ScpError/Identity(msg:code:)`` if the inviter is not locally
    ///   custodied, or ``ScpError/Context(msg:code:)`` if the supervisor is not
    ///   initialized, the context is voting-governed (governed-context
    ///   invitations are not yet implemented), or the runtime invite fails (no
    ///   live context, unauthorized inviter, invalid `KeyPackage`).
    func inviteMember(
        identity: Identity,
        contextId: String,
        inviteeDid: String,
        inviteeKeyPackage: Data
    ) async throws -> InviteMemberOutcome {
        try await inner.inviteMember(
            identity: identity,
            contextId: contextId,
            inviteeDid: inviteeDid,
            inviteeKeyPackage: inviteeKeyPackage
        )
    }

    /// Forwards to ``Scp/contextLeave`` on ``inner``.
    func contextLeave(handle: ContextHandle, identity: Identity) async throws {
        try await inner.contextLeave(handle: handle, identity: identity)
    }

    /// Forwards to ``Scp/contextMemberCount`` on ``inner``.
    func contextMemberCount(handle: ContextHandle) async -> UInt64? {
        await inner.contextMemberCount(handle: handle)
    }

    /// Forwards to ``Scp/contextMemberDids`` on ``inner``.
    func contextMemberDids(handle: ContextHandle) async -> [String] {
        await inner.contextMemberDids(handle: handle)
    }

    /// Forwards to ``Scp/contextMemberRole`` on ``inner``.
    func contextMemberRole(handle: ContextHandle, did: String) async -> String? {
        await inner.contextMemberRole(handle: handle, did: did)
    }

    /// Reads the genesis member `node_list` `context` committed (spec 05
    /// §5.12.3.5), the governance state's `node_list` in force (§5.13.3),
    /// and `params_hash`.
    ///
    /// - Throws: ``ScpError`` when this instance does not serve the context.
    func contextNodeList(context: Context) async throws -> ContextNodeLists {
        try await contextNodeList(handle: context.handle)
    }

    /// Forwards to ``Scp/contextNodeList`` on ``inner`` and decodes the JSON
    /// text it returns into ``ContextNodeLists``.
    ///
    /// - Throws: ``ScpError`` when this instance does not serve the context.
    func contextNodeList(handle: ContextHandle) async throws -> ContextNodeLists {
        try ContextNodeLists.fromBridge(await inner.contextNodeList(handle: handle))
    }

    /// Forwards to ``Scp/contextSend`` on ``inner``.
    func contextSend(handle: ContextHandle, identity: Identity, payload: Data, spendingUcanJwt: String?) async throws {
        try await inner.contextSend(handle: handle, identity: identity, payload: payload, spendingUcanJwt: spendingUcanJwt)
    }

    /// Reconnects `identity`'s contexts after an offline period, running the
    /// ADR-029 six-phase reconnection protocol for each of `contextIds`
    /// flagged `needsReconnect` (§23.11).
    ///
    /// The driver lives at the FFI relay-client layer (ADR-029
    /// reconnection-driver addendum): it pulls relay-buffered messages via the
    /// `TransportManager` and reaches actor-owned reconnection state through
    /// the `Supervisor`. On success each context's `needsReconnect` flag is
    /// cleared. Each context's offline tier is classified from the
    /// `last_relay_contact` the instance stores for it. A context whose value
    /// is absent or cannot be read is reported `failed` with a `nil` `tier`
    /// and its own `failureCode` (`SCP-TRANS-5102` absent, `SCP-TRANS-5103`
    /// unreadable) and keeps `needsReconnect` set; the other contexts
    /// reconnect. Forwards to ``Scp/contextReconnect`` on ``inner``.
    ///
    /// Catch-up integrity (§9.9.3, §23.7): equivocation where a peer reports
    /// the **same** event count with a **different** Merkle root IS detected
    /// and surfaced (`ReconnectReport.contexts[].equivocationsDetected`).
    /// However, reconnection catch-up does NOT yet verify suffix integrity —
    /// the Merkle consistency proof confirming that fetched events genuinely
    /// extend this member's own history is specified separately. An
    /// equivocating relay that keeps a member perpetually *behind* (never
    /// reaching equal count) is therefore not yet detected on the catch-up
    /// path.
    func reconnect(identity: Identity, contextIds: [String]) async throws -> ReconnectReport {
        try await inner.contextReconnect(identity: identity, contextIds: contextIds)
    }

    /// Forwards to ``Scp/contextSubscribe`` on ``inner``.
    ///
    /// - Throws: ``ScpError/Context(msg:code:)`` with code `"SCP-CTX-2147"` on
    ///   an active context, because the bridge has no path that delivers
    ///   messages yet. The listener is never called.
    func contextSubscribe(handle: ContextHandle, listener: MessageListener) async throws {
        try await inner.contextSubscribe(handle: handle, listener: listener)
    }

    /// Forwards to ``Scp/createGovernanceCheckpoint`` on ``inner``.
    func createGovernanceCheckpoint(handle: ContextHandle, checkpointSeq: UInt64, merkleRootHex: String, eventCount: UInt64, lastEventHashHex: String, stateSnapshotHashHex: String, creatorDid: String, creatorSignatureHex: String) async throws -> String {
        try await inner.createGovernanceCheckpoint(handle: handle, checkpointSeq: checkpointSeq, merkleRootHex: merkleRootHex, eventCount: eventCount, lastEventHashHex: lastEventHashHex, stateSnapshotHashHex: stateSnapshotHashHex, creatorDid: creatorDid, creatorSignatureHex: creatorSignatureHex)
    }

    /// Forwards to ``Scp/economyAntispamEscalatedCost`` on ``inner``.
    func economyAntispamEscalatedCost(contextId: String, senderDid: String, now: UInt64, baseCost: UInt64, thresholdsJson: String, floor: UInt64?, cap: UInt64?) throws -> UInt64 {
        try inner.economyAntispamEscalatedCost(contextId: contextId, senderDid: senderDid, now: now, baseCost: baseCost, thresholdsJson: thresholdsJson, floor: floor, cap: cap)
    }

    /// Forwards to ``Scp/economyAntispamRecord`` on ``inner``.
    func economyAntispamRecord(contextId: String, senderDid: String, timestamp: UInt64) throws {
        try inner.economyAntispamRecord(contextId: contextId, senderDid: senderDid, timestamp: timestamp)
    }

    /// Forwards to ``Scp/economyAntispamVelocity`` on ``inner``.
    func economyAntispamVelocity(contextId: String, senderDid: String, now: UInt64) throws -> UInt64 {
        try inner.economyAntispamVelocity(contextId: contextId, senderDid: senderDid, now: now)
    }

    /// Forwards to ``Scp/economyBudgetGrant`` on ``inner``.
    func economyBudgetGrant(contextId: String, did: String, amount: UInt64) throws {
        try inner.economyBudgetGrant(contextId: contextId, did: did, amount: amount)
    }

    /// Forwards to ``Scp/economyBudgetRecordSpend`` on ``inner``.
    func economyBudgetRecordSpend(contextId: String, did: String, amount: UInt64) throws {
        try inner.economyBudgetRecordSpend(contextId: contextId, did: did, amount: amount)
    }

    /// Forwards to ``Scp/economyBudgetRemaining`` on ``inner``.
    func economyBudgetRemaining(contextId: String, did: String) throws -> UInt64 {
        try inner.economyBudgetRemaining(contextId: contextId, did: did)
    }

    /// Forwards to ``Scp/economyVerifyPaymentReceipts`` on ``inner``.
    ///
    /// Verifies a batch of payment receipts against the configured payment
    /// adapter. Maximum 10,000 receipts per call. Returns a JSON object
    /// `{"all_valid": <bool>, "results": [...]}`; `all_valid` is vacuously
    /// `true` for an empty batch. Each entry's `ok` means the adapter
    /// *responded* — NOT that the payment is valid; scan `valid`/`all_valid`
    /// for payment validity.
    func economyVerifyPaymentReceipts(receiptsJson: String) async throws -> String {
        try await inner.economyVerifyPaymentReceipts(receiptsJson: receiptsJson)
    }

    /// Forwards to ``Scp/evaluateInvitation`` on ``inner``.
    func evaluateInvitation(paramsJson: String, inviterDid: String, identityDid: String, policyJson: String?, spendingJson: String?) throws -> String {
        try inner.evaluateInvitation(paramsJson: paramsJson, inviterDid: inviterDid, identityDid: identityDid, policyJson: policyJson, spendingJson: spendingJson)
    }

    /// Forwards to ``Scp/eventLogCheckpoint`` on ``inner``.
    func eventLogCheckpoint(handle: ContextHandle, identity: Identity, epoch: UInt64) async throws -> Checkpoint {
        try await inner.eventLogCheckpoint(handle: handle, identity: identity, epoch: epoch)
    }

    /// Forwards to ``Scp/eventLogCheckpointByDid`` on ``inner``.
    func eventLogCheckpointByDid(handle: ContextHandle, identity: Identity, did: String, epoch: UInt64) async throws -> Checkpoint {
        try await inner.eventLogCheckpointByDid(handle: handle, identity: identity, did: did, epoch: epoch)
    }

    /// Forwards to ``Scp/eventLogQuery`` on ``inner``.
    func eventLogQuery(handle: ContextHandle, filterJson: String?) async throws -> [Event] {
        try await inner.eventLogQuery(handle: handle, filterJson: filterJson)
    }

    /// Proves `claim` from the bridge's log at the head the claim carries, and
    /// verifies the proof against that head, through ``Scp/eventLogVerify`` on
    /// ``inner``.
    ///
    /// The head comes from the caller, never from the prover: the bridge
    /// proves from its log at `treeSize` and verifies against `root`, and the
    /// returned `verified` is that check (spec 07 §7.3.1; ADR-011 criteria 3
    /// to 5). Throws `SCP-VALID-7022` if `treeSize` exceeds the log,
    /// `leafIndex` is `treeSize` or more, `root` is not 32 bytes of hex, or
    /// the event bytes are not canonical in the log's leaf form;
    /// `SCP-CTX-2150` if an absence claim names an event the log holds; and
    /// `SCP-CTX-2160` if a renumbering prune produced the log.
    func eventLogVerify(handle: ContextHandle, claim: EventClaim) async throws -> Proof {
        try await inner.eventLogVerify(handle: handle, claimJson: claim.json())
    }

    /// Forwards to ``Scp/finalizeClose`` on ``inner``.
    func finalizeClose(handle: ContextHandle) async throws {
        try await inner.finalizeClose(handle: handle)
    }

    /// Forwards to ``Scp/getEconomicPolicy`` on ``inner``.
    func getEconomicPolicy(handle: ContextHandle) throws -> String? {
        try inner.getEconomicPolicy(handle: handle)
    }

    /// Forwards to ``Scp/governanceApprove`` on ``inner``.
    ///
    /// Returns the bridge's JSON after ``checkProposalResponse(_:)`` checks
    /// every name in it, and throws ``ScpError/Context(msg:code:)`` with code
    /// `SCP-GOV-11040` for a status, reason, or outcome this SDK version does
    /// not name.
    func governanceApprove(handle: ContextHandle, voterDid: String, proposalIdHex: String) async throws -> String {
        try checkProposalResponse(
            await inner.governanceApprove(handle: handle, voterDid: voterDid, proposalIdHex: proposalIdHex)
        )
    }

    /// Forwards to ``Scp/governanceExecute`` on ``inner``.
    ///
    /// Executes a previously-approved governance proposal BY ID. The runtime
    /// resolves the authoritative proposal from the context actor's own
    /// quorum-validated governance engine; the caller supplies no proposal,
    /// action, status, or identity. The executor and consequence subject are
    /// resolved from the tracked proposal's proposer.
    ///
    /// Returns the outcome naming which action ran, and throws
    /// ``ScpError/Context(msg:code:)`` with code `SCP-GOV-11040` for an outcome
    /// this SDK version does not name.
    func governanceExecute(handle: ContextHandle, proposalIdHex: String) async throws -> GovernanceActionResult {
        try GovernanceActionResult.fromBridge(
            await inner.governanceExecute(handle: handle, proposalIdHex: proposalIdHex)
        )
    }

    /// Forwards to ``Scp/governanceGetProposal`` on ``inner``.
    func governanceGetProposal(handle: ContextHandle, proposalIdHex: String) async throws -> String {
        try await inner.governanceGetProposal(handle: handle, proposalIdHex: proposalIdHex)
    }

    /// Forwards to ``Scp/governanceListProposals`` on ``inner``.
    func governanceListProposals(handle: ContextHandle) async throws -> String {
        try await inner.governanceListProposals(handle: handle)
    }

    /// Forwards to ``Scp/governancePropose`` on ``inner``.
    ///
    /// `actionJson` is the JSON of a governance action other than a child
    /// context's creation: a child is proposed only through
    /// ``governanceProposeChild(handle:proposerDid:proposal:)`` or, by another
    /// parent, ``governanceCoProposeChild(handle:proposerDid:childParams:)``,
    /// and the bridge refuses a top-level `CreateChildContext`, in any form,
    /// with ``ScpError/Validation(msg:code:)`` code `SCP-CTX-2040`.
    ///
    /// Returns the bridge's JSON after ``checkProposalResponse(_:)`` checks
    /// every name in it, and throws ``ScpError/Context(msg:code:)`` with code
    /// `SCP-GOV-11040` for a status, reason, or outcome this SDK version does
    /// not name.
    func governancePropose(handle: ContextHandle, proposerDid: String, actionJson: String) async throws -> String {
        try checkProposalResponse(
            await inner.governancePropose(handle: handle, proposerDid: proposerDid, actionJson: actionJson)
        )
    }

    /// Forwards to ``Scp/governanceProposeChild(handle:proposerDid:proposal:)``
    /// on ``inner``: proposes creating the child context `proposal` describes
    /// (spec 05 section 5.13.3), with `handle`'s context one of its parents.
    ///
    /// `proposal` is the bridge's own ``ChildContextProposal`` record, whose
    /// `params` the bridge lowers with the function that lowers
    /// ``contextCreate(identity:params:)``'s. The core builds the child's
    /// `child_params` from it, drawing the child's `context_metadata_key`
    /// itself, and derives the action's `match_hash` (section 5.9.1 item 7).
    /// Hand the response's `childParams` to each other parent's proposer,
    /// which passes it to
    /// ``governanceCoProposeChild(handle:proposerDid:childParams:)``.
    ///
    /// - Returns: The response's `proposalId`, `childParams` and `matchHash`.
    ///   `childParams` holds the child's `context_metadata_key` and prints
    ///   redacted.
    /// - Throws: ``ScpError/Validation(msg:code:)`` with `SCP-CTX-2040` when an
    ///   identifier is not in its text form, `SCP-CTX-2048` when the child's
    ///   operators, threshold or leaf operator fail section 5.9.1 check 3, and
    ///   the code ``contextCreate(identity:params:)`` gives a refused `params`;
    ///   ``ScpError/Context(msg:code:)`` with `SCP-CTX-2047` when the child's
    ///   parents omit this context, `SCP-CTX-2029` when the child's ceiling
    ///   holds a capability this context's ceiling does not cover, and
    ///   `SCP-GOV-11040` for a response this SDK version cannot read.
    func governanceProposeChild(
        handle: ContextHandle,
        proposerDid: String,
        proposal: ChildContextProposal
    ) async throws -> ChildProposalResponse {
        try await checkChildProposalResponse(
            inner.governanceProposeChild(handle: handle, proposerDid: proposerDid, proposal: proposal)
        )
    }

    /// Forwards to
    /// ``Scp/governanceCoProposeChild(handle:proposerDid:childParamsHex:)`` on
    /// ``inner``: proposes creating the child whose `child_params` another
    /// parent's proposer handed over (spec 05 section 5.13.3 step 1), with
    /// `handle`'s context one more of its parents.
    ///
    /// - Parameter childParams: The `childParams` of the other parent's
    ///   ``governanceProposeChild(handle:proposerDid:proposal:)`` response, or
    ///   ``ChildParams/init(fromHex:)`` of the hexadecimal that parent's
    ///   proposer sent. It holds the child's `context_metadata_key`.
    /// - Returns: The response's `proposalId`, `childParams` and `matchHash`;
    ///   the `matchHash` equals the first proposer's.
    /// - Throws: ``ScpError/Validation(msg:code:)`` with `SCP-CTX-2048` when the
    ///   bytes fail section 5.9.1 check 3; ``ScpError/Context(msg:code:)`` with
    ///   `SCP-CTX-2047` when the child's parents omit this context,
    ///   `SCP-CTX-2029` when the child's ceiling holds a capability this
    ///   context's ceiling does not cover, and `SCP-GOV-11040` for a response
    ///   this SDK version cannot read.
    func governanceCoProposeChild(
        handle: ContextHandle,
        proposerDid: String,
        childParams: ChildParams
    ) async throws -> ChildProposalResponse {
        try await checkChildProposalResponse(
            inner.governanceCoProposeChild(
                handle: handle, proposerDid: proposerDid, childParamsHex: childParams.toHex()
            )
        )
    }

    /// Forwards to ``Scp/governanceReject`` on ``inner``.
    ///
    /// Returns the bridge's JSON after ``checkProposalResponse(_:)`` checks
    /// every name in it, and throws ``ScpError/Context(msg:code:)`` with code
    /// `SCP-GOV-11040` for a status, reason, or outcome this SDK version does
    /// not name.
    func governanceReject(handle: ContextHandle, voterDid: String, proposalIdHex: String) async throws -> String {
        try checkProposalResponse(
            await inner.governanceReject(handle: handle, voterDid: voterDid, proposalIdHex: proposalIdHex)
        )
    }

    /// Forwards to ``Scp/governanceWithdraw`` on ``inner``.
    ///
    /// Returns the bridge's JSON after ``checkProposalResponse(_:)`` checks
    /// every name in it, and throws ``ScpError/Context(msg:code:)`` with code
    /// `SCP-GOV-11040` for a status, reason, or outcome this SDK version does
    /// not name.
    func governanceWithdraw(handle: ContextHandle, voterDid: String, proposalIdHex: String) async throws -> String {
        try checkProposalResponse(
            await inner.governanceWithdraw(handle: handle, voterDid: voterDid, proposalIdHex: proposalIdHex)
        )
    }

    /// Forwards to ``Scp/handleDeregister`` on ``inner``.
    func handleDeregister(discoveryContextId: String, handle: String, did: String) throws -> String {
        try inner.handleDeregister(discoveryContextId: discoveryContextId, handle: handle, did: did)
    }

    /// Forwards to ``Scp/handleLookup`` on ``inner``.
    func handleLookup(discoveryContextId: String, handle: String, typeFilter: String?) throws -> String {
        try inner.handleLookup(discoveryContextId: discoveryContextId, handle: handle, typeFilter: typeFilter)
    }

    /// Forwards to ``Scp/handleRegister`` on ``inner``.
    func handleRegister(discoveryContextId: String, handle: String, targetJson: String, registrantDid: String, description: String?, tags: [String]?) throws -> String {
        try inner.handleRegister(discoveryContextId: discoveryContextId, handle: handle, targetJson: targetJson, registrantDid: registrantDid, description: description, tags: tags)
    }

    /// Forwards to ``Scp/identityAttestDevice`` on ``inner``.
    func identityAttestDevice(identity: Identity) async throws -> String {
        try await inner.identityAttestDevice(identity: identity)
    }

    /// Forwards to ``Scp/identityCreate`` on ``inner``, sending
    /// `custody.rawValue`.
    ///
    /// `custody` is required and typed (``CustodyType``): the caller names the
    /// key store, and the compiler rejects a string outside the custody request
    /// vocabulary (spec section 3.2.2). ``CustodyType/osKeystore`` throws
    /// `SCP-IDENT-1003`, because only a `KeyCustodyProvider` reaches the host
    /// key store; pass one to ``identityCreateWithCustody(provider:)``.
    ///
    /// The method sends the bridge no testing seed. Spec section 3.2.2 gives
    /// a seed with either ``CustodyType`` case `SCP-VALID-7009`, because only
    /// the testing-build in-memory key store takes a seed, and a test reaches
    /// that store outside ``CustodyType`` (ADR-048, amended 2026-10-11).
    func identityCreate(custody: CustodyType) async throws -> Identity {
        try await inner.identityCreate(custody: custody.rawValue, testingSeed: nil)
    }

    /// Forwards to ``Scp/identityCreateLinkAttestation`` on ``inner``.
    func identityCreateLinkAttestation(identity: Identity, platform: String, handle: String, proof: String, verificationMethod: String, platformId: String?) async throws -> String {
        try await inner.identityCreateLinkAttestation(identity: identity, platform: platform, handle: handle, proof: proof, verificationMethod: verificationMethod, platformId: platformId)
    }

    /// Forwards to ``Scp/identityCreateWithAgentKey`` on ``inner``, sending
    /// `custody.rawValue`.
    ///
    /// `custody` is required and typed (``CustodyType``): the caller names the
    /// key store, and the compiler rejects a string outside the custody request
    /// vocabulary (spec section 3.2.2). ``CustodyType/osKeystore`` throws
    /// `SCP-IDENT-1003`, because only a `KeyCustodyProvider` reaches the host
    /// key store.
    func identityCreateWithAgentKey(custody: CustodyType) async throws -> Identity {
        try await inner.identityCreateWithAgentKey(custody: custody.rawValue)
    }

    /// Forwards to ``Scp/identityCreateWithCustody`` on ``inner``: the
    /// `os_keystore` custody request (spec section 3.2.2). The identity it
    /// returns reports `"os_keystore"` from `custodyType()`.
    func identityCreateWithCustody(provider: KeyCustodyProvider) async throws -> Identity {
        try await inner.identityCreateWithCustody(provider: provider)
    }

    /// Forwards to ``Scp/identityExecuteCustodyMigration`` on ``inner``.
    func identityExecuteCustodyMigration(did: String, target: String, contextIds: [String]) throws -> String {
        try inner.identityExecuteCustodyMigration(did: did, target: target, contextIds: contextIds)
    }

    /// Forwards to ``Scp/identityExecuteRecovery`` on ``inner``.
    ///
    /// Fails closed (#2240): the §9.12 recovery WIRE is not yet built (Part B,
    /// pending human sign-off), so the bridge throws a typed `SCP-IDENT-1022`
    /// error ("recovery backend not configured — provide a real backend via SDK
    /// layer") rather than fabricating a success. A `did` this instance does not
    /// host is rejected with `SCP-IDENT-1020`, and an unknown `tier`
    /// ("agent", "active_signing", or "identity_key") with `SCP-IDENT-1021`,
    /// before the fail-closed return.
    func identityExecuteRecovery(did: String, tier: String, contextIds: [String]) throws -> String {
        try inner.identityExecuteRecovery(did: did, tier: tier, contextIds: contextIds)
    }

    /// Forwards to ``Scp/identityLinkAttestations`` on ``inner``.
    func identityLinkAttestations(did: String) throws -> String {
        try inner.identityLinkAttestations(did: did)
    }

    /// Forwards to ``Scp/identityLoad`` on ``inner``.
    ///
    /// An identity created with ``identityCreateWithCustody(provider:)``
    /// loads only through ``identityLoadWithCustody(did:provider:)``, which
    /// takes its provider: this throws `SCP-IDENT-1003` for one (spec
    /// section 17.3).
    func identityLoad(did: String) async throws -> Identity {
        try await inner.identityLoad(did: did)
    }

    /// Forwards to ``Scp/identityLoadWithCustody`` on ``inner``: loads an
    /// identity created with ``identityCreateWithCustody(provider:)`` on this
    /// instance's storage, in this process or an earlier one, with the same
    /// `provider` (spec section 17.3). The identity's keys, including keys
    /// its custody minted earlier, sign through `provider`.
    ///
    /// - Throws: ``ScpError`` `SCP-STORAGE-8000` when this instance's storage
    ///   does not persist; `SCP-IDENT-1002` when the storage holds no entry
    ///   for `did`; `SCP-IDENT-1009` when the entry does not decode or names
    ///   another DID; `SCP-IDENT-1008` while this instance already holds the
    ///   identity loaded, or when `provider`'s identity key does not derive
    ///   `did`.
    func identityLoadWithCustody(did: String, provider: KeyCustodyProvider) async throws -> Identity {
        try await inner.identityLoadWithCustody(did: did, provider: provider)
    }

    /// Forwards to ``Scp/identityMigrate`` on ``inner``.
    func identityMigrate(identity: Identity) async throws -> Identity {
        try await inner.identityMigrate(identity: identity)
    }

    /// Forwards to ``Scp/identityRemoveLinkAttestation`` on ``inner``.
    func identityRemoveLinkAttestation(did: String, attestationId: String) -> Bool {
        inner.identityRemoveLinkAttestation(did: did, attestationId: attestationId)
    }

    /// Forwards to ``Scp/identityRemove`` on ``inner``.
    ///
    /// Removes the DID from this instance's SCP-side identity registry.
    /// Idempotent — succeeds silently when the DID is a syntactically valid
    /// DID not present in the registry.
    ///
    /// - Throws: ``ScpError`` when `did` is not a syntactically valid DID,
    ///   mirroring the PyO3 reference bridge's `identity_remove`.
    func identityRemove(did: String) throws {
        try inner.identityRemove(did: did)
    }

    /// Forwards to ``Scp/identityRemoveIfPresent`` on ``inner``.
    ///
    /// Returns `true` if the identity was found and removed, `false` if the
    /// DID was not in the registry.
    ///
    /// - Throws: ``ScpError`` when `did` is not a syntactically valid DID,
    ///   mirroring the PyO3 reference bridge's `identity_remove_if_present`.
    func identityRemoveIfPresent(did: String) throws -> Bool {
        try inner.identityRemoveIfPresent(did: did)
    }

    // `identityResolve` and `identityVerifyDeviceAttestation` moved to
    // UniFFI-generated free top-level functions under ADR-048 §1 + §7 Swift
    // bullet. Call them directly:
    //   `try await identityResolve(did:)`
    //   `try await identityVerifyDeviceAttestation(did:tokenBase64:)`

    /// Verifies an identity link attestation per spec §3.5.4.
    ///
    /// Forwards to ``Scp/identityVerifyLinkAttestation`` on ``inner``, which
    /// resolves an issuer's DID document through this instance's resolver
    /// before any signature check (§3.5.4 step 1). GitHub issue #2335
    /// finding 2 recorded the earlier route through the UniFFI free function
    /// of that same name, which reaches no bridge instance and now declines
    /// with `SCP-IDENT-1060`.
    ///
    /// `issuerPublicKeyHex` states which key a caller believes belongs to this
    /// issuer; this method checks that statement against an issuer's resolved
    /// document rather than trusting it.
    ///
    /// `referenceProof` reports what this caller did about a class 2
    /// (`signed_post` / `dns_record`) proof resource, per §3.5.4 Class 2 step
    /// 2. `"confirmed"` reports that this caller fetched the resource
    /// `evidence.proof` names and found in it what step 2 requires (this
    /// issuer's DID, plus the nonce for `signed_post`), which yields a `true`
    /// or a `false`. `"not_fetched"` reports that this caller fetched nothing,
    /// which raises `SCP-IDENT-1062` for a class 2 attestation. A class 1
    /// (`did_control`) attestation ignores this argument. Any other string
    /// raises `SCP-IDENT-1044`.
    func identityVerifyLinkAttestation(
        attestationJson: String,
        issuerPublicKeyHex: String,
        referenceProof: String
    ) async throws -> Bool {
        try await inner.identityVerifyLinkAttestation(
            attestationJson: attestationJson,
            issuerPublicKeyHex: issuerPublicKeyHex,
            referenceProof: referenceProof
        )
    }

    /// Forwards to ``Scp/isLocalDid`` on ``inner``.
    func isLocalDid(did: String) async -> Bool {
        await inner.isLocalDid(did: did)
    }

    /// Forwards to ``Scp/mcpClientConnectSse`` on ``inner``.
    func mcpClientConnectSse(url: String, authToken: String?) async throws -> String {
        try await inner.mcpClientConnectSse(url: url, authToken: authToken)
    }

    /// Forwards to ``Scp/mcpClientConnectStdio`` on ``inner``.
    ///
    /// `command[0]` is validated against THIS instance's stdio allowlist
    /// (per-instance — disabling enforcement on another ``SCP`` does not
    /// affect this one). To permit a binary not in the default allowlist,
    /// call ``mcpConfigureStdioAllowlist(additionalBinaries:)`` first; use
    /// ``mcpGetStdioAllowlist()`` to inspect the current state.
    func mcpClientConnectStdio(command: [String]) async throws -> String {
        try await inner.mcpClientConnectStdio(command: command)
    }

    /// Forwards to ``Scp/mcpClientDisconnect`` on ``inner``.
    func mcpClientDisconnect(handle: String) async throws {
        try await inner.mcpClientDisconnect(handle: handle)
    }

    /// Forwards to ``Scp/mcpClientInvoke`` on ``inner``.
    func mcpClientInvoke(handle: String, outletName: String, inputJson: String, contextId: String, invokerDid: String) async throws -> McpInvokeResult {
        try await inner.mcpClientInvoke(handle: handle, outletName: outletName, inputJson: inputJson, contextId: contextId, invokerDid: invokerDid)
    }

    /// Forwards to ``Scp/mcpClientListTools`` on ``inner``.
    func mcpClientListTools(handle: String) async throws -> [McpOutletInfo] {
        try await inner.mcpClientListTools(handle: handle)
    }

    /// Forwards to ``Scp/mcpConfigureStdioAllowlist`` on ``inner``.
    func mcpConfigureStdioAllowlist(additionalBinaries: [String]) throws {
        try inner.mcpConfigureStdioAllowlist(additionalBinaries: additionalBinaries)
    }

    /// Disable this instance's stdio allowlist (unrestricted mode).
    ///
    /// After calling this, **any** binary may be spawned by
    /// ``mcpClientConnectStdio`` on this ``SCP``. Other instances are
    /// unaffected. Pass ``iTrustAllCommands: true`` to confirm
    /// acknowledgement of the security implication; the call also emits
    /// an `os_log` / `print` warning for operator audit.
    func mcpDisableStdioAllowlist(iTrustAllCommands: Bool = false) throws {
        guard iTrustAllCommands else {
            throw ScpError.Validation(
                msg: "Disabling the stdio allowlist allows any binary to be spawned by this SCP instance. Pass iTrustAllCommands: true to confirm.",
                code: "SCP-MCP-10010"
            )
        }
        print("[scp] MCP stdio allowlist enforcement disabled — arbitrary subprocess spawning is now permitted on this instance")
        try inner.mcpDisableStdioAllowlist()
    }

    /// Forwards to ``Scp/mcpGetStdioAllowlist`` on ``inner``.
    func mcpGetStdioAllowlist() throws -> McpAllowlistState {
        try inner.mcpGetStdioAllowlist()
    }

    /// Forwards to ``Scp/mcpResetStdioAllowlist`` on ``inner``.
    func mcpResetStdioAllowlist() throws {
        try inner.mcpResetStdioAllowlist()
    }

    /// Forwards to ``Scp/mcpServerCreate`` on ``inner``.
    func mcpServerCreate(config: McpServerConfig) async throws -> String {
        try await inner.mcpServerCreate(config: config)
    }

    /// Forwards to ``Scp/mcpServerStop`` on ``inner``.
    func mcpServerStop(handle: String) async throws {
        try await inner.mcpServerStop(handle: handle)
    }

    /// Forwards to ``Scp/migrationState`` on ``inner``.
    func migrationState(handle: ContextHandle) async throws -> String? {
        try await inner.migrationState(handle: handle)
    }

    /// Forwards to ``Scp/nodeStartInMemory`` on ``inner``.
    func nodeStartInMemory(identity: Identity?) async throws -> NodeHandle {
        try await inner.nodeStartInMemory(identity: identity)
    }

    /// Forwards to ``Scp/nodeStartLocal`` on ``inner``.
    func nodeStartLocal(dataDir: String, identity: Identity?, passphrase: String?) async throws -> NodeHandle {
        try await inner.nodeStartLocal(dataDir: dataDir, identity: identity, passphrase: passphrase)
    }

    /// Forwards to ``Scp/petnameApplyEvent`` on ``inner``.
    func petnameApplyEvent(ownerDid: String, eventJson: String) throws {
        try inner.petnameApplyEvent(ownerDid: ownerDid, eventJson: eventJson)
    }

    /// Forwards to ``Scp/petnameContextCount`` on ``inner``.
    func petnameContextCount(ownerDid: String) throws -> UInt32 {
        try inner.petnameContextCount(ownerDid: ownerDid)
    }

    /// Forwards to ``Scp/petnameDidCount`` on ``inner``.
    func petnameDidCount(ownerDid: String) throws -> UInt32 {
        try inner.petnameDidCount(ownerDid: ownerDid)
    }

    /// Forwards to ``Scp/petnameGetForContext`` on ``inner``.
    func petnameGetForContext(ownerDid: String, contextId: String) throws -> String? {
        try inner.petnameGetForContext(ownerDid: ownerDid, contextId: contextId)
    }

    /// Forwards to ``Scp/petnameGetForDid`` on ``inner``.
    func petnameGetForDid(ownerDid: String, targetDid: String) throws -> String? {
        try inner.petnameGetForDid(ownerDid: ownerDid, targetDid: targetDid)
    }

    /// Forwards to ``Scp/petnameRemove`` on ``inner``.
    func petnameRemove(ownerDid: String, targetDid: String) throws {
        try inner.petnameRemove(ownerDid: ownerDid, targetDid: targetDid)
    }

    /// Forwards to ``Scp/petnameRemoveContext`` on ``inner``.
    func petnameRemoveContext(ownerDid: String, contextId: String) throws {
        try inner.petnameRemoveContext(ownerDid: ownerDid, contextId: contextId)
    }

    /// Forwards to ``Scp/petnameResolveContext`` on ``inner``.
    func petnameResolveContext(ownerDid: String, name: String) throws -> String {
        try inner.petnameResolveContext(ownerDid: ownerDid, name: name)
    }

    /// Forwards to ``Scp/petnameResolveDid`` on ``inner``.
    func petnameResolveDid(ownerDid: String, name: String) throws -> String {
        try inner.petnameResolveDid(ownerDid: ownerDid, name: name)
    }

    /// Forwards to ``Scp/petnameSet`` on ``inner``.
    func petnameSet(ownerDid: String, targetDid: String, name: String) throws {
        try inner.petnameSet(ownerDid: ownerDid, targetDid: targetDid, name: name)
    }

    /// Forwards to ``Scp/petnameSetContext`` on ``inner``.
    func petnameSetContext(ownerDid: String, contextId: String, name: String) throws {
        try inner.petnameSetContext(ownerDid: ownerDid, contextId: contextId, name: name)
    }

    /// Forwards to ``Scp/provenanceAttach`` on ``inner``.
    func provenanceAttach(sourceContextId: String, sourceType: String, memoryScopeStr: String, members: [String], targetContextId: String, actorDid: String, existingChainDepth: UInt8?) throws -> String {
        try inner.provenanceAttach(sourceContextId: sourceContextId, sourceType: sourceType, memoryScopeStr: memoryScopeStr, members: members, targetContextId: targetContextId, actorDid: actorDid, existingChainDepth: existingChainDepth)
    }

    /// Forwards to ``Scp/registerLocalDid`` on ``inner``.
    func registerLocalDid(did: String) async throws {
        try await inner.registerLocalDid(did: did)
    }

    /// Forwards to ``Scp/relayStartInMemory`` on ``inner``.
    func relayStartInMemory() async throws -> RelayHandle {
        try await inner.relayStartInMemory()
    }

    /// Forwards to ``Scp/relayStartLocal`` on ``inner``.
    func relayStartLocal(dataDir: String) async throws -> RelayHandle {
        try await inner.relayStartLocal(dataDir: dataDir)
    }

    /// Reserves a pooled MLS `KeyPackage` under the joiner's own identity for a
    /// spawn-from-Welcome join (ADR-049 Phase 2J).
    ///
    /// The join-side peer of ``Context/create(scp:identity:params:)``: a node
    /// that intends to JOIN by receiving a Welcome first reserves a single-use
    /// `KeyPackage` under its OWN identity. Only the PUBLIC
    /// ``ReservedKeyPackage/keyPackagePublic`` bytes cross the FFI boundary —
    /// the joiner's private signer state never leaves the native core. Hand
    /// those public bytes to the context creator (out of band); the creator
    /// seals a signed invitation bundle addressed to this reservation via
    /// ``inviteMember(identity:contextId:inviteeDid:inviteeKeyPackage:)``,
    /// then you pass ``ReservedKeyPackage/reservationId`` and the
    /// ``SealedInvitation`` to
    /// ``Context/joinFromWelcome(scp:identity:sealed:reservationId:)``.
    ///
    /// The canonical reserve → invite → join happy path:
    ///
    /// ```swift
    /// // Joiner reserves a single-use KeyPackage under its own identity.
    /// let reservation = try await scp.reserveKeyPackage(identity: joiner)
    ///
    /// // Hand `reservation.keyPackagePublic` to the creator out of band. The
    /// // creator seals a signed invitation bundle for it via `inviteMember`,
    /// // then destructures the native `.sealed` outcome to recover the
    /// // `SealedInvitation` and hands it back:
    /// guard case let .sealed(bundle, _) = outcome else { return }
    ///
    /// // Joiner opens the sealed bundle and stands up a send-capable context.
    /// let ctx = try await Context.joinFromWelcome(
    ///     scp: scp,
    ///     identity: joiner,
    ///     sealed: bundle,
    ///     reservationId: reservation.reservationId
    /// )
    /// ```
    ///
    /// - Parameter identity: The joiner's own ``Identity``. MUST be a
    ///   locally-custodied identity holding retained key material (the same
    ///   trust model as ``Context/create(scp:identity:params:)``); a DID-only
    ///   handle from ``identityLoad(did:)`` fails closed with
    ///   ``ScpError/Identity(msg:code:)`` code `"SCP-IDENT-1054"`. Rejected with
    ///   `"SCP-PERM-3030"` if it was not minted by this ``SCP`` instance.
    /// - Returns: The opaque ``ReservedKeyPackage`` — the `reservationId` lookup
    ///   key plus the PUBLIC `keyPackagePublic` MLS `KeyPackage` bytes.
    /// - Throws: ``ScpError/Identity(msg:code:)`` if the identity is not locally
    ///   custodied, or ``ScpError/Context(msg:code:)`` if the reservation fails.
    func reserveKeyPackage(identity: Identity) async throws -> ReservedKeyPackage {
        try await inner.reserveKeyPackage(identity: identity)
    }

    /// Forwards to ``Scp/restoreAllContexts`` on ``inner``.
    func restoreAllContexts() async throws -> String {
        try await inner.restoreAllContexts()
    }

    /// Forwards to ``Scp/restoreContext`` on ``inner``.
    func restoreContext(contextId: String) async throws {
        try await inner.restoreContext(contextId: contextId)
    }

    /// Forwards to ``Scp/scopeDeregister`` on ``inner``.
    func scopeDeregister(scopeContextId: String, name: String, did: String) throws -> String {
        try inner.scopeDeregister(scopeContextId: scopeContextId, name: name, did: did)
    }

    /// Forwards to ``Scp/scopeLookup`` on ``inner``.
    func scopeLookup(scopeContextId: String, name: String) throws -> String {
        try inner.scopeLookup(scopeContextId: scopeContextId, name: name)
    }

    /// Forwards to ``Scp/scopeRegister`` on ``inner``.
    func scopeRegister(scopeContextId: String, name: String, targetContextId: String, relayUrls: [String], registrantDid: String, description: String?, tags: [String]?) throws -> String {
        try inner.scopeRegister(scopeContextId: scopeContextId, name: name, targetContextId: targetContextId, relayUrls: relayUrls, registrantDid: registrantDid, description: description, tags: tags)
    }

    /// Forwards to ``Scp/scpidSign`` on ``inner``.
    ///
    /// `signedAtOverride` is a testing-only parameter for the ADR-046
    /// cross-bridge parity harness; pass `nil` from production callers.
    /// Production builds reject non-`nil` values with `SCP-VALID-7008`.
    func scpidSign(identity: Identity, signingKeyId: String, challengeJson: String, signedAtOverride: UInt64? = nil) throws -> String {
        try inner.scpidSign(identity: identity, signingKeyId: signingKeyId, challengeJson: challengeJson, signedAtOverride: signedAtOverride)
    }

    /// Forwards to ``Scp/scpidVerify`` on ``inner``.
    func scpidVerify(responseJson: String, challengeJson: String) throws -> String {
        try inner.scpidVerify(responseJson: responseJson, challengeJson: challengeJson)
    }

    /// Forwards to ``Scp/setEconomicPolicy`` on ``inner``.
    func setEconomicPolicy(handle: ContextHandle, policyJson: String) throws {
        try inner.setEconomicPolicy(handle: handle, policyJson: policyJson)
    }

    // `syncClassifyOffline`, `syncClassifyOfflineCustom`, and `syncGetPolicy`
    // moved to UniFFI-generated free top-level functions under
    // ADR-048 §1 + §7 Swift bullet. Call them directly:
    //   `syncClassifyOffline(lastRelayContact:now:)`
    //   `syncClassifyOfflineCustom(lastRelayContact:now:tier1ThresholdSecs:tier2ThresholdSecs:)`
    //   `syncGetPolicy()`

    /// Forwards to ``Scp/tombstoneMigratedContext`` on ``inner``.
    func tombstoneMigratedContext(handle: ContextHandle) async throws {
        try await inner.tombstoneMigratedContext(handle: handle)
    }

    /// Forwards to ``Scp/transportConnect`` on ``inner``.
    func transportConnect(relayUrl: String) async throws -> TransportManager {
        try await inner.transportConnect(relayUrl: relayUrl)
    }

    /// Forwards to ``Scp/transportDisconnect`` on ``inner``.
    func transportDisconnect(manager: TransportManager) async throws {
        try await inner.transportDisconnect(manager: manager)
    }

    /// Forwards to ``Scp/transportStatus`` on ``inner``.
    func transportStatus(manager: TransportManager) async throws -> TransportStatus {
        try await inner.transportStatus(manager: manager)
    }

    /// Forwards to ``Scp/transportManagerStatus`` on ``inner``: the status
    /// with no ``TransportManager`` handle, which reports `connected` as
    /// whether this instance has a transport attached and leaves `relayUrl`
    /// and `latencyMs` nil (ADR-048 section 7a).
    func transportManagerStatus() async throws -> TransportStatus {
        try await inner.transportManagerStatus()
    }

    // `trustQueryScore` moved to a UniFFI-generated free top-level function
    // under ADR-048 §1 + §7 Swift bullet. Call it directly:
    //   `try trustQueryScore(did:contextId:)`
    // `trustVerifyAttestation(contextId:attestation:)` lives in Trust.swift.

    /// Forwards to ``Scp/trustRespondToChallenge`` on ``inner``. Prefer the
    /// typed overload in `Trust.swift` (ADR-058).
    func trustRespondToChallenge(
        subject: Identity,
        requestJson: String,
        outputsJson: String,
        attempt: UInt32
    ) async throws -> String {
        try await inner.trustRespondToChallenge(
            subject: subject,
            requestJson: requestJson,
            outputsJson: outputsJson,
            attempt: attempt
        )
    }

    /// Forwards to ``Scp/trustGradeResponse`` on ``inner``. Prefer the typed
    /// overload in `Trust.swift` (ADR-058), which returns a ``GradedChallenge``.
    func trustGradeResponse(
        verifier: Identity,
        requestJson: String,
        responseJson: String
    ) async throws -> ChallengeGradeResult {
        try await inner.trustGradeResponse(
            verifier: verifier,
            requestJson: requestJson,
            responseJson: responseJson
        )
    }

    /// Forwards to ``Scp/ucanDelegate`` on ``inner``.
    ///
    /// `caveats` is the child's invocation-caveats overlay (spec 07 §7.3.8,
    /// "Caller-supplied caveats at mint"): each field it sets replaces the
    /// parent's value and must narrow it, and each field it leaves `nil`
    /// inherits the parent's value.
    func ucanDelegate(
        handle: ContextHandle,
        delegatorDid: String,
        delegateeDid: String,
        parentToken: String,
        capabilities: [String],
        caveats: InvocationCaveats? = nil
    ) async throws -> UcanToken {
        try await inner.ucanDelegate(
            handle: handle,
            delegatorDid: delegatorDid,
            delegateeDid: delegateeDid,
            parentToken: parentToken,
            capabilities: capabilities,
            caveats: caveats
        )
    }

    /// Forwards to ``Scp/ucanMint`` on ``inner``.
    ///
    /// `caveats` is the invocation-caveat set the root token signs into its
    /// `nb` (spec 07 §7.3.8, "Caller-supplied caveats at mint"); a set that
    /// breaks a mint limit throws `SCP-OUTLET-6114`.
    func ucanMint(
        handle: ContextHandle,
        memberDid: String,
        capabilities: [String],
        proofs: [String]?,
        caveats: InvocationCaveats? = nil
    ) async throws -> UcanToken {
        try await inner.ucanMint(
            handle: handle,
            memberDid: memberDid,
            capabilities: capabilities,
            proofs: proofs,
            caveats: caveats
        )
    }

    /// Forwards to ``Scp/ucanRevoke`` on ``inner``, which refuses every
    /// revocation: a revocation travels as a Commit carrying a `TokenRevoked`
    /// leaf, and no code builds that Commit until SCP-055. Throws
    /// `ScpError.Context` with `SCP-CTX-2023` when the context is not active,
    /// and otherwise `ScpError.Permission` with `SCP-PERM-3031`; nothing is
    /// revoked.
    func ucanRevoke(handle: ContextHandle, token: String, revokerDid: String) async throws {
        try await inner.ucanRevoke(handle: handle, token: token, revokerDid: revokerDid)
    }

    /// Forwards to ``Scp/ucanValidate`` on ``inner``.
    ///
    /// `presentingAgentDid` is REQUIRED: the bridge fails closed on an absent
    /// presenter rather than defaulting to the token's own `aud` (which would
    /// make the audience check the tautology `aud == aud` and inflate trust).
    func ucanValidate(handle: ContextHandle, token: String, capability: String, presentingAgentDid: String, proofTokens: [String]?) async throws {
        try await inner.ucanValidate(handle: handle, token: token, capability: capability, presentingAgentDid: presentingAgentDid, proofTokens: proofTokens)
    }

    /// Forwards to ``Scp/checkCapabilityRequirements`` on ``inner``. Prefer the
    /// typed overload in `Trust.swift` (ADR-058), which serializes typed
    /// ``ChallengeVerification`` values.
    func checkCapabilityRequirements(
        contextId: String,
        subjectDid: String,
        agentCapabilitiesJson: String,
        challengeVerificationsJson: String
    ) async throws {
        try await inner.checkCapabilityRequirements(
            contextId: contextId,
            subjectDid: subjectDid,
            agentCapabilitiesJson: agentCapabilitiesJson,
            challengeVerificationsJson: challengeVerificationsJson
        )
    }

    // `verifyParticipationRequirements` is a UniFFI-generated free top-level
    // function (ADR-048 §1 + §7 Swift bullet, §7.3.2.1). The SDK also exposes a
    // typed free-function overload in `Trust.swift` (ADR-058) that takes typed
    // `RequireParticipation` / `ParticipationProfile` values and serializes them
    // to the serde wire shape internally — prefer it over hand-rolled JSON:
    //   `try verifyParticipationRequirements(expectedSubject:requirements:profiles:)`
    // (`expectedSubject` binds the accounting to the agent being admitted; a
    // genuine profile minted for another subject cannot admit this agent). See
    // that wrapper's doc-comment for the full authenticity-is-not-authorization
    // caveat.
}

/// The forwarders behind `ctx.outlets` (``OutletNamespace``,
/// ``SessionsNamespace``, ``OffersNamespace``, ``StreamingSagaHandle``) and
/// behind ``Context/recoverStreamingSagaTruncatedClose(sagaId:callerDid:)``.
/// They are internal: the namespace method, or that `Context` method, is each
/// operation's one public shape.
extension SCP {
    /// Forwards to ``Scp/outletRegister`` on ``inner``, which throws
    /// `SCP-OUTLET-6036` after validating until SCP-342 builds the outlet Commit.
    func outletRegister(handle: ContextHandle, definition: OutletDefinition) async throws -> String {
        try await inner.outletRegister(handle: handle, definition: definition)
    }

    /// Forwards to ``Scp/outletUpdate`` on ``inner``, which throws
    /// `SCP-OUTLET-6036` after validating, before any name lookup, until
    /// SCP-342 builds the outlet Commit.
    func outletUpdate(handle: ContextHandle, definition: OutletDefinition) async throws -> String {
        try await inner.outletUpdate(handle: handle, definition: definition)
    }

    /// Forwards to ``Scp/outletDeregister`` on ``inner``, which throws
    /// `SCP-OUTLET-6036` after validating the identifier, before any lookup,
    /// until SCP-342 builds the outlet Commit.
    func outletDeregister(handle: ContextHandle, outletId: String) async throws {
        try await inner.outletDeregister(handle: handle, outletId: outletId)
    }

    /// Forwards to ``Scp/outletGet`` on ``inner``: the registration terms
    /// JSON of one outlet the context holds, or `SCP-OUTLET-6002`.
    func outletGet(handle: ContextHandle, outletId: String) async throws -> String {
        try await inner.outletGet(handle: handle, outletId: outletId)
    }

    /// Forwards to ``Scp/outletList`` on ``inner``: one registration terms
    /// JSON per outlet the context holds.
    func outletList(handle: ContextHandle) async throws -> [String] {
        try await inner.outletList(handle: handle)
    }

    /// Forwards to ``Scp/outletVerify`` on ``inner``.
    func outletVerify(handle: ContextHandle, outletId: String) async throws -> OutletVerificationResult {
        try await inner.outletVerify(handle: handle, outletId: outletId)
    }

    // swiftlint:disable function_parameter_count
    /// Forwards to ``Scp/outletInvokeCrossContextSaga`` on ``inner``.
    func outletInvokeCrossContextSaga(
        sourceHandle: ContextHandle,
        targetContextId: String,
        callerDid: String,
        outletRegistrationId: String,
        inputJson: String,
        assertedNonceHex: String,
        timestampMs: UInt64,
        chainDepth: UInt8,
        ucanProofId: String?
    ) async throws -> SagaResult {
        try await inner.outletInvokeCrossContextSaga(
            sourceHandle: sourceHandle,
            targetContextId: targetContextId,
            callerDid: callerDid,
            outletRegistrationId: outletRegistrationId,
            inputJson: inputJson,
            assertedNonceHex: assertedNonceHex,
            timestampMs: timestampMs,
            chainDepth: chainDepth,
            ucanProofId: ucanProofId
        )
    }

    /// Forwards to ``Scp/outletStreamingSagaOpen`` on ``inner`` (§6.2.4 / §5.4.5
    /// cross-context streaming saga, SCP-OUT-047). Returns the durable `sagaId`
    /// promptly at the Commit-transition.
    func outletStreamingSagaOpen(
        sourceHandle: ContextHandle,
        targetContextId: String,
        callerDid: String,
        outletRegistrationId: String,
        inputJson: String,
        assertedNonceHex: String,
        timestampMs: UInt64,
        chainDepth: UInt8,
        ucanToken: String,
        proofTokens: [String]?,
        ucanProofId: String?,
        timeoutMs: UInt32?,
        estimatedChunkCount: UInt32?
    ) async throws -> String {
        try await inner.outletStreamingSagaOpen(
            sourceHandle: sourceHandle,
            targetContextId: targetContextId,
            callerDid: callerDid,
            outletRegistrationId: outletRegistrationId,
            inputJson: inputJson,
            assertedNonceHex: assertedNonceHex,
            timestampMs: timestampMs,
            chainDepth: chainDepth,
            authority: OutletStreamAuthority(
                ucanToken: ucanToken,
                proofTokens: proofTokens,
                ucanProofId: ucanProofId
            ),
            timeoutMs: timeoutMs,
            estimatedChunkCount: estimatedChunkCount
        )
    }

    // swiftlint:enable function_parameter_count

    /// Forwards to ``Scp/outletStreamingSagaPollNext`` on ``inner``. Returns the
    /// JSON-serialized `OutletStreamChunk` bytes, or `nil` at the terminal.
    func outletStreamingSagaPollNext(sagaId: String) async throws -> Data? {
        try await inner.outletStreamingSagaPollNext(sagaId: sagaId)
    }

    /// Forwards to ``Scp/outletStreamingSagaRecoverTruncatedClose`` on
    /// ``inner``. ``Context/recoverStreamingSagaTruncatedClose(sagaId:callerDid:)``
    /// is the operation's one public shape.
    func outletStreamingSagaRecoverTruncatedClose(sagaId: String, callerDid: String) async throws {
        try await inner.outletStreamingSagaRecoverTruncatedClose(sagaId: sagaId, callerDid: callerDid)
    }

    /// Forwards to ``Scp/outletSessionCreate`` on ``inner``.
    func outletSessionCreate(handle: ContextHandle, outletId: String, sourceContextId: String, ttlSeconds: UInt64?) async throws -> String {
        try await inner.outletSessionCreate(handle: handle, outletId: outletId, sourceContextId: sourceContextId, ttlSeconds: ttlSeconds)
    }

    /// Forwards to ``Scp/outletSessionInvoke`` on ``inner``.
    func outletSessionInvoke(handle: ContextHandle, sessionId: String, inputJson: String, identity: Identity, ucanToken: String, proofTokens: [String]?) async throws -> String {
        try await inner.outletSessionInvoke(handle: handle, sessionId: sessionId, inputJson: inputJson, identity: identity, ucanToken: ucanToken, proofTokens: proofTokens)
    }

    /// Forwards to ``Scp/outletSessionClose`` on ``inner``.
    func outletSessionClose(handle: ContextHandle, sessionId: String) async throws {
        try await inner.outletSessionClose(handle: handle, sessionId: sessionId)
    }

    /// Forwards to ``Scp/outletInterfaceExpose`` on ``inner``.
    func outletInterfaceExpose(handle: ContextHandle, outletId: String, targetContextId: String, rateLimitJson: String?) async throws -> String {
        try await inner.outletInterfaceExpose(handle: handle, outletId: outletId, targetContextId: targetContextId, rateLimitJson: rateLimitJson)
    }

    /// Forwards to ``Scp/outletInterfaceAccept`` on ``inner``.
    func outletInterfaceAccept(handle: ContextHandle, interfaceJson: String) async throws -> String {
        try await inner.outletInterfaceAccept(handle: handle, interfaceJson: interfaceJson)
    }

    /// Forwards to ``Scp/outletInterfaceRevoke`` on ``inner``.
    func outletInterfaceRevoke(handle: ContextHandle, interfaceIdHex: String) async throws -> String {
        try await inner.outletInterfaceRevoke(handle: handle, interfaceIdHex: interfaceIdHex)
    }

    /// Forwards to ``Scp/outletInterfaceList`` on ``inner``: one
    /// `OutletInterface` JSON per interface the context holds.
    func outletInterfaceList(handle: ContextHandle) async throws -> [String] {
        try await inner.outletInterfaceList(handle: handle)
    }
}
