import Foundation

// OutletDefinition, OutletCostDefinition, and OutletVerificationResult are now defined by UniFFI in ScpBindings.swift.
//
// UniFFI OutletDefinition fields: name, description, kind, readsContext,
//     declaredCapabilities, inputSchemaJson, outputSchemaJson, aggregateSchemaJson,
//     operatorDid, testVectorsJson, implementationHash, cost, messageCatalog
// UniFFI OutletCostDefinition fields: amount, currency, payee, costFormula
// UniFFI OutletVerificationResult fields: outletId, passed, failures

// Phase 4 PR 4 (ADR-048 demolition, #1549): the `OutletBridge` namespace —
// injectable closures whose defaults called `Scp.defaultInstance()` — has
// been deleted. Every outlet operation dispatches through the ``SCP``
// instance stored on the owning ``Context`` actor (see ``Context/scp``),
// which matches the Kotlin SDK shape.

// MARK: - Context Outlet Extensions

/// The cross-context saga entry point on ``Context``. Registration, reads,
/// verification, invocation, the single cross-context call, sessions and
/// offers live on ``OutletNamespace`` (``Context/outlets``).
public extension Context {
    /// Runs the §6.2.4 atomic cross-context outlet-invocation saga.
    ///
    /// Delegates to the UniFFI ``outletInvokeCrossContextSaga`` bridge function.
    /// Unlike ``OutletNamespace/invokeCrossContext(options:)``
    /// (a single synchronous cross-context call), this drives the durable
    /// two-phase saga to a terminal: the call blocks until the saga either
    /// commits — resolving to a ``SagaResult`` carrying the supervisor-minted
    /// ``SagaResult/sagaId`` plus the target's signed receipt and captured
    /// output bytes — or reaches a typed terminal, surfaced directly as one of
    /// the generated ``ScpError`` saga cases:
    ///
    /// - ``ScpError/SagaAborted(msg:code:retryAfterMs:)`` — `retryAfterMs` is the limiter's computed back-off, or `nil`
    ///   (never `0`) when no precise back-off instant exists.
    /// - ``ScpError/SagaNeedsRepair(msg:code:sagaId:)`` — Commit retries
    ///   exhausted (a possible divergence); carries the durable `sagaId`
    ///   operator-repair handle.
    /// - ``ScpError/SagaBusy(msg:code:contendedContext:)`` — the participant
    ///   context set overlapped an in-flight saga; carries the contended
    ///   context id (retry with back-off).
    ///
    /// The `chainDepth` (`UInt8`) and `timestampMs` (`UInt64`) parameters
    /// cannot encode an out-of-range or negative value, so no manual range
    /// validation is performed — Swift's type system enforces the bridge's
    /// `u8` / `u64` boundaries by construction.
    ///
    /// - Parameters:
    ///   - targetContext: The ``Context`` hosting the target outlet.
    ///   - callerDid: The DID of the invoking principal (bound to the
    ///     authenticated FFI identity by the bridge).
    ///   - outletRegistrationId: The target outlet's registration id.
    ///   - input: The outlet input as serialized JSON data.
    ///   - assertedNonceHex: The caller-asserted freshness nonce, as 32 hex
    ///     characters (16 bytes); the bridge rejects other lengths with a
    ///     `Validation` error.
    ///   - timestampMs: The caller-asserted freshness timestamp
    ///     (milliseconds since epoch).
    ///   - chainDepth: The caller-asserted inbound chain depth (0 for a
    ///     direct invocation).
    ///   - ucanProofId: Optional UCAN proof id authorizing the invocation.
    /// - Returns: A ``SagaResult`` on a committed terminal — a faithful
    ///   pass-through of the bridge result (`receipt` / `output` are surfaced
    ///   exactly as returned, `nil` when absent, never synthesized).
    /// - Throws: ``ScpError/SagaAborted(msg:code:retryAfterMs:)``,
    ///   ``ScpError/SagaNeedsRepair(msg:code:sagaId:)``, or
    ///   ``ScpError/SagaBusy(msg:code:contendedContext:)`` on a non-committed
    ///   terminal; ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) if the
    ///   source context is not active; ``ScpError/Outlet(msg:code:)``
    ///   (`SCP-OUTLET-6001`) if the input is not valid UTF-8;
    ///   ``ScpError/Outlet(msg:code:)`` (`SCP-OUTLET-6002`, propagated from the
    ///   bridge) if `input` is valid UTF-8 but not valid JSON;
    ///   ``ScpError/Validation(msg:code:)`` (propagated from the bridge) if
    ///   `assertedNonceHex` is not 16-byte hex, or `callerDid` /
    ///   `outletRegistrationId` is malformed; ``ScpError/Permission(msg:code:)``
    ///   (`SCP-PERM-3030`, propagated from the bridge) if `targetContext` is a
    ///   foreign / cross-instance handle.
    ///
    /// ## Provenance
    ///
    /// - Spec section 6.2.4 (Cross-Context Outlet Invocation Saga)
    /// - ADR-049 §3a (per-participant-context-set saga gating)
    func invokeOutletCrossContextSaga(
        targetContext: Context,
        callerDid: String,
        outletRegistrationId: String,
        input: Data,
        assertedNonceHex: String,
        timestampMs: UInt64,
        chainDepth: UInt8,
        ucanProofId: String? = nil
    ) async throws -> SagaResult {
        guard state == .active else {
            throw ScpError.Context(
                msg: "Source context is not active",
                code: "SCP-CTX-2001"
            )
        }
        guard let inputJson = String(data: input, encoding: .utf8) else {
            throw ScpError.Outlet(
                msg: "Outlet input is not valid UTF-8",
                code: "SCP-OUTLET-6001"
            )
        }
        let targetHandle = targetContext.handle
        return try await scp.outletInvokeCrossContextSaga(
            sourceHandle: handle,
            targetHandle: targetHandle,
            callerDid: callerDid,
            outletRegistrationId: outletRegistrationId,
            inputJson: inputJson,
            assertedNonceHex: assertedNonceHex,
            timestampMs: timestampMs,
            chainDepth: chainDepth,
            ucanProofId: ucanProofId
        )
    }
}

// MARK: - Identifier types

/// Returns `raw` when it is non-empty, the one check an opaque identifier
/// takes from a caller.
///
/// - Throws: ``ScpError/Validation(msg:code:)`` (`SCP-VALID-7001`) for `""`.
private func callerIdentifier(_ raw: String, type: String) throws -> String {
    guard !raw.isEmpty else {
        throw ScpError.Validation(msg: "\(type) must be a non-empty string", code: "SCP-VALID-7001")
    }
    return raw
}

/// Returns `raw` when it is non-empty, the one check an opaque identifier
/// takes from the bridge.
///
/// - Throws: ``ScpError/Outlet(msg:code:)`` (`SCP-OUTLET-6100`) for `""`: the
///   bridge broke its contract.
private func bridgeIdentifier(_ raw: String, type: String) throws -> String {
    guard !raw.isEmpty else {
        throw ScpError.Outlet(msg: "the bridge returned an empty \(type)", code: "SCP-OUTLET-6100")
    }
    return raw
}

/// The identifier of a context (spec section 6.2 names the target
/// `target_context: ContextId`).
///
/// Opaque: the SDK checks only that it is non-empty. ``ContextId``,
/// ``OutletId`` and ``SessionId`` are distinct types, and a `String` is none
/// of them, so the compiler rejects one passed where another belongs.
public nonisolated struct ContextId: Sendable, Hashable {
    /// The identifier's text.
    public let raw: String

    /// Wraps a context identifier.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` (`SCP-VALID-7001`) for `""`.
    public init(raw: String) throws {
        self.raw = try callerIdentifier(raw, type: "ContextId")
    }
}

/// The identifier of an outlet a context holds (spec section 5.4.1
/// `outlet_id`).
///
/// Opaque: the SDK checks only that it is non-empty.
public nonisolated struct OutletId: Sendable, Hashable {
    /// The identifier's text.
    public let raw: String

    /// Wraps an outlet identifier.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` (`SCP-VALID-7001`) for `""`.
    public init(raw: String) throws {
        self.raw = try callerIdentifier(raw, type: "OutletId")
    }

    /// Wraps an outlet identifier the bridge returned.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` (`SCP-OUTLET-6100`) for `""`.
    init(bridge raw: String) throws {
        self.raw = try bridgeIdentifier(raw, type: "OutletId")
    }
}

/// The identifier of a stateful outlet session (spec section 6.2.1: "an
/// opaque session identifier"; its example value is `sched:abc123`).
///
/// Opaque: the SDK checks only that it is non-empty.
public nonisolated struct SessionId: Sendable, Hashable {
    /// The identifier's text.
    public let raw: String

    /// Wraps a session identifier.
    ///
    /// - Throws: ``ScpError/Validation(msg:code:)`` (`SCP-VALID-7001`) for `""`.
    public init(raw: String) throws {
        self.raw = try callerIdentifier(raw, type: "SessionId")
    }

    /// Wraps a session identifier the bridge returned.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` (`SCP-OUTLET-6100`) for `""`.
    init(bridge raw: String) throws {
        self.raw = try bridgeIdentifier(raw, type: "SessionId")
    }
}

// MARK: - Token redaction

/// The text every token field prints as.
let redactedToken = "<redacted>"

/// Renders a value from its custom mirror, so `description`,
/// `debugDescription` and the mirror print the same fields and a token field
/// prints as `<redacted>` in all three.
func redactedDescription(of value: some CustomReflectable) -> String {
    let fields = value.customMirror.children.map { child in
        "\(child.label ?? "_"): \(String(describing: child.value))"
    }
    return "\(type(of: value))(\(fields.joined(separator: ", ")))"
}

// MARK: - InvokeCrossContextOptions

/// The arguments of ``OutletNamespace/invokeCrossContext(options:)``.
///
/// A named-field options object, so the target context and the outlet cannot
/// trade places: they are distinct types. `description`, `debugDescription`
/// and the reflection mirror print `ucanToken` and `proofTokens` as
/// `<redacted>`.
public nonisolated struct InvokeCrossContextOptions: Sendable {
    /// The context holding the outlet.
    public let target: ContextId
    /// The outlet's identifier in `target`.
    public let outletId: OutletId
    /// The outlet input as a JSON text.
    public let inputJson: String
    /// The UCAN authorizing the call.
    public let ucanToken: String
    /// The inbound chain depth (0 for a direct call). `UInt8` is the bridge's
    /// `u8`, so a value outside `0...255` cannot be written.
    public let chainDepth: UInt8
    /// UCAN delegation-chain proof tokens, if any.
    public let proofTokens: [String]?

    /// Sets every field.
    public init(
        target: ContextId,
        outletId: OutletId,
        inputJson: String,
        ucanToken: String,
        chainDepth: UInt8,
        proofTokens: [String]? = nil
    ) {
        self.target = target
        self.outletId = outletId
        self.inputJson = inputJson
        self.ucanToken = ucanToken
        self.chainDepth = chainDepth
        self.proofTokens = proofTokens
    }
}

extension InvokeCrossContextOptions: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "target": target.raw,
                "outletId": outletId.raw,
                "inputJson": inputJson,
                "ucanToken": redactedToken,
                "chainDepth": chainDepth,
                "proofTokens": redactedToken
            ],
            displayStyle: .struct
        )
    }

    public var description: String {
        redactedDescription(of: self)
    }

    public var debugDescription: String {
        redactedDescription(of: self)
    }
}

// MARK: - RegisteredOutlet

/// One outlet a context holds, parsed from the JSON of its
/// `OutletRegistrationTerms` (spec section 5.4.1).
///
/// ``OutletNamespace/get(outletId:)`` and ``OutletNamespace/list()`` return it.
/// `terms` holds the whole decoded object, so no term is dropped; the other
/// fields are the terms a caller reads most.
public nonisolated struct RegisteredOutlet: Sendable, Equatable {
    /// The outlet's identifier (`outlet_id`).
    public let outletId: OutletId
    /// The outlet's semantic class (`kind`, spec section 5.4.2).
    public let kind: OutletKind
    /// The outlet's human-readable name (`name`).
    public let name: String
    /// The outlet's description (`description`).
    public let description: String
    /// The DID of the outlet's operator (`operator_did`).
    public let operatorDid: String
    /// When the outlet was registered (`registered_at`).
    public let registeredAt: UInt64
    /// Every term of the registration, as decoded JSON.
    public let terms: [String: JSONValue]

    /// Parses the terms JSON the bridge returns.
    ///
    /// The bridge carries `registered_at` as a decimal string, so a `u64`
    /// crosses every bridge without loss. The one parse rule: ASCII digits
    /// only, no sign, no leading zero except `"0"`, at most `2^64 - 1`.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` (`SCP-OUTLET-6100`) when the
    ///   JSON is not an object, or a named field is missing, has the wrong type,
    ///   or breaks its rule. No field takes a default.
    static func parse(_ json: String) throws -> RegisteredOutlet {
        let decoded: JSONValue
        do {
            decoded = try JSONDecoder().decode(JSONValue.self, from: Data(json.utf8))
        } catch {
            throw malformed("not JSON: \(error)")
        }
        guard case let .object(terms) = decoded else {
            throw malformed("not a JSON object")
        }
        let kind: OutletKind
        switch try string(terms, "kind") {
        case "Query": kind = .query
        case "Action": kind = .action
        case let other: throw malformed("field 'kind' is '\(other)', not 'Query' or 'Action'")
        }
        return try RegisteredOutlet(
            outletId: OutletId(bridge: string(terms, "outlet_id")),
            kind: kind,
            name: string(terms, "name"),
            description: string(terms, "description"),
            operatorDid: string(terms, "operator_did"),
            registeredAt: parseRegisteredAt(string(terms, "registered_at")),
            terms: terms
        )
    }

    /// Parses `registered_at` by the one rule ``parse(_:)`` states.
    private static func parseRegisteredAt(_ text: String) throws -> UInt64 {
        let digits = text.utf8
        guard let first = digits.first,
              digits.allSatisfy({ (UInt8(ascii: "0") ... UInt8(ascii: "9")).contains($0) }),
              first != UInt8(ascii: "0") || digits.count == 1,
              let value = UInt64(text)
        else {
            throw malformed("field 'registered_at' is '\(text)', not a decimal u64 with no sign or leading zero")
        }
        return value
    }

    private static func string(_ terms: [String: JSONValue], _ key: String) throws -> String {
        guard case let .string(value) = terms[key] else {
            throw malformed("field '\(key)' is missing or not a string")
        }
        return value
    }

    private static func malformed(_ reason: String) -> ScpError {
        ScpError.Outlet(
            msg: "malformed outlet registration terms from bridge: \(reason)",
            code: "SCP-OUTLET-6100"
        )
    }
}

// MARK: - OutletNamespaceNative — the bridge calls the namespace makes

/// The UniFFI calls ``OutletNamespace``, ``SessionsNamespace`` and
/// ``OffersNamespace`` make, one method per bridge function.
///
/// The production conformer (``ContextOutletBridge``) forwards to the
/// context's ``SCP`` instance with the context's handle and identity; tests
/// inject a recording fake, so the namespace runs without the native library.
protocol OutletNamespaceNative: Sendable {
    func register(definition: OutletDefinition) async throws -> String
    func update(definition: OutletDefinition) async throws -> String
    func deregister(outletId: String) async throws
    func get(outletId: String) async throws -> String
    func list() async throws -> [String]
    func verify(outletId: String) async throws -> OutletVerificationResult
    func invokeCrossContext(
        targetContextId: String,
        outletId: String,
        inputJson: String,
        ucanToken: String,
        chainDepth: UInt8,
        proofTokens: [String]?
    ) async throws -> String
    func sessionCreate(outletId: String, sourceContextId: String, ttlSeconds: UInt64?) async throws -> String
    func sessionInvoke(sessionId: String, inputJson: String, ucanToken: String, proofTokens: [String]?) async throws -> String
    func sessionClose(sessionId: String) async throws
    func interfaceExpose(outletId: String, targetContextId: String, rateLimitJson: String?) async throws -> String
    func interfaceAccept(interfaceJson: String) async throws -> String
    func interfaceRevoke(interfaceIdHex: String) async throws -> String
    func interfaceList() async throws -> [String]
}

/// Production ``OutletNamespaceNative``: forwards each call to the context's
/// ``SCP`` instance with the context's handle, and passes the context's bound
/// identity where the bridge needs the invoker.
///
/// A write refuses with ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when
/// the context's cached state is not active, as the context's other write
/// entry points do; the reads go to the bridge, which answers for the
/// context's state.
struct ContextOutletBridge: OutletNamespaceNative {
    let context: Context

    private func requireActive() async throws {
        guard await context.state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }
    }

    func register(definition: OutletDefinition) async throws -> String {
        try await requireActive()
        return try await context.scp.outletRegister(handle: context.handle, definition: definition)
    }

    func update(definition: OutletDefinition) async throws -> String {
        try await requireActive()
        return try await context.scp.outletUpdate(handle: context.handle, definition: definition)
    }

    func deregister(outletId: String) async throws {
        try await requireActive()
        try await context.scp.outletDeregister(handle: context.handle, outletId: outletId)
    }

    func get(outletId: String) async throws -> String {
        try await context.scp.outletGet(handle: context.handle, outletId: outletId)
    }

    func list() async throws -> [String] {
        try await context.scp.outletList(handle: context.handle)
    }

    func verify(outletId: String) async throws -> OutletVerificationResult {
        try await requireActive()
        return try await context.scp.outletVerify(handle: context.handle, outletId: outletId)
    }

    func invokeCrossContext(
        targetContextId: String,
        outletId: String,
        inputJson: String,
        ucanToken: String,
        chainDepth: UInt8,
        proofTokens: [String]?
    ) async throws -> String {
        try await requireActive()
        return try await context.scp.outletInvokeCrossContext(
            sourceHandle: context.handle,
            targetContextId: targetContextId,
            outletId: outletId,
            inputJson: inputJson,
            identity: context.identity,
            ucanToken: ucanToken,
            chainDepth: chainDepth,
            proofTokens: proofTokens
        )
    }

    func sessionCreate(outletId: String, sourceContextId: String, ttlSeconds: UInt64?) async throws -> String {
        try await requireActive()
        return try await context.scp.outletSessionCreate(
            handle: context.handle,
            outletId: outletId,
            sourceContextId: sourceContextId,
            ttlSeconds: ttlSeconds
        )
    }

    func sessionInvoke(sessionId: String, inputJson: String, ucanToken: String, proofTokens: [String]?) async throws -> String {
        try await requireActive()
        return try await context.scp.outletSessionInvoke(
            handle: context.handle,
            sessionId: sessionId,
            inputJson: inputJson,
            identity: context.identity,
            ucanToken: ucanToken,
            proofTokens: proofTokens
        )
    }

    func sessionClose(sessionId: String) async throws {
        try await requireActive()
        try await context.scp.outletSessionClose(handle: context.handle, sessionId: sessionId)
    }

    func interfaceExpose(outletId: String, targetContextId: String, rateLimitJson: String?) async throws -> String {
        try await requireActive()
        return try await context.scp.outletInterfaceExpose(
            handle: context.handle,
            outletId: outletId,
            targetContextId: targetContextId,
            rateLimitJson: rateLimitJson
        )
    }

    func interfaceAccept(interfaceJson: String) async throws -> String {
        try await requireActive()
        return try await context.scp.outletInterfaceAccept(handle: context.handle, interfaceJson: interfaceJson)
    }

    func interfaceRevoke(interfaceIdHex: String) async throws -> String {
        try await requireActive()
        return try await context.scp.outletInterfaceRevoke(handle: context.handle, interfaceIdHex: interfaceIdHex)
    }

    func interfaceList() async throws -> [String] {
        try await context.scp.outletInterfaceList(handle: context.handle)
    }
}

// MARK: - OutletNamespace verbs

public extension OutletNamespace {
    /// The context's stateful outlet sessions (spec section 6.2.1).
    var sessions: SessionsNamespace {
        SessionsNamespace(native: native)
    }

    /// The context's cross-context outlet offers (spec section 6.2.0.1).
    var offers: OffersNamespace {
        OffersNamespace(native: native)
    }

    /// Registers an outlet in the context.
    ///
    /// Calls the UniFFI `outletRegister`, which validates the definition, runs
    /// the lifecycle gate and the `outlet:register` check, and then refuses
    /// with `SCP-OUTLET-6036`, installing nothing: no outlet Commit can be
    /// built until SCP-342 (spec section 5.4, "Registration and its policy").
    ///
    /// - Parameter definition: The outlet's terms; `kind` is a required field
    ///   with no default.
    /// - Returns: The outlet's identifier, once an outlet Commit can be built.
    /// - Throws: ``ScpError/Outlet(msg:code:)`` with `SCP-OUTLET-6036` for a
    ///   registration every check admits, or with the failing check's code;
    ///   ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when the context is
    ///   not active.
    func register(definition: OutletDefinition) async throws -> OutletId {
        try await OutletId(bridge: native.register(definition: definition))
    }

    /// Changes a registered outlet.
    ///
    /// Calls the UniFFI `outletUpdate`, which runs the validation and the
    /// lifecycle gate ``register(definition:)`` runs, and then refuses with
    /// `SCP-OUTLET-6036` before any name lookup, changing nothing: no outlet
    /// Commit can be built until SCP-342 (spec section 5.4, "Registration and
    /// its policy").
    ///
    /// - Returns: The outlet's identifier, once an outlet Commit can be built.
    /// - Throws: ``ScpError/Outlet(msg:code:)`` with `SCP-OUTLET-6036` for an
    ///   update every check admits, or with the failing check's code;
    ///   ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when the context is
    ///   not active.
    func update(definition: OutletDefinition) async throws -> OutletId {
        try await OutletId(bridge: native.update(definition: definition))
    }

    /// The registration of one outlet the context holds.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` with `SCP-OUTLET-6002` for an
    ///   outlet the context does not hold, and with `SCP-OUTLET-6100` when the
    ///   bridge's terms JSON is malformed; ``ScpError/Context(msg:code:)`` for
    ///   an unknown or closed context.
    func get(outletId: OutletId) async throws -> RegisteredOutlet {
        try await RegisteredOutlet.parse(native.get(outletId: outletId.raw))
    }

    /// Every outlet the context holds, in the commit order of their
    /// registrations.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` with `SCP-OUTLET-6100` when one
    ///   terms JSON is malformed; ``ScpError/Context(msg:code:)`` for an
    ///   unknown or closed context.
    func list() async throws -> [RegisteredOutlet] {
        try await native.list().map(RegisteredOutlet.parse)
    }

    /// Refuses to verify an outlet: no executor runs an outlet's test vectors
    /// until SCP-026, so no result is returned today.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` with `SCP-OUTLET-6002` for an
    ///   outlet the context does not hold and `SCP-OUTLET-6037` for a
    ///   registered one; ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when
    ///   the context is not active.
    func verify(outletId: OutletId) async throws -> OutletVerificationResult {
        try await native.verify(outletId: outletId.raw)
    }

    /// Removes a registered outlet.
    ///
    /// Calls the UniFFI `outletDeregister`, which validates the identifier,
    /// runs the lifecycle gate, and then refuses with `SCP-OUTLET-6036` before
    /// any lookup: removal is an outlet Commit carrying `OutletRemoved` (spec
    /// section 5.4, "Registration and its policy"), and no code builds one
    /// until SCP-342.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` with `SCP-OUTLET-6036`, or the
    ///   validation code of a malformed identifier;
    ///   ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when the context is
    ///   not active.
    func deregister(outletId: OutletId) async throws {
        try await native.deregister(outletId: outletId.raw)
    }

    /// Invokes an outlet another context holds, from this context (spec
    /// section 6.2).
    ///
    /// Calls the UniFFI `outletInvokeCrossContext` with this context as the
    /// source and the context's bound identity as the invoker. Both contexts
    /// must consent: the source allows outbound outlet calls and the target
    /// allows inbound ones. The bridge enforces the chain-depth limit.
    ///
    /// - Parameter options: The target context, the outlet, the input JSON, the
    ///   UCAN, the chain depth and any proof tokens.
    /// - Returns: The outlet's output JSON.
    /// - Throws: the bridge's ``ScpError/Outlet(msg:code:)`` for an unknown
    ///   outlet, an exceeded chain depth or a refused consent;
    ///   ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when this context is
    ///   not active.
    func invokeCrossContext(options: InvokeCrossContextOptions) async throws -> String {
        try await native.invokeCrossContext(
            targetContextId: options.target.raw,
            outletId: options.outletId.raw,
            inputJson: options.inputJson,
            ucanToken: options.ucanToken,
            chainDepth: options.chainDepth,
            proofTokens: options.proofTokens
        )
    }
}

// MARK: - SessionsNamespace

/// The `ctx.outlets.sessions` namespace: stateful outlet sessions (spec
/// section 6.2.1).
///
/// ``invoke(sessionId:inputJson:ucanToken:proofTokens:)`` routes a call
/// through an open session; ``OutletNamespace/invoke(outletId:inputJson:ucanToken:callerDid:proofTokens:spendingUcan:timeoutMs:estimatedChunkCount:)``
/// opens a stream with no session. They are distinct verbs, and the
/// ``SessionId`` type keeps a session id out of the outlet-id slot.
public struct SessionsNamespace: Sendable {
    let native: any OutletNamespaceNative

    /// Opens a session on an outlet the context holds.
    ///
    /// Omit `ttlSeconds` and the session persists for the lifetime of the
    /// context; set it and the outlet's context garbage-collects the session
    /// once it expires (spec 06 §6.2.1).
    ///
    /// - Parameters:
    ///   - outletId: The outlet the session calls.
    ///   - sourceContextId: The calling context.
    ///   - ttlSeconds: The session's lifetime in seconds. `UInt64` is the
    ///     bridge's `u64`, so no out-of-range value can be written.
    /// - Returns: The new session's identifier.
    /// - Throws: ``ScpError/Outlet(msg:code:)`` when the bridge refuses the
    ///   session, or with `SCP-OUTLET-6100` when it returns an empty
    ///   identifier; ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when the
    ///   context is not active.
    public func open(outletId: OutletId, sourceContextId: ContextId, ttlSeconds: UInt64? = nil) async throws -> SessionId {
        try await SessionId(bridge: native.sessionCreate(
            outletId: outletId.raw,
            sourceContextId: sourceContextId.raw,
            ttlSeconds: ttlSeconds
        ))
    }

    /// Calls the session's outlet through the session, as the context's bound
    /// identity.
    ///
    /// - Parameters:
    ///   - sessionId: The session ``open(outletId:sourceContextId:ttlSeconds:)``
    ///     returned.
    ///   - inputJson: The outlet input as a JSON text.
    ///   - ucanToken: The UCAN authorizing the call.
    ///   - proofTokens: UCAN delegation-chain proof tokens, if any.
    /// - Returns: The outlet's output JSON.
    /// - Throws: the bridge's ``ScpError/Outlet(msg:code:)`` for an expired or
    ///   unknown session; ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`)
    ///   when the context is not active.
    public func invoke(
        sessionId: SessionId,
        inputJson: String,
        ucanToken: String,
        proofTokens: [String]? = nil
    ) async throws -> String {
        try await native.sessionInvoke(
            sessionId: sessionId.raw,
            inputJson: inputJson,
            ucanToken: ucanToken,
            proofTokens: proofTokens
        )
    }

    /// Closes a session; it can no longer be called.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` for an unknown session;
    ///   ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when the context is
    ///   not active.
    public func close(sessionId: SessionId) async throws {
        try await native.sessionClose(sessionId: sessionId.raw)
    }
}

// MARK: - OffersNamespace

/// The `ctx.outlets.offers` namespace: the bidirectional consent protocol for
/// sharing an outlet with another context (spec section 6.2.0.1).
public struct OffersNamespace: Sendable {
    let native: any OutletNamespaceNative

    /// Offers one of this context's outlets to a target context (step 1).
    ///
    /// - Parameters:
    ///   - outletId: The outlet to offer.
    ///   - targetContextId: The context the offer names.
    ///   - rateLimitJson: The per-interface rate limit as JSON, or `nil` for
    ///     none.
    /// - Returns: The `OutletInterface` JSON.
    /// - Throws: ``ScpError/Outlet(msg:code:)`` when the caller is not an
    ///   admin or the outlet is unknown; ``ScpError/Context(msg:code:)``
    ///   (`SCP-CTX-2001`) when the context is not active.
    public func propose(outletId: OutletId, targetContextId: ContextId, rateLimitJson: String? = nil) async throws -> String {
        try await native.interfaceExpose(
            outletId: outletId.raw,
            targetContextId: targetContextId.raw,
            rateLimitJson: rateLimitJson
        )
    }

    /// Accepts an offer another context made to this one (step 4).
    ///
    /// - Parameter offerJson: The `OutletInterface` JSON the offering context
    ///   produced.
    /// - Returns: The accepted `OutletInterface` JSON.
    /// - Throws: ``ScpError/Outlet(msg:code:)`` when the caller is not an
    ///   admin or the offer names another context;
    ///   ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when the context is
    ///   not active.
    public func accept(offerJson: String) async throws -> String {
        try await native.interfaceAccept(interfaceJson: offerJson)
    }

    /// Revokes an interface (step 5); either context may revoke alone.
    ///
    /// - Parameter interfaceIdHex: The 32-byte interface identifier as hex.
    /// - Returns: The `InterfaceRevoked` event JSON.
    /// - Throws: ``ScpError/Validation(msg:code:)`` for a malformed identifier;
    ///   ``ScpError/Context(msg:code:)`` (`SCP-CTX-2001`) when the context is
    ///   not active.
    public func revoke(interfaceIdHex: String) async throws -> String {
        try await native.interfaceRevoke(interfaceIdHex: interfaceIdHex)
    }

    /// Every interface the context holds, each as the `OutletInterface` JSON
    /// ``propose(outletId:targetContextId:rateLimitJson:)`` and
    /// ``accept(offerJson:)`` return.
    ///
    /// - Throws: ``ScpError/Context(msg:code:)`` for an unknown or closed
    ///   context.
    public func list() async throws -> [String] {
        try await native.interfaceList()
    }
}
