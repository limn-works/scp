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

    /// Wraps a context identifier the bridge returned.
    ///
    /// - Throws: ``ScpError/Outlet(msg:code:)`` (`SCP-OUTLET-6100`) for `""`.
    init(bridge raw: String) throws {
        self.raw = try bridgeIdentifier(raw, type: "ContextId")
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

// MARK: - Cross-context saga options

/// The arguments of ``OutletNamespace/invokeCrossContextSaga(options:)``.
///
/// A named-field options object: the target context and the outlet are
/// distinct types, so they cannot trade places. The source context is the
/// namespace's own context and the caller is the namespace's bound identity,
/// so neither is a member. No member holds a token.
public nonisolated struct InvokeCrossContextSagaOptions: Sendable, Equatable {
    /// The context holding the outlet.
    public let target: ContextId
    /// The outlet's identifier in `target`.
    public let outletId: OutletId
    /// The outlet input as a JSON text.
    public let inputJson: String
    /// The caller-asserted freshness nonce, as 32 hex characters (16 bytes);
    /// the bridge refuses other lengths with ``ScpError/Validation(msg:code:)``.
    public let assertedNonceHex: String
    /// The caller-asserted freshness timestamp, in milliseconds since the
    /// epoch. `UInt64` is the bridge's `u64`.
    public let timestampMs: UInt64
    /// The inbound chain depth (0 for a direct call). `UInt8` is the bridge's
    /// `u8`, so a value outside `0...255` cannot be written.
    public let chainDepth: UInt8
    /// The id of the UCAN proof authorizing the call, if any.
    public let ucanProofId: String?

    /// Sets every field.
    public init(
        target: ContextId,
        outletId: OutletId,
        inputJson: String,
        assertedNonceHex: String,
        timestampMs: UInt64,
        chainDepth: UInt8,
        ucanProofId: String? = nil
    ) {
        self.target = target
        self.outletId = outletId
        self.inputJson = inputJson
        self.assertedNonceHex = assertedNonceHex
        self.timestampMs = timestampMs
        self.chainDepth = chainDepth
        self.ucanProofId = ucanProofId
    }
}

/// The arguments of ``OutletNamespace/invokeCrossContextStreamingSaga(options:)``.
///
/// The members of ``InvokeCrossContextSagaOptions`` plus the stream's UCAN,
/// its proof tokens, its timeout and its credit window. `description`,
/// `debugDescription` and the reflection mirror print `ucanToken` and
/// `proofTokens` as `<redacted>`.
public nonisolated struct InvokeCrossContextStreamingSagaOptions: Sendable, Equatable {
    /// The context holding the outlet.
    public let target: ContextId
    /// The outlet's identifier in `target`.
    public let outletId: OutletId
    /// The outlet input as a JSON text.
    public let inputJson: String
    /// The caller-asserted freshness nonce, as 32 hex characters (16 bytes).
    public let assertedNonceHex: String
    /// The caller-asserted freshness timestamp, in milliseconds since the
    /// epoch. `UInt64` is the bridge's `u64`.
    public let timestampMs: UInt64
    /// The inbound chain depth (0 for a direct call); `UInt8`, the bridge's `u8`.
    public let chainDepth: UInt8
    /// The UCAN authorizing the outlet call.
    public let ucanToken: String
    /// UCAN delegation-chain proof tokens, if any.
    public let proofTokens: [String]?
    /// The id of the spending UCAN proof, if any.
    public let ucanProofId: String?
    /// The per-stream timeout in milliseconds, if any; `UInt32`, the bridge's
    /// `u32`.
    public let timeoutMs: UInt32?
    /// The invoker-declared upper bound on billable chunks, the stream's fixed
    /// credit window (spec section 6.2.5), if any; `UInt32`, the bridge's `u32`.
    public let estimatedChunkCount: UInt32?

    /// Sets every field.
    public init(
        target: ContextId,
        outletId: OutletId,
        inputJson: String,
        assertedNonceHex: String,
        timestampMs: UInt64,
        chainDepth: UInt8,
        ucanToken: String,
        proofTokens: [String]? = nil,
        ucanProofId: String? = nil,
        timeoutMs: UInt32? = nil,
        estimatedChunkCount: UInt32? = nil
    ) {
        self.target = target
        self.outletId = outletId
        self.inputJson = inputJson
        self.assertedNonceHex = assertedNonceHex
        self.timestampMs = timestampMs
        self.chainDepth = chainDepth
        self.ucanToken = ucanToken
        self.proofTokens = proofTokens
        self.ucanProofId = ucanProofId
        self.timeoutMs = timeoutMs
        self.estimatedChunkCount = estimatedChunkCount
    }
}

extension InvokeCrossContextStreamingSagaOptions: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "target": target.raw,
                "outletId": outletId.raw,
                "inputJson": inputJson,
                "assertedNonceHex": assertedNonceHex,
                "timestampMs": timestampMs,
                "chainDepth": chainDepth,
                "ucanToken": redactedToken,
                "proofTokens": redactedToken,
                "ucanProofId": ucanProofId as Any,
                "timeoutMs": timeoutMs as Any,
                "estimatedChunkCount": estimatedChunkCount as Any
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
    /// Every term of the registration, as decoded JSON. Its `registered_at`
    /// is ``JSONValue/unsignedInteger(_:)`` of ``registeredAt``, the same
    /// parsed `UInt64`, not the bridge's decimal string.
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
        guard case var .object(terms) = decoded else {
            throw malformed("not a JSON object")
        }
        let registeredAt = try parseRegisteredAt(string(terms, "registered_at"))
        terms["registered_at"] = .unsignedInteger(registeredAt)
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
            registeredAt: registeredAt,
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
    func invokeCrossContextSaga(options: InvokeCrossContextSagaOptions, callerDid: String) async throws -> SagaResult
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
/// context's state. Every bridge call runs through
/// `translatingOutletErrors`, so a bridge refusal in the
/// `[<code>] <class>: <slug>` form reaches the caller as an ``OutletError``,
/// and every other outlet refusal and saga terminal as its generated
/// ``ScpError`` case with the message redacted (``OutletError``).
struct ContextOutletBridge: OutletNamespaceNative {
    let context: Context

    private func requireActive() async throws {
        guard await context.state == .active else {
            throw ScpError.Context(msg: "Context is not active", code: "SCP-CTX-2001")
        }
    }

    func register(definition: OutletDefinition) async throws -> String {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletRegister(handle: context.handle, definition: definition)
        }
    }

    func update(definition: OutletDefinition) async throws -> String {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletUpdate(handle: context.handle, definition: definition)
        }
    }

    func deregister(outletId: String) async throws {
        try await requireActive()
        try await translatingOutletErrors {
            try await context.scp.outletDeregister(handle: context.handle, outletId: outletId)
        }
    }

    func get(outletId: String) async throws -> String {
        try await translatingOutletErrors {
            try await context.scp.outletGet(handle: context.handle, outletId: outletId)
        }
    }

    func list() async throws -> [String] {
        try await translatingOutletErrors {
            try await context.scp.outletList(handle: context.handle)
        }
    }

    func verify(outletId: String) async throws -> OutletVerificationResult {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletVerify(handle: context.handle, outletId: outletId)
        }
    }

    func invokeCrossContextSaga(options: InvokeCrossContextSagaOptions, callerDid: String) async throws -> SagaResult {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletInvokeCrossContextSaga(
                sourceHandle: context.handle,
                targetContextId: options.target.raw,
                callerDid: callerDid,
                outletRegistrationId: options.outletId.raw,
                inputJson: options.inputJson,
                assertedNonceHex: options.assertedNonceHex,
                timestampMs: options.timestampMs,
                chainDepth: options.chainDepth,
                ucanProofId: options.ucanProofId
            )
        }
    }

    func sessionCreate(outletId: String, sourceContextId: String, ttlSeconds: UInt64?) async throws -> String {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletSessionCreate(
                handle: context.handle,
                outletId: outletId,
                sourceContextId: sourceContextId,
                ttlSeconds: ttlSeconds
            )
        }
    }

    func sessionInvoke(sessionId: String, inputJson: String, ucanToken: String, proofTokens: [String]?) async throws -> String {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletSessionInvoke(
                handle: context.handle,
                sessionId: sessionId,
                inputJson: inputJson,
                identity: context.identity,
                ucanToken: ucanToken,
                proofTokens: proofTokens
            )
        }
    }

    func sessionClose(sessionId: String) async throws {
        try await requireActive()
        try await translatingOutletErrors {
            try await context.scp.outletSessionClose(handle: context.handle, sessionId: sessionId)
        }
    }

    func interfaceExpose(outletId: String, targetContextId: String, rateLimitJson: String?) async throws -> String {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletInterfaceExpose(
                handle: context.handle,
                outletId: outletId,
                targetContextId: targetContextId,
                rateLimitJson: rateLimitJson
            )
        }
    }

    func interfaceAccept(interfaceJson: String) async throws -> String {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletInterfaceAccept(handle: context.handle, interfaceJson: interfaceJson)
        }
    }

    func interfaceRevoke(interfaceIdHex: String) async throws -> String {
        try await requireActive()
        return try await translatingOutletErrors {
            try await context.scp.outletInterfaceRevoke(handle: context.handle, interfaceIdHex: interfaceIdHex)
        }
    }

    func interfaceList() async throws -> [String] {
        try await translatingOutletErrors {
            try await context.scp.outletInterfaceList(handle: context.handle)
        }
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

    /// Runs the spec section 6.2.4 cross-context outlet-invocation saga from
    /// this context and blocks until it reaches a terminal.
    ///
    /// Calls the UniFFI `outletInvokeCrossContextSaga` once, with this context
    /// as the source and the namespace's bound identity as the caller. The saga
    /// either commits, returning a ``SagaResult`` that carries the
    /// supervisor-minted ``SagaResult/sagaId``, the target's signed receipt and
    /// the captured output bytes exactly as the bridge returned them (`nil`
    /// when absent), or throws its typed terminal.
    ///
    /// - Parameter options: The target context, the outlet, the input JSON,
    ///   the freshness nonce and timestamp, the chain depth and any UCAN proof
    ///   id.
    /// - Returns: The committed saga's ``SagaResult``.
    /// - Throws: ``ScpError/SagaAborted(msg:code:retryAfterMs:)`` (its
    ///   `retryAfterMs` is the limiter's back-off, or `nil`, never `0`),
    ///   ``ScpError/SagaNeedsRepair(msg:code:sagaId:)`` or
    ///   ``ScpError/SagaBusy(msg:code:contendedContext:)`` for a terminal that
    ///   did not commit; ``ScpError/Validation(msg:code:)`` for a nonce that is
    ///   not 16-byte hex or a malformed identifier; the bridge's typed error for
    ///   a target this instance does not hold; ``ScpError/Context(msg:code:)``
    ///   (`SCP-CTX-2001`) when this context is not active.
    ///
    /// ## Provenance
    ///
    /// - Spec section 6.2.4 (Cross-Context Outlet Invocation Saga)
    /// - ADR-049 §3a (per-participant-context-set saga gating)
    func invokeCrossContextSaga(options: InvokeCrossContextSagaOptions) async throws -> SagaResult {
        try await native.invokeCrossContextSaga(options: options, callerDid: defaultCallerDid)
    }

    /// Opens the spec section 6.2.4 cross-context streaming saga from this
    /// context and returns its ``StreamingSagaHandle``.
    ///
    /// Performs no I/O. The handle calls the UniFFI `outletStreamingSagaOpen`
    /// once, on its first drain, with this context as the source and the
    /// namespace's bound identity as the caller; an open refusal (the caller
    /// binding, a saga terminal, an input or UCAN refusal) surfaces there.
    /// The saga returns its chunks as they are produced and commits at
    /// seal-close (ADR-049 §3a). There is no grant or cancel: the credit window
    /// is fixed at open by `estimatedChunkCount` (spec section 6.2.5).
    ///
    /// - Parameter options: The members of ``InvokeCrossContextSagaOptions``
    ///   plus the UCAN, any proof tokens, the timeout and the credit window.
    /// - Returns: The lazily opening ``StreamingSagaHandle``.
    ///
    /// ## Provenance
    ///
    /// - Spec sections 6.2.4 and 5.4.5, ADR-049 §3a (SCP-OUT-047)
    func invokeCrossContextStreamingSaga(options: InvokeCrossContextStreamingSagaOptions) -> StreamingSagaHandle {
        StreamingSagaHandle(
            bridge: saga,
            params: StreamingSagaOpenParams(callerDid: defaultCallerDid, options: options)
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
    /// - Throws: the bridge's refusal for an expired or unknown session, as an
    ///   ``OutletError`` when its code lies in `SCP-OUTLET-6100..6179` and as
    ///   ``ScpError/Outlet(msg:code:)`` otherwise; ``ScpError/Context(msg:code:)``
    ///   (`SCP-CTX-2001`) when the context is not active.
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
