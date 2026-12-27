@testable import SCP
import XCTest

/// Contract tests for the `ctx.outlets` namespace (SCP-OUT-006 criteria 18-20
/// and 33-35, SCP-OUT-017 criterion 4).
///
/// ``OutletNamespaceTests`` drives ``OutletNamespace``, ``SessionsNamespace``
/// and ``OffersNamespace`` against ``RecordingOutletNative``, which records
/// each bridge call with its arguments. ``ContextOutletBridgeTests`` drives the
/// production ``ContextOutletBridge`` against a `Scp` subclass with no Rust
/// pointer, so it shows each call reaches the UniFFI function with the
/// context's handle and identity. No native code runs in either.
final class OutletNamespaceTests: XCTestCase {
    // MARK: - register

    /// `register` forwards the definition, and the definition carries the
    /// required `kind` (Swift has no `OutletDefinition` without one).
    func testRegisterForwardsTheDefinitionWithItsKind() async throws {
        let native = RecordingOutletNative(registerResult: "summarizer")
        let id = try await namespace(native).register(definition: definition(kind: .action))
        XCTAssertEqual(id, "summarizer")
        let calls = await native.calls
        XCTAssertEqual(calls, [.register(name: "summarizer", kind: .action)])
    }

    // MARK: - get and list

    func testGetParsesTheTermsIntoARegisteredOutlet() async throws {
        let native = RecordingOutletNative(getResult: .success(termsJson(id: "summarizer", kind: "Query")))
        let outlet = try await namespace(native).get(outletId: "summarizer")

        XCTAssertEqual(outlet.outletId, "summarizer")
        XCTAssertEqual(outlet.kind, .query)
        XCTAssertEqual(outlet.name, "summarizer")
        XCTAssertEqual(outlet.description, "Summarizes recent messages")
        XCTAssertEqual(outlet.operatorDid, "did:dht:operator")
        XCTAssertEqual(outlet.registeredAt, 1_700_000_000_000)
        // `terms` keeps every term, including those with no named field.
        XCTAssertEqual(outlet.terms["declared_capabilities"], .array([.string("messages:read")]))
        XCTAssertEqual(outlet.terms.count, 13)
        let calls = await native.calls
        XCTAssertEqual(calls, [.get(outletId: "summarizer")])
    }

    func testListParsesEveryTermsObject() async throws {
        let native = RecordingOutletNative(listResult: [
            termsJson(id: "summarizer", kind: "Query"),
            termsJson(id: "poster", kind: "Action")
        ])
        let outlets = try await namespace(native).list()
        XCTAssertEqual(outlets.map(\.outletId), ["summarizer", "poster"])
        XCTAssertEqual(outlets.map(\.kind), [.query, .action])
        let calls = await native.calls
        XCTAssertEqual(calls, [.list])
    }

    /// A terms JSON with a missing or mistyped field is a typed error, never a
    /// default.
    func testGetRefusesMalformedTerms() async throws {
        let malformed = [
            "not json",
            "[]",
            termsJson(id: "summarizer", kind: "Query", dropping: "kind"),
            termsJson(id: "summarizer", kind: "Neither"),
            termsJson(id: "summarizer", kind: "Query", dropping: "operator_did"),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""1700000000000""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: "-1")
        ]
        for json in malformed {
            let native = RecordingOutletNative(getResult: .success(json))
            do {
                _ = try await namespace(native).get(outletId: "summarizer")
                XCTFail("get must refuse malformed terms: \(json)")
            } catch let OutletError.protocolViolation(_, code) {
                XCTAssertEqual(code, "SCP-OUTLET-6100")
            }
        }
    }

    func testListRefusesAMalformedTermsObject() async throws {
        let native = RecordingOutletNative(listResult: [
            termsJson(id: "summarizer", kind: "Query"),
            termsJson(id: "poster", kind: "Action", dropping: "registered_at")
        ])
        do {
            _ = try await namespace(native).list()
            XCTFail("list must refuse a malformed terms object")
        } catch let OutletError.protocolViolation(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6100")
        }
    }

    // MARK: - update and deregister

    func testUpdateRefusesAnAbsentOutletWithoutRegistering() async throws {
        let native = RecordingOutletNative(listResult: [termsJson(id: "outlet-poster", kind: "Action", name: "poster")])
        do {
            _ = try await namespace(native).update(definition: definition(kind: .query))
            XCTFail("update must refuse an outlet the context does not hold")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6002")
        }
        let calls = await native.calls
        XCTAssertEqual(calls, [.list])
    }

    /// The bridge's id (`outlet-summarizer`) differs from the name, so
    /// `update` finds the outlet by its listed `name`, then registers.
    func testUpdateRegistersAnOutletListedUnderItsName() async throws {
        let native = RecordingOutletNative(
            listResult: [termsJson(id: "outlet-summarizer", kind: "Query", name: "summarizer")],
            registerResult: "outlet-summarizer"
        )
        let id = try await namespace(native).update(definition: definition(kind: .query))
        XCTAssertEqual(id, "outlet-summarizer")
        let calls = await native.calls
        XCTAssertEqual(calls, [.list, .register(name: "summarizer", kind: .query)])
    }

    func testDeregisterRefusesAnAbsentOutlet() async throws {
        let native = RecordingOutletNative()
        do {
            try await namespace(native).deregister(outletId: "summarizer")
            XCTFail("deregister must refuse an outlet the context does not hold")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6002")
        }
        let calls = await native.calls
        XCTAssertEqual(calls, [.get(outletId: "summarizer")])
    }

    /// No bridge removes an outlet, so after `get` finds it `deregister`
    /// refuses with `SCP-OUTLET-6036` and makes no other bridge call.
    func testDeregisterRefusesAHeldOutletAfterGetOnly() async throws {
        let native = RecordingOutletNative(getResult: .success(termsJson(id: "summarizer", kind: "Query")))
        do {
            try await namespace(native).deregister(outletId: "summarizer")
            XCTFail("deregister must refuse until an outlet Commit can be built")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6036")
        }
        let calls = await native.calls
        XCTAssertEqual(calls, [.get(outletId: "summarizer")])
    }

    // MARK: - verify

    func testVerifyForwardsTheOutletId() async throws {
        let native = RecordingOutletNative()
        let result = try await namespace(native).verify(outletId: "summarizer")
        XCTAssertEqual(result.outletId, "summarizer")
        let calls = await native.calls
        XCTAssertEqual(calls, [.verify(outletId: "summarizer")])
    }

    // MARK: - invokeCrossContext

    func testInvokeCrossContextForwardsEveryArgument() async throws {
        let native = RecordingOutletNative(invokeResult: #"{"ok":true}"#)
        let target = makeUnbackedContext(contextId: "ctx-target")
        let output = try await namespace(native).invokeCrossContext(
            target: target,
            outletId: "weather",
            input: Data(#"{"city":"Berlin"}"#.utf8),
            ucanToken: "ucan-1",
            chainDepth: 2,
            proofTokens: ["proof-1"]
        )
        XCTAssertEqual(output, #"{"ok":true}"#)
        let calls = await native.calls
        XCTAssertEqual(calls, [.invokeCrossContext(
            targetContextId: "ctx-target",
            outletId: "weather",
            inputJson: #"{"city":"Berlin"}"#,
            ucanToken: "ucan-1",
            chainDepth: 2,
            proofTokens: ["proof-1"]
        )])
    }

    func testInvokeCrossContextRefusesNonUtf8InputBeforeTheBridge() async throws {
        let native = RecordingOutletNative()
        do {
            _ = try await namespace(native).invokeCrossContext(
                target: makeUnbackedContext(contextId: "ctx-target"),
                outletId: "weather",
                input: Data([0xFF, 0xFE]),
                ucanToken: "ucan-1",
                chainDepth: 0
            )
            XCTFail("non-UTF-8 input must be refused")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6001")
        }
        let calls = await native.calls
        XCTAssertEqual(calls, [])
    }

    // MARK: - sessions

    /// `open` returns a ``SessionId``, and `invoke` and `close` take that
    /// value (a raw `String` does not compile there) and pass its `raw`.
    func testSessionsOpenInvokeAndCloseCarryTheSessionId() async throws {
        let native = RecordingOutletNative(invokeResult: #"{"n":1}"#, sessionId: "sess-1")
        let sessions = namespace(native).sessions

        let session = try await sessions.open(outletId: "counter", sourceContextId: "ctx-source", ttlSeconds: 60)
        XCTAssertEqual(session, SessionId(raw: "sess-1"))
        let output = try await sessions.invoke(
            sessionId: session,
            input: Data(#"{"step":1}"#.utf8),
            ucanToken: "ucan-1",
            proofTokens: nil
        )
        XCTAssertEqual(output, #"{"n":1}"#)
        try await sessions.close(sessionId: session)

        let calls = await native.calls
        XCTAssertEqual(calls, [
            .sessionCreate(outletId: "counter", sourceContextId: "ctx-source", ttlSeconds: 60),
            .sessionInvoke(sessionId: "sess-1", inputJson: #"{"step":1}"#, ucanToken: "ucan-1", proofTokens: nil),
            .sessionClose(sessionId: "sess-1")
        ])
    }

    // MARK: - offers

    func testOffersForwardAndListReturnsTheBridgeStrings() async throws {
        let native = RecordingOutletNative(interfaceListResult: [#"{"interface":1}"#, #"{"interface":2}"#])
        let offers = namespace(native).offers

        _ = try await offers.propose(outletId: "weather", targetContextId: "ctx-target", rateLimit: #"{"per_minute":10}"#)
        _ = try await offers.accept(offerJson: #"{"interface":1}"#)
        _ = try await offers.revoke(interfaceIdHex: "ab")
        let listed = try await offers.list()

        XCTAssertEqual(listed, [#"{"interface":1}"#, #"{"interface":2}"#])
        let calls = await native.calls
        XCTAssertEqual(calls, [
            .interfaceExpose(outletId: "weather", targetContextId: "ctx-target", rateLimitJson: #"{"per_minute":10}"#),
            .interfaceAccept(interfaceJson: #"{"interface":1}"#),
            .interfaceRevoke(interfaceIdHex: "ab"),
            .interfaceList
        ])
    }

    // MARK: - Helpers

    func namespace(_ native: RecordingOutletNative) -> OutletNamespace {
        OutletNamespace(native: native, bridge: FakeNative(), defaultCallerDid: "did:dht:caller")
    }
}

/// The production ``ContextOutletBridge`` reaches each UniFFI function with
/// the context's handle, and the context's identity where the bridge needs
/// the invoker.
final class ContextOutletBridgeTests: XCTestCase {
    func testReadsForwardTheContextHandle() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)
        let bridge = ContextOutletBridge(context: context)

        let terms = try await bridge.get(outletId: "summarizer")
        let listed = try await bridge.list()
        let interfaces = try await bridge.interfaceList()

        XCTAssertEqual(terms, "terms:summarizer")
        XCTAssertEqual(listed, ["terms:all"])
        XCTAssertEqual(interfaces, ["interface:all"])
        XCTAssertEqual(scp.calls, ["outletGet:summarizer", "outletList", "outletInterfaceList"])
        let handle = await context.handle
        XCTAssertEqual(scp.handles.count, 3)
        XCTAssertTrue(scp.handles.allSatisfy { $0 === handle })
    }

    func testCrossContextCallPassesBothHandlesAndTheBoundIdentity() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let source = makeUnbackedContext(contextId: "ctx-source", scp: scp)
        let target = makeUnbackedContext(contextId: "ctx-target", scp: scp)

        let output = try await ContextOutletBridge(context: source).invokeCrossContext(
            target: target,
            outletId: "weather",
            inputJson: "{}",
            ucanToken: "ucan-1",
            chainDepth: 1,
            proofTokens: nil
        )

        XCTAssertEqual(output, "cross:weather")
        XCTAssertEqual(scp.calls, ["outletInvokeCrossContext:weather:ucan-1:1"])
        let sourceHandle = await source.handle
        let targetHandle = await target.handle
        let identity = await source.identity
        XCTAssertEqual(scp.handles.count, 2)
        XCTAssertTrue(scp.handles.first === sourceHandle)
        XCTAssertTrue(scp.handles.last === targetHandle)
        XCTAssertTrue(scp.identities.first === identity)
    }

    func testSessionInvokePassesTheBoundIdentity() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        _ = try await ContextOutletBridge(context: context).sessionInvoke(
            sessionId: "sess-1",
            inputJson: "{}",
            ucanToken: "ucan-1",
            proofTokens: nil
        )

        XCTAssertEqual(scp.calls, ["outletSessionInvoke:sess-1"])
        let identity = await context.identity
        XCTAssertTrue(scp.identities.first === identity)
    }

    /// A write on a context whose cached state is not active refuses before
    /// any bridge call.
    func testWriteOnAnInactiveContextRefusesBeforeTheBridge() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp, state: .closed)
        do {
            _ = try await ContextOutletBridge(context: context).register(definition: definition(kind: .query))
            XCTFail("register must refuse on an inactive context")
        } catch let ScpError.Context(_, code) {
            XCTAssertEqual(code, "SCP-CTX-2001")
        }
        XCTAssertEqual(scp.calls, [])
    }
}

// MARK: - Shared fixtures

/// An outlet definition with every term set; `kind` is the one the test picks.
func definition(kind: OutletKind) -> OutletDefinition {
    OutletDefinition(
        name: "summarizer",
        description: "Summarizes recent messages",
        kind: kind,
        readsContext: [.messages],
        declaredCapabilities: ["messages:read"],
        inputSchemaJson: #"{"type":"object"}"#,
        outputSchemaJson: #"{"type":"object"}"#,
        aggregateSchemaJson: nil,
        operatorDid: "did:dht:operator",
        testVectorsJson: nil,
        implementationHash: Data(repeating: 0xCD, count: 32),
        cost: nil,
        messageCatalog: []
    )
}

/// The serde JSON of an `OutletRegistrationTerms` (13 fields), with
/// `dropping` removed, `name` defaulting to `id`, and `registered_at`
/// spelled as `registeredAt`.
func termsJson(
    id: String,
    kind: String,
    name: String? = nil,
    registeredAt: String = "1700000000000",
    dropping: String? = nil
) -> String {
    let fields: [(String, String)] = [
        ("outlet_id", #""\#(id)""#),
        ("kind", #""\#(kind)""#),
        ("reads_context", #"["Messages"]"#),
        ("declared_capabilities", #"["messages:read"]"#),
        ("name", #""\#(name ?? id)""#),
        ("description", #""Summarizes recent messages""#),
        ("operator_did", #""did:dht:operator""#),
        ("schema", #"{"input":{"type":"object"},"output":{"type":"object"}}"#),
        ("implementation_hash", "[" + Array(repeating: "205", count: 32).joined(separator: ",") + "]"),
        ("test_vectors", "[]"),
        ("cost", "null"),
        ("message_catalog", "[]"),
        ("registered_at", registeredAt)
    ]
    let members = fields
        .filter { $0.0 != dropping }
        .map { #""\#($0.0)":\#($0.1)"# }
    return "{" + members.joined(separator: ",") + "}"
}

/// A ``Context`` with no Rust handle behind it. Its `SCP` is a
/// ``RecordingScp``, whose `contextClose` returns without native code, so the
/// close `Context.deinit` schedules runs nothing native either.
func makeUnbackedContext(
    contextId: String,
    scp: RecordingScp = RecordingScp(noPointer: Scp.NoPointer()),
    state: ContextState = .active
) -> Context {
    Context(
        scp: SCP(inner: scp),
        handle: ContextHandle(noPointer: ContextHandle.NoPointer()),
        identity: Identity(noPointer: Identity.NoPointer()),
        contextId: contextId,
        creatorDid: "did:dht:creator",
        initialState: state
    )
}

// MARK: - Recording bridges

/// A recording ``OutletNamespaceNative``: each call appends a ``Call`` with
/// its arguments and returns the value the test configured.
actor RecordingOutletNative: OutletNamespaceNative {
    enum Call: Equatable {
        case register(name: String, kind: OutletKind)
        case get(outletId: String)
        case list
        case verify(outletId: String)
        case invokeCrossContext(
            targetContextId: String,
            outletId: String,
            inputJson: String,
            ucanToken: String,
            chainDepth: UInt8,
            proofTokens: [String]?
        )
        case sessionCreate(outletId: String, sourceContextId: String, ttlSeconds: UInt64?)
        case sessionInvoke(sessionId: String, inputJson: String, ucanToken: String, proofTokens: [String]?)
        case sessionClose(sessionId: String)
        case interfaceExpose(outletId: String, targetContextId: String, rateLimitJson: String?)
        case interfaceAccept(interfaceJson: String)
        case interfaceRevoke(interfaceIdHex: String)
        case interfaceList
    }

    private(set) var calls: [Call] = []
    private let getResult: Result<String, ScpError>
    private let listResult: [String]
    private let registerResult: String
    private let invokeResult: String
    private let sessionId: String
    private let interfaceListResult: [String]

    /// `getResult` defaults to the bridge's `SCP-OUTLET-6002` refusal: the
    /// context holds no outlet until a test says it does.
    init(
        getResult: Result<String, ScpError> = .failure(ScpError.Outlet(msg: "not found", code: "SCP-OUTLET-6002")),
        listResult: [String] = [],
        registerResult: String = "",
        invokeResult: String = "",
        sessionId: String = "",
        interfaceListResult: [String] = []
    ) {
        self.getResult = getResult
        self.listResult = listResult
        self.registerResult = registerResult
        self.invokeResult = invokeResult
        self.sessionId = sessionId
        self.interfaceListResult = interfaceListResult
    }

    func register(definition: OutletDefinition) async throws -> String {
        calls.append(.register(name: definition.name, kind: definition.kind))
        return registerResult
    }

    func get(outletId: String) async throws -> String {
        calls.append(.get(outletId: outletId))
        return try getResult.get()
    }

    func list() async throws -> [String] {
        calls.append(.list)
        return listResult
    }

    func verify(outletId: String) async throws -> OutletVerificationResult {
        calls.append(.verify(outletId: outletId))
        return OutletVerificationResult(outletId: outletId, passed: false, failures: [])
    }

    func invokeCrossContext(
        target: Context,
        outletId: String,
        inputJson: String,
        ucanToken: String,
        chainDepth: UInt8,
        proofTokens: [String]?
    ) async throws -> String {
        let targetContextId = await target.contextId
        calls.append(.invokeCrossContext(
            targetContextId: targetContextId,
            outletId: outletId,
            inputJson: inputJson,
            ucanToken: ucanToken,
            chainDepth: chainDepth,
            proofTokens: proofTokens
        ))
        return invokeResult
    }

    func sessionCreate(outletId: String, sourceContextId: String, ttlSeconds: UInt64?) async throws -> String {
        calls.append(.sessionCreate(outletId: outletId, sourceContextId: sourceContextId, ttlSeconds: ttlSeconds))
        return sessionId
    }

    func sessionInvoke(sessionId: String, inputJson: String, ucanToken: String, proofTokens: [String]?) async throws -> String {
        calls.append(.sessionInvoke(sessionId: sessionId, inputJson: inputJson, ucanToken: ucanToken, proofTokens: proofTokens))
        return invokeResult
    }

    func sessionClose(sessionId: String) async throws {
        calls.append(.sessionClose(sessionId: sessionId))
    }

    func interfaceExpose(outletId: String, targetContextId: String, rateLimitJson: String?) async throws -> String {
        calls.append(.interfaceExpose(outletId: outletId, targetContextId: targetContextId, rateLimitJson: rateLimitJson))
        return "{}"
    }

    func interfaceAccept(interfaceJson: String) async throws -> String {
        calls.append(.interfaceAccept(interfaceJson: interfaceJson))
        return interfaceJson
    }

    func interfaceRevoke(interfaceIdHex: String) async throws -> String {
        calls.append(.interfaceRevoke(interfaceIdHex: interfaceIdHex))
        return "{}"
    }

    func interfaceList() async throws -> [String] {
        calls.append(.interfaceList)
        return interfaceListResult
    }
}

/// A UniFFI `Scp` with no Rust pointer that records the outlet calls
/// ``ContextOutletBridge`` makes and the handles and identities it passes.
/// Inherits `Scp`'s `@unchecked Sendable`; each test touches it from one task.
final class RecordingScp: Scp {
    var calls: [String] = []
    var handles: [ContextHandle] = []
    var identities: [Identity] = []

    override func contextClose(handle _: ContextHandle, identity _: Identity) async throws {}

    override func outletGet(handle: ContextHandle, outletId: String) async throws -> String {
        calls.append("outletGet:\(outletId)")
        handles.append(handle)
        return "terms:\(outletId)"
    }

    override func outletList(handle: ContextHandle) async throws -> [String] {
        calls.append("outletList")
        handles.append(handle)
        return ["terms:all"]
    }

    override func outletInterfaceList(handle: ContextHandle) async throws -> [String] {
        calls.append("outletInterfaceList")
        handles.append(handle)
        return ["interface:all"]
    }

    override func outletRegister(handle: ContextHandle, definition: OutletDefinition) async throws -> String {
        calls.append("outletRegister:\(definition.name)")
        handles.append(handle)
        return definition.name
    }

    override func outletInvokeCrossContext(
        sourceHandle: ContextHandle,
        targetHandle: ContextHandle,
        outletId: String,
        inputJson _: String,
        identity: Identity,
        ucanToken: String,
        chainDepth: UInt8,
        proofTokens _: [String]?
    ) async throws -> String {
        calls.append("outletInvokeCrossContext:\(outletId):\(ucanToken):\(chainDepth)")
        handles.append(contentsOf: [sourceHandle, targetHandle])
        identities.append(identity)
        return "cross:\(outletId)"
    }

    override func outletSessionInvoke(
        handle: ContextHandle,
        sessionId: String,
        inputJson _: String,
        identity: Identity,
        ucanToken _: String,
        proofTokens _: [String]?
    ) async throws -> String {
        calls.append("outletSessionInvoke:\(sessionId)")
        handles.append(handle)
        identities.append(identity)
        return "{}"
    }
}
