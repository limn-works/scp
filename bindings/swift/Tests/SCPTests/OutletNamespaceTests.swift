@testable import SCP
import XCTest

/// Contract tests for the `ctx.outlets` namespace (SCP-OUT-006 criteria 18-20
/// and 33-37, SCP-OUT-017 criterion 4).
///
/// ``OutletNamespaceTests`` drives ``OutletNamespace``, ``SessionsNamespace``
/// and ``OffersNamespace`` against ``RecordingOutletNative``, which records
/// each bridge call with its arguments. ``ContextOutletBridgeTests`` drives the
/// production ``ContextOutletBridge`` against a `Scp` subclass with no Rust
/// pointer, so it shows each call reaches the UniFFI function with the
/// context's handle and identity. No native code runs in either.
final class OutletNamespaceTests: XCTestCase {
    /// The error every refusing bridge in these tests throws: a code the
    /// namespace must pass through unchanged, as the typed case it is.
    static let bridgeRefusal = ScpError.Permission(msg: "[SCP-PERM-3030] refused", code: "SCP-PERM-3030")

    // MARK: - Identifier types

    /// Spec 06 §6.2.1's example session id, `sched:abc123`, round-trips
    /// through each constructor: the SDK checks no format.
    func testEachIdentifierRoundTripsAnOpaqueValue() throws {
        XCTAssertEqual(try ContextId(raw: "sched:abc123").raw, "sched:abc123")
        XCTAssertEqual(try OutletId(raw: "sched:abc123").raw, "sched:abc123")
        XCTAssertEqual(try SessionId(raw: "sched:abc123").raw, "sched:abc123")
    }

    func testEachIdentifierRefusesAnEmptyString() {
        let constructors: [(String, () throws -> Any)] = [
            ("ContextId", { try ContextId(raw: "") }),
            ("OutletId", { try OutletId(raw: "") }),
            ("SessionId", { try SessionId(raw: "") })
        ]
        for (name, construct) in constructors {
            do {
                _ = try construct()
                XCTFail("\(name)(raw: \"\") must refuse")
            } catch let ScpError.Validation(_, code) {
                XCTAssertEqual(code, "SCP-VALID-7001", name)
            } catch {
                XCTFail("\(name)(raw: \"\") threw \(error), not ScpError.Validation")
            }
        }
    }

    /// Each binding below names the method's exact parameter types, so a
    /// signature that took a `String`, or that took the context and outlet
    /// identifiers in swappable slots, fails to compile. Each bound function
    /// is then called, and the recorded call shows which value went where.
    func testIdentifierTypesCannotBeSwappedOrReplacedByAString() async throws {
        XCTAssertNotEqual(ObjectIdentifier(ContextId.self), ObjectIdentifier(OutletId.self))
        XCTAssertNotEqual(ObjectIdentifier(OutletId.self), ObjectIdentifier(SessionId.self))
        XCTAssertNotEqual(ObjectIdentifier(ContextId.self), ObjectIdentifier(SessionId.self))
        XCTAssertFalse(("counter" as Any) is OutletId)

        let open: (SessionsNamespace) -> (OutletId, ContextId, UInt64?) async throws -> SessionId =
            SessionsNamespace.open(outletId:sourceContextId:ttlSeconds:)
        let sessionInvoke: (SessionsNamespace) -> (SessionId, String, String, [String]?) async throws -> String =
            SessionsNamespace.invoke(sessionId:inputJson:ucanToken:proofTokens:)
        let sessionClose: (SessionsNamespace) -> (SessionId) async throws -> Void =
            SessionsNamespace.close(sessionId:)
        let propose: (OffersNamespace) -> (OutletId, ContextId, String?) async throws -> String =
            OffersNamespace.propose(outletId:targetContextId:rateLimitJson:)
        let invoke: (OutletNamespace) -> (OutletId, String, String, String?, [String]?, String?, UInt32?, UInt32?) -> InvocationHandle =
            OutletNamespace.invoke(outletId:inputJson:ucanToken:callerDid:proofTokens:spendingUcan:timeoutMs:estimatedChunkCount:)

        let native = RecordingOutletNative(invokeResult: "{}", sessionId: "sess-1")
        let outlets = namespace(native)
        let session = try await open(outlets.sessions)(OutletId(raw: "counter"), ContextId(raw: "ctx-source"), nil)
        _ = try await sessionInvoke(outlets.sessions)(session, "{}", "ucan-1", nil)
        try await sessionClose(outlets.sessions)(session)
        _ = try await propose(outlets.offers)(OutletId(raw: "weather"), ContextId(raw: "ctx-target"), nil)
        let calls = await native.calls
        XCTAssertEqual(calls, [
            .sessionCreate(outletId: "counter", sourceContextId: "ctx-source", ttlSeconds: nil),
            .sessionInvoke(sessionId: "sess-1", inputJson: "{}", ucanToken: "ucan-1", proofTokens: nil),
            .sessionClose(sessionId: "sess-1"),
            .interfaceExpose(outletId: "weather", targetContextId: "ctx-target", rateLimitJson: nil)
        ])

        let stream = FakeNative()
        _ = try await invoke(streamNamespace(stream))(OutletId(raw: "weather"), "{}", "ucan-1", nil, nil, nil, nil, nil)
            .makeAsyncIterator().next()
        let opens = await stream.openCalls
        XCTAssertEqual(opens.map(\.outletId), ["weather"])
    }

    // MARK: - register

    /// `register` forwards the definition, and the definition carries the
    /// required `kind` (Swift has no `OutletDefinition` without one).
    func testRegisterForwardsTheDefinitionWithItsKind() async throws {
        let native = RecordingOutletNative(registerResult: "summarizer")
        let id = try await namespace(native).register(definition: definition(kind: .action))
        XCTAssertEqual(id, try OutletId(raw: "summarizer"))
        let calls = await native.calls
        XCTAssertEqual(calls, [.register(name: "summarizer", kind: .action)])
    }

    func testRegisterRefusesAnEmptyIdFromTheBridge() async throws {
        let native = RecordingOutletNative(registerResult: "")
        do {
            _ = try await namespace(native).register(definition: definition(kind: .query))
            XCTFail("an empty bridge outlet id must be refused")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6100")
        }
    }

    // MARK: - get and list

    func testGetParsesTheTermsIntoARegisteredOutlet() async throws {
        let native = RecordingOutletNative(getResult: .success(termsJson(id: "summarizer", kind: "Query")))
        let outlet = try await namespace(native).get(outletId: OutletId(raw: "summarizer"))

        XCTAssertEqual(outlet.outletId, try OutletId(raw: "summarizer"))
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

    /// `registered_at` crosses the bridge as a decimal string, so the whole
    /// `u64` range parses without loss.
    func testGetParsesRegisteredAtAcrossTheWholeU64Range() async throws {
        for (text, value) in [(#""0""#, UInt64.min), (#""18446744073709551615""#, UInt64.max)] {
            let native = RecordingOutletNative(getResult: .success(termsJson(id: "summarizer", kind: "Query", registeredAt: text)))
            let outlet = try await namespace(native).get(outletId: OutletId(raw: "summarizer"))
            XCTAssertEqual(outlet.registeredAt, value, text)
        }
    }

    func testListParsesEveryTermsObject() async throws {
        let native = RecordingOutletNative(listResult: [
            termsJson(id: "summarizer", kind: "Query"),
            termsJson(id: "poster", kind: "Action")
        ])
        let outlets = try await namespace(native).list()
        XCTAssertEqual(outlets.map(\.outletId.raw), ["summarizer", "poster"])
        XCTAssertEqual(outlets.map(\.kind), [.query, .action])
        let calls = await native.calls
        XCTAssertEqual(calls, [.list])
    }

    /// A terms JSON with a missing or mistyped field, or a `registered_at`
    /// that breaks the one parse rule, is `ScpError.Outlet` `SCP-OUTLET-6100`,
    /// never a default and never the streaming `OutletError`.
    func testGetRefusesMalformedTerms() async throws {
        let malformed = [
            "not json",
            "[]",
            termsJson(id: "summarizer", kind: "Query", dropping: "kind"),
            termsJson(id: "summarizer", kind: "Neither"),
            termsJson(id: "summarizer", kind: "Query", dropping: "operator_did"),
            termsJson(id: "", kind: "Query"),
            termsJson(id: "summarizer", kind: "Query", registeredAt: "1700000000000"),
            termsJson(id: "summarizer", kind: "Query", registeredAt: "null"),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""-1""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""+1""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""01""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""1.5""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #"" 1""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""١""#),
            termsJson(id: "summarizer", kind: "Query", registeredAt: #""18446744073709551616""#)
        ]
        for json in malformed {
            let native = RecordingOutletNative(getResult: .success(json))
            do {
                _ = try await namespace(native).get(outletId: OutletId(raw: "summarizer"))
                XCTFail("get must refuse malformed terms: \(json)")
            } catch let ScpError.Outlet(_, code) {
                XCTAssertEqual(code, "SCP-OUTLET-6100", json)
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
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6100")
        }
    }

    // MARK: - update and deregister

    /// `update` makes one bridge call, `outletUpdate`, with no list or get
    /// first, and surfaces the bridge's `SCP-OUTLET-6036` (SCP-342).
    func testUpdateMakesOneOutletUpdateCallAndSurfacesItsRefusal() async throws {
        let native = RecordingOutletNative(failure: ScpError.Outlet(msg: "refused", code: "SCP-OUTLET-6036"))
        do {
            _ = try await namespace(native).update(definition: definition(kind: .query))
            XCTFail("update must surface the bridge's refusal")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6036")
        }
        let calls = await native.calls
        XCTAssertEqual(calls, [.update(name: "summarizer", kind: .query)])
    }

    func testUpdateReturnsTheIdTheBridgeReturned() async throws {
        let native = RecordingOutletNative(updateResult: "outlet-summarizer")
        let id = try await namespace(native).update(definition: definition(kind: .action))
        XCTAssertEqual(id, try OutletId(raw: "outlet-summarizer"))
        let calls = await native.calls
        XCTAssertEqual(calls, [.update(name: "summarizer", kind: .action)])
    }

    /// `deregister` makes one bridge call, `outletDeregister`, with no get
    /// first, and surfaces the bridge's `SCP-OUTLET-6036` (SCP-342).
    func testDeregisterMakesOneOutletDeregisterCallAndSurfacesItsRefusal() async throws {
        let native = RecordingOutletNative(failure: ScpError.Outlet(msg: "refused", code: "SCP-OUTLET-6036"))
        do {
            try await namespace(native).deregister(outletId: OutletId(raw: "summarizer"))
            XCTFail("deregister must surface the bridge's refusal")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6036")
        }
        let calls = await native.calls
        XCTAssertEqual(calls, [.deregister(outletId: "summarizer")])
    }

    // MARK: - verify

    func testVerifyForwardsTheOutletId() async throws {
        let native = RecordingOutletNative()
        let result = try await namespace(native).verify(outletId: OutletId(raw: "summarizer"))
        XCTAssertEqual(result.outletId, "summarizer")
        let calls = await native.calls
        XCTAssertEqual(calls, [.verify(outletId: "summarizer")])
    }

    // MARK: - sessions

    /// `open` returns a ``SessionId``, and `invoke` and `close` take that
    /// value (a raw `String` does not compile there) and pass its `raw`.
    func testSessionsOpenInvokeAndCloseCarryTheSessionId() async throws {
        let native = RecordingOutletNative(invokeResult: #"{"n":1}"#, sessionId: "sess-1")
        let sessions = namespace(native).sessions

        let session = try await sessions.open(
            outletId: OutletId(raw: "counter"),
            sourceContextId: ContextId(raw: "ctx-source"),
            ttlSeconds: 60
        )
        XCTAssertEqual(session, try SessionId(raw: "sess-1"))
        let output = try await sessions.invoke(
            sessionId: session,
            inputJson: #"{"step":1}"#,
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

    func testSessionsOpenRefusesAnEmptyIdFromTheBridge() async throws {
        let native = RecordingOutletNative(sessionId: "")
        do {
            _ = try await namespace(native).sessions.open(
                outletId: OutletId(raw: "counter"),
                sourceContextId: ContextId(raw: "ctx-source")
            )
            XCTFail("an empty bridge session id must be refused")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6100")
        }
    }

    // MARK: - offers

    func testOffersForwardAndListReturnsTheBridgeStrings() async throws {
        let native = RecordingOutletNative(interfaceListResult: [#"{"interface":1}"#, #"{"interface":2}"#])
        let offers = namespace(native).offers

        _ = try await offers.propose(
            outletId: OutletId(raw: "weather"),
            targetContextId: ContextId(raw: "ctx-target"),
            rateLimitJson: #"{"per_minute":10}"#
        )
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

    /// A well-formed §6.2.4 asserted nonce: 32 hex characters.
    var nonce: String {
        String(repeating: "ab", count: 16)
    }

    func namespace(_ native: RecordingOutletNative) -> OutletNamespace {
        OutletNamespace(native: native, bridge: FakeNative(), saga: FakeSagaNative(), defaultCallerDid: "did:dht:caller")
    }

    func streamNamespace(_ stream: FakeNative) -> OutletNamespace {
        OutletNamespace(native: RecordingOutletNative(), bridge: stream, saga: FakeSagaNative(), defaultCallerDid: "did:dht:caller")
    }

    func sagaNamespace(_ saga: FakeSagaNative) -> OutletNamespace {
        OutletNamespace(native: RecordingOutletNative(), bridge: FakeNative(), saga: saga, defaultCallerDid: "did:dht:caller")
    }

    func sagaOptions(chainDepth: UInt8 = 0, ucanProofId: String? = nil) throws -> InvokeCrossContextSagaOptions {
        try InvokeCrossContextSagaOptions(
            target: ContextId(raw: "ctx-target"),
            outletId: OutletId(raw: "weather"),
            inputJson: #"{"city":"Berlin"}"#,
            assertedNonceHex: nonce,
            timestampMs: 1_700_000_000_000,
            chainDepth: chainDepth,
            ucanProofId: ucanProofId
        )
    }

    /// Runs `verb` against a bridge that refuses every call with
    /// ``bridgeRefusal``, and asserts the verb made `expectedCall` alone and
    /// threw that `ScpError.Permission` with its code.
    func assertRejectsWithTheBridgeError(
        _ expectedCall: RecordingOutletNative.Call,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ verb: (OutletNamespace) async throws -> Void
    ) async {
        let native = RecordingOutletNative(failure: Self.bridgeRefusal)
        do {
            try await verb(namespace(native))
            XCTFail("the verb must reject with the bridge's error", file: file, line: line)
        } catch let ScpError.Permission(_, code) {
            XCTAssertEqual(code, "SCP-PERM-3030", file: file, line: line)
        } catch {
            XCTFail("expected ScpError.Permission, got \(error)", file: file, line: line)
        }
        let calls = await native.calls
        XCTAssertEqual(calls, [expectedCall], file: file, line: line)
    }
}

// MARK: - Cross-context sagas, Context.id and terms

extension OutletNamespaceTests {
    /// Each initializer names its exact parameter types, so options that took
    /// a `String` for the target or the outlet, took the two identifiers in
    /// swappable slots, or took a source context or a caller DID fail to
    /// compile; the stored members carry no source either.
    func testSagaOptionsTakeTypedIdsAndNoSourceMember() throws {
        let unary: (ContextId, OutletId, String, String, UInt64, UInt8, String?) -> InvokeCrossContextSagaOptions =
            InvokeCrossContextSagaOptions.init(target:outletId:inputJson:assertedNonceHex:timestampMs:chainDepth:ucanProofId:)
        let streaming: (ContextId, OutletId, String, String, UInt64, UInt8, String, [String]?, String?, UInt32?, UInt32?)
            -> InvokeCrossContextStreamingSagaOptions =
            InvokeCrossContextStreamingSagaOptions.init(
                target:outletId:inputJson:assertedNonceHex:timestampMs:chainDepth:ucanToken:proofTokens:ucanProofId:timeoutMs:estimatedChunkCount:
            )
        let unaryTarget: KeyPath<InvokeCrossContextSagaOptions, ContextId> = \.target
        let unaryOutlet: KeyPath<InvokeCrossContextSagaOptions, OutletId> = \.outletId
        let streamingTarget: KeyPath<InvokeCrossContextStreamingSagaOptions, ContextId> = \.target
        let streamingOutlet: KeyPath<InvokeCrossContextStreamingSagaOptions, OutletId> = \.outletId

        let options = try unary(ContextId(raw: "ctx-target"), OutletId(raw: "weather"), "{}", nonce, 1, 0, nil)
        let streamOptions = try streaming(ContextId(raw: "ctx-target"), OutletId(raw: "weather"), "{}", nonce, 1, 0, "ucan-1", nil, nil, nil, nil)
        XCTAssertEqual(options[keyPath: unaryTarget].raw, "ctx-target")
        XCTAssertEqual(options[keyPath: unaryOutlet].raw, "weather")
        XCTAssertEqual(streamOptions[keyPath: streamingTarget].raw, "ctx-target")
        XCTAssertEqual(streamOptions[keyPath: streamingOutlet].raw, "weather")
        XCTAssertEqual(
            Mirror(reflecting: options).children.compactMap(\.label),
            ["target", "outletId", "inputJson", "assertedNonceHex", "timestampMs", "chainDepth", "ucanProofId"]
        )
        XCTAssertEqual(
            Mirror(reflecting: streamOptions).children.compactMap(\.label),
            [
                "target", "outletId", "inputJson", "assertedNonceHex", "timestampMs", "chainDepth",
                "ucanToken", "proofTokens", "ucanProofId", "timeoutMs", "estimatedChunkCount"
            ]
        )
    }

    /// `invokeCrossContextSaga` makes one bridge call with the options as
    /// given and the namespace's bound DID as the caller, and returns the
    /// bridge's result unchanged.
    func testInvokeCrossContextSagaMakesOneCallWithTheTargetAndTheBoundDid() async throws {
        let committed = SagaResult(sagaId: "saga-1", receipt: Data([1]), output: Data([2]))
        let native = RecordingOutletNative(sagaResult: committed)
        let options = try sagaOptions(chainDepth: 2, ucanProofId: "proof-id-1")

        let result = try await namespace(native).invokeCrossContextSaga(options: options)

        XCTAssertEqual(result, committed)
        let calls = await native.calls
        XCTAssertEqual(calls, [.invokeCrossContextSaga(options: options, callerDid: "did:dht:caller")])
    }

    /// `invokeCrossContextStreamingSaga` opens nothing until the first drain,
    /// then opens once with the target's id, the bound DID and every option.
    func testInvokeCrossContextStreamingSagaOpensOnceOnFirstDrain() async throws {
        let saga = FakeSagaNative()
        let options = try InvokeCrossContextStreamingSagaOptions(
            target: ContextId(raw: "ctx-target"),
            outletId: OutletId(raw: "weather"),
            inputJson: #"{"city":"Berlin"}"#,
            assertedNonceHex: nonce,
            timestampMs: UInt64.max,
            chainDepth: UInt8.max,
            ucanToken: "ucan-1",
            proofTokens: ["proof-1"],
            ucanProofId: "proof-id-1",
            timeoutMs: UInt32.max,
            estimatedChunkCount: 8
        )
        let handle = sagaNamespace(saga).invokeCrossContextStreamingSaga(options: options)
        let before = await saga.openCalls
        XCTAssertEqual(before, 0)

        _ = try await handle.makeAsyncIterator().next()

        let opened = await saga.openedParams
        XCTAssertEqual(opened, [StreamingSagaOpenParams(callerDid: "did:dht:caller", options: options)])
        XCTAssertEqual(opened.first?.targetContextId, "ctx-target")
        XCTAssertEqual(opened.first?.outletId, "weather")
        XCTAssertEqual(opened.first?.callerDid, "did:dht:caller")
        XCTAssertEqual(opened.first?.timeoutMs, UInt32.max)
    }

    /// The bridge's typed open refusal surfaces on the first drain.
    func testInvokeCrossContextStreamingSagaRejectsAtOpenWithTheBridgeError() async throws {
        let saga = FakeSagaNative(openError: Self.bridgeRefusal)
        let handle = try sagaNamespace(saga).invokeCrossContextStreamingSaga(options: InvokeCrossContextStreamingSagaOptions(
            target: ContextId(raw: "ctx-target"),
            outletId: OutletId(raw: "weather"),
            inputJson: "{}",
            assertedNonceHex: nonce,
            timestampMs: 1,
            chainDepth: 0,
            ucanToken: "ucan-1"
        ))
        do {
            _ = try await handle.aggregate()
            XCTFail("the streaming saga must surface the bridge's open refusal")
        } catch let ScpError.Permission(_, code) {
            XCTAssertEqual(code, "SCP-PERM-3030")
        }
        let opens = await saga.openCalls
        XCTAssertEqual(opens, 1)
    }

    // MARK: - Context.id and terms

    /// `ctx.id` is the context's identifier as a `ContextId`.
    func testContextIdIsTheContextsIdentifierAsAContextId() throws {
        let context = makeUnbackedContext(contextId: "ctx-source")
        XCTAssertEqual(try context.id, try ContextId(raw: "ctx-source"))
    }

    /// `terms["registered_at"]` is the parsed `UInt64` `registeredAt` holds,
    /// across the whole `u64` range, never the bridge's decimal string.
    func testTermsCarryRegisteredAtAsTheParsedUInt64() async throws {
        for (text, value) in [(#""0""#, UInt64.min), (#""18446744073709551615""#, UInt64.max)] {
            let native = RecordingOutletNative(getResult: .success(termsJson(id: "summarizer", kind: "Query", registeredAt: text)))
            let outlet = try await namespace(native).get(outletId: OutletId(raw: "summarizer"))
            XCTAssertEqual(outlet.terms["registered_at"], .unsignedInteger(value), text)
            XCTAssertEqual(outlet.terms["registered_at"], .unsignedInteger(outlet.registeredAt), text)
        }
    }
}

// MARK: - Typed rejection

extension OutletNamespaceTests {
    // Every verb passes the bridge's typed error through unchanged.

    func testRegisterRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.register(name: "summarizer", kind: .query)) {
            _ = try await $0.register(definition: definition(kind: .query))
        }
    }

    func testUpdateRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.update(name: "summarizer", kind: .query)) {
            _ = try await $0.update(definition: definition(kind: .query))
        }
    }

    func testDeregisterRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.deregister(outletId: "summarizer")) {
            try await $0.deregister(outletId: OutletId(raw: "summarizer"))
        }
    }

    func testGetRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.get(outletId: "summarizer")) {
            _ = try await $0.get(outletId: OutletId(raw: "summarizer"))
        }
    }

    func testListRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.list) {
            _ = try await $0.list()
        }
    }

    func testVerifyRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.verify(outletId: "summarizer")) {
            _ = try await $0.verify(outletId: OutletId(raw: "summarizer"))
        }
    }

    func testInvokeCrossContextSagaRejectsWithTheBridgeError() async throws {
        let options = try sagaOptions()
        await assertRejectsWithTheBridgeError(.invokeCrossContextSaga(options: options, callerDid: "did:dht:caller")) {
            _ = try await $0.invokeCrossContextSaga(options: options)
        }
    }

    func testSessionsOpenRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.sessionCreate(outletId: "counter", sourceContextId: "ctx-source", ttlSeconds: nil)) {
            _ = try await $0.sessions.open(outletId: OutletId(raw: "counter"), sourceContextId: ContextId(raw: "ctx-source"))
        }
    }

    func testSessionsInvokeRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.sessionInvoke(sessionId: "sess-1", inputJson: "{}", ucanToken: "ucan-1", proofTokens: nil)) {
            _ = try await $0.sessions.invoke(sessionId: SessionId(raw: "sess-1"), inputJson: "{}", ucanToken: "ucan-1")
        }
    }

    func testSessionsCloseRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.sessionClose(sessionId: "sess-1")) {
            try await $0.sessions.close(sessionId: SessionId(raw: "sess-1"))
        }
    }

    func testOffersProposeRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.interfaceExpose(outletId: "weather", targetContextId: "ctx-target", rateLimitJson: nil)) {
            _ = try await $0.offers.propose(outletId: OutletId(raw: "weather"), targetContextId: ContextId(raw: "ctx-target"))
        }
    }

    func testOffersAcceptRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.interfaceAccept(interfaceJson: "{}")) {
            _ = try await $0.offers.accept(offerJson: "{}")
        }
    }

    func testOffersRevokeRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.interfaceRevoke(interfaceIdHex: "ab")) {
            _ = try await $0.offers.revoke(interfaceIdHex: "ab")
        }
    }

    func testOffersListRejectsWithTheBridgeError() async {
        await assertRejectsWithTheBridgeError(.interfaceList) {
            _ = try await $0.offers.list()
        }
    }

    /// `invoke` opens lazily, so the open-time refusal surfaces on the first
    /// drain, as the bridge's typed case.
    func testInvokeRejectsAtOpenWithTheBridgeError() async throws {
        let stream = FakeNative(openError: Self.bridgeRefusal)
        let handle = try streamNamespace(stream).invoke(outletId: OutletId(raw: "weather"), inputJson: "{}", ucanToken: "ucan-1")
        do {
            _ = try await handle.aggregate()
            XCTFail("invoke must surface the bridge's open refusal")
        } catch let ScpError.Permission(_, code) {
            XCTAssertEqual(code, "SCP-PERM-3030")
        }
        let opens = await stream.openCalls
        XCTAssertEqual(opens.map(\.outletId), ["weather"])
    }
}

// MARK: - Numeric options and token redaction

extension OutletNamespaceTests {
    // MARK: - Numeric options carry the bridge's integer types

    // Each numeric option is the bridge parameter's own unsigned type, so a
    // fraction, a negative or an over-range value is a compile error and
    // never reaches the bridge. Each test pins the declared type and shows
    // both ends of its range reach the bridge unchanged.

    func testChainDepthIsTheBridgeU8AndForwardsBothEndsOfItsRange() async throws {
        let field: KeyPath<InvokeCrossContextSagaOptions, UInt8> = \.chainDepth
        for depth in [UInt8.min, UInt8.max] {
            let native = RecordingOutletNative()
            let options = try sagaOptions(chainDepth: depth)
            XCTAssertEqual(options[keyPath: field], depth)
            _ = try await namespace(native).invokeCrossContextSaga(options: options)
            let calls = await native.calls
            XCTAssertEqual(calls, [.invokeCrossContextSaga(options: options, callerDid: "did:dht:caller")])
        }
    }

    func testTtlSecondsIsTheBridgeU64AndForwardsBothEndsOfItsRange() async throws {
        let open: (SessionsNamespace) -> (OutletId, ContextId, UInt64?) async throws -> SessionId =
            SessionsNamespace.open(outletId:sourceContextId:ttlSeconds:)
        for ttl in [UInt64.min, UInt64.max] {
            let native = RecordingOutletNative(sessionId: "sess-1")
            _ = try await open(namespace(native).sessions)(OutletId(raw: "counter"), ContextId(raw: "ctx-source"), ttl)
            let calls = await native.calls
            XCTAssertEqual(calls, [.sessionCreate(outletId: "counter", sourceContextId: "ctx-source", ttlSeconds: ttl)])
        }
    }

    func testTimeoutMsIsTheBridgeU32AndForwardsBothEndsOfItsRange() async throws {
        for timeout in [UInt32.min, UInt32.max] {
            let stream = FakeNative()
            let handle: InvocationHandle = try streamNamespace(stream).invoke(
                outletId: OutletId(raw: "weather"),
                inputJson: "{}",
                ucanToken: "ucan-1",
                timeoutMs: timeout
            )
            _ = try await handle.makeAsyncIterator().next()
            let opens = await stream.openCalls
            XCTAssertEqual(opens.map(\.timeoutMs), [timeout])
        }
    }

    func testEstimatedChunkCountIsTheBridgeU32AndForwardsBothEndsOfItsRange() async throws {
        for count in [UInt32.min, UInt32.max] {
            let stream = FakeNative()
            let handle: InvocationHandle = try streamNamespace(stream).invoke(
                outletId: OutletId(raw: "weather"),
                inputJson: "{}",
                ucanToken: "ucan-1",
                estimatedChunkCount: count
            )
            _ = try await handle.makeAsyncIterator().next()
            let opens = await stream.openCalls
            XCTAssertEqual(opens.map(\.estimatedChunkCount), [count])
        }
    }

    // MARK: - Token redaction

    /// No type holding a UCAN or proof token prints one in its description,
    /// its debug description, `dump`, or its reflection mirror.
    func testTokenHoldingTypesPrintNoToken() throws {
        let secrets = ["ucan-secret", "proof-secret", "spend-secret"]
        let values: [Any] = try [
            InvokeCrossContextStreamingSagaOptions(
                target: ContextId(raw: "ctx-target"),
                outletId: OutletId(raw: "weather"),
                inputJson: "{}",
                assertedNonceHex: String(repeating: "ab", count: 16),
                timestampMs: 1,
                chainDepth: 1,
                ucanToken: "ucan-secret",
                proofTokens: ["proof-secret"]
            ),
            OutletStreamOpenParams(
                outletId: "weather",
                inputJson: "{}",
                callerDid: "did:dht:caller",
                ucanToken: "ucan-secret",
                proofTokens: ["proof-secret"],
                spendingUcan: "spend-secret",
                timeoutMs: 5,
                estimatedChunkCount: 3
            ),
            StreamingSagaOpenParams(
                callerDid: "did:dht:caller",
                options: InvokeCrossContextStreamingSagaOptions(
                    target: ContextId(raw: "ctx-target"),
                    outletId: OutletId(raw: "weather"),
                    inputJson: "{}",
                    assertedNonceHex: String(repeating: "ab", count: 16),
                    timestampMs: 1,
                    chainDepth: 0,
                    ucanToken: "ucan-secret",
                    proofTokens: ["proof-secret"]
                )
            )
        ]
        for value in values {
            var dumped = ""
            dump(value, to: &dumped)
            let children = Mirror(reflecting: value).children.map { String(describing: $0.value) }
            let renderings = [String(describing: value), String(reflecting: value), dumped] + children
            for text in renderings {
                for secret in secrets {
                    XCTAssertFalse(text.contains(secret), "\(type(of: value)) printed \(secret): \(text)")
                }
            }
            XCTAssertTrue(String(describing: value).contains("ucanToken: <redacted>"), String(describing: value))
            XCTAssertTrue(String(reflecting: value).contains("proofTokens: <redacted>"), String(reflecting: value))
        }
    }
}

/// The production ``ContextOutletBridge`` reaches each UniFFI function with
/// the context's handle, every argument it was given, and the context's
/// identity where the bridge needs the invoker.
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
        await assertEveryHandleIsTheContexts(scp, context, count: 3)
    }

    /// The unary saga reaches `outletInvokeCrossContextSaga` once, with the
    /// context's handle as the source, the target's id, the caller DID and
    /// every option in its slot.
    func testCrossContextSagaPassesTheSourceHandleTheTargetIdAndTheCallerDid() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let source = makeUnbackedContext(contextId: "ctx-source", scp: scp)
        let options = try InvokeCrossContextSagaOptions(
            target: ContextId(raw: "ctx-target"),
            outletId: OutletId(raw: "weather"),
            inputJson: #"{"city":"Berlin"}"#,
            assertedNonceHex: "nonce-hex",
            timestampMs: 7,
            chainDepth: 1,
            ucanProofId: "proof-id-1"
        )

        let result = try await ContextOutletBridge(context: source).invokeCrossContextSaga(options: options, callerDid: "did:dht:caller")

        XCTAssertEqual(result.sagaId, "saga:weather")
        XCTAssertEqual(
            scp.calls,
            [#"outletInvokeCrossContextSaga:ctx-target:did:dht:caller:weather:{"city":"Berlin"}:nonce-hex:7:1:Optional("proof-id-1")"#]
        )
        await assertEveryHandleIsTheContexts(scp, source, count: 1)
    }

    func testCrossContextSagaOnAnInactiveContextRefusesBeforeTheBridge() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let source = makeUnbackedContext(contextId: "ctx-source", scp: scp, state: .closed)
        do {
            _ = try await ContextOutletBridge(context: source).invokeCrossContextSaga(
                options: InvokeCrossContextSagaOptions(
                    target: ContextId(raw: "ctx-target"),
                    outletId: OutletId(raw: "weather"),
                    inputJson: "{}",
                    assertedNonceHex: "nonce-hex",
                    timestampMs: 7,
                    chainDepth: 0
                ),
                callerDid: "did:dht:caller"
            )
            XCTFail("the saga must refuse on an inactive context")
        } catch let ScpError.Context(_, code) {
            XCTAssertEqual(code, "SCP-CTX-2001")
        }
        XCTAssertEqual(scp.calls, [])
    }

    /// The streaming saga's open reaches `outletStreamingSagaOpen` once, with
    /// the source handle, the target's id, the caller DID, and the UCAN, proof
    /// tokens and proof id in one `OutletStreamAuthority`.
    func testStreamingSagaOpenPassesTheSourceHandleTheTargetIdAndTheCallerDid() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let source = makeUnbackedContext(contextId: "ctx-source", scp: scp)
        let bridge = await ContextSagaStreamBridge(scp: source.scp, sourceHandle: source.handle)
        let params = try StreamingSagaOpenParams(
            callerDid: "did:dht:caller",
            options: InvokeCrossContextStreamingSagaOptions(
                target: ContextId(raw: "ctx-target"),
                outletId: OutletId(raw: "weather"),
                inputJson: "{}",
                assertedNonceHex: "nonce-hex",
                timestampMs: 7,
                chainDepth: 1,
                ucanToken: "ucan-1",
                proofTokens: ["proof-1"],
                ucanProofId: "proof-id-1",
                timeoutMs: 5,
                estimatedChunkCount: 3
            )
        )

        let sagaId = try await bridge.openSaga(params)

        XCTAssertEqual(sagaId, "stream-saga:weather")
        XCTAssertEqual(
            scp.calls,
            [#"outletStreamingSagaOpen:ctx-target:did:dht:caller:weather:{}:nonce-hex:7:1:Optional(5):Optional(3)"#]
        )
        XCTAssertEqual(scp.authorities, [OutletStreamAuthority(ucanToken: "ucan-1", proofTokens: ["proof-1"], ucanProofId: "proof-id-1")])
        await assertEveryHandleIsTheContexts(scp, source, count: 1)
    }

    func testSessionCreateForwardsEveryArgument() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        let session = try await ContextOutletBridge(context: context).sessionCreate(
            outletId: "counter",
            sourceContextId: "ctx-caller",
            ttlSeconds: 60
        )

        XCTAssertEqual(session, "session:counter")
        XCTAssertEqual(scp.calls, ["outletSessionCreate:counter:ctx-caller:Optional(60)"])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    func testSessionInvokePassesEveryArgumentAndTheBoundIdentity() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        let output = try await ContextOutletBridge(context: context).sessionInvoke(
            sessionId: "sess-1",
            inputJson: #"{"step":1}"#,
            ucanToken: "ucan-1",
            proofTokens: ["proof-1"]
        )

        XCTAssertEqual(output, "session-output:sess-1")
        XCTAssertEqual(scp.calls, [#"outletSessionInvoke:sess-1:{"step":1}:ucan-1:["proof-1"]"#])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
        await assertEveryIdentityIsTheContexts(scp, context, count: 1)
    }

    func testSessionCloseForwardsTheSessionId() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        try await ContextOutletBridge(context: context).sessionClose(sessionId: "sess-1")

        XCTAssertEqual(scp.calls, ["outletSessionClose:sess-1"])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    func testInterfaceExposeForwardsEveryArgumentInItsSlot() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        let offer = try await ContextOutletBridge(context: context).interfaceExpose(
            outletId: "weather",
            targetContextId: "ctx-target",
            rateLimitJson: #"{"per_minute":10}"#
        )

        XCTAssertEqual(offer, "offer:weather:ctx-target")
        XCTAssertEqual(scp.calls, [#"outletInterfaceExpose:weather:ctx-target:Optional("{\"per_minute\":10}")"#])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    func testInterfaceAcceptForwardsTheOffer() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        let accepted = try await ContextOutletBridge(context: context).interfaceAccept(interfaceJson: #"{"interface":1}"#)

        XCTAssertEqual(accepted, #"accepted:{"interface":1}"#)
        XCTAssertEqual(scp.calls, [#"outletInterfaceAccept:{"interface":1}"#])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    func testInterfaceRevokeForwardsTheInterfaceId() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        let revoked = try await ContextOutletBridge(context: context).interfaceRevoke(interfaceIdHex: "ab")

        XCTAssertEqual(revoked, "revoked:ab")
        XCTAssertEqual(scp.calls, ["outletInterfaceRevoke:ab"])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    func testVerifyForwardsTheOutletIdAndReturnsTheBridgeResult() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        let result = try await ContextOutletBridge(context: context).verify(outletId: "summarizer")

        XCTAssertEqual(result.outletId, "verified:summarizer")
        XCTAssertEqual(result.failures, ["no executor"])
        XCTAssertEqual(scp.calls, ["outletVerify:summarizer"])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    func testUpdateForwardsTheDefinitionToOutletUpdate() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        let id = try await ContextOutletBridge(context: context).update(definition: definition(kind: .action))

        XCTAssertEqual(id, "updated:summarizer")
        XCTAssertEqual(scp.calls, ["outletUpdate:summarizer:action"])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    func testDeregisterForwardsTheOutletIdToOutletDeregister() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp)

        try await ContextOutletBridge(context: context).deregister(outletId: "summarizer")

        XCTAssertEqual(scp.calls, ["outletDeregister:summarizer"])
        await assertEveryHandleIsTheContexts(scp, context, count: 1)
    }

    /// A write on a context whose cached state is not active refuses before
    /// any bridge call.
    func testWriteOnAnInactiveContextRefusesBeforeTheBridge() async throws {
        let scp = RecordingScp(noPointer: Scp.NoPointer())
        let context = makeUnbackedContext(contextId: "ctx-source", scp: scp, state: .closed)
        let bridge = ContextOutletBridge(context: context)
        let writes: [(String, () async throws -> Void)] = [
            ("register", { _ = try await bridge.register(definition: definition(kind: .query)) }),
            ("update", { _ = try await bridge.update(definition: definition(kind: .query)) }),
            ("deregister", { try await bridge.deregister(outletId: "summarizer") })
        ]
        for (name, write) in writes {
            do {
                try await write()
                XCTFail("\(name) must refuse on an inactive context")
            } catch let ScpError.Context(_, code) {
                XCTAssertEqual(code, "SCP-CTX-2001", name)
            }
        }
        XCTAssertEqual(scp.calls, [])
    }

    // MARK: - Helpers

    func assertEveryHandleIsTheContexts(
        _ scp: RecordingScp,
        _ context: Context,
        count: Int,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        let handle = await context.handle
        XCTAssertEqual(scp.handles.count, count, file: file, line: line)
        XCTAssertTrue(scp.handles.allSatisfy { $0 === handle }, file: file, line: line)
    }

    func assertEveryIdentityIsTheContexts(
        _ scp: RecordingScp,
        _ context: Context,
        count: Int,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        let identity = await context.identity
        XCTAssertEqual(scp.identities.count, count, file: file, line: line)
        XCTAssertTrue(scp.identities.allSatisfy { $0 === identity }, file: file, line: line)
    }
}

// MARK: - Shared fixtures

/// An ``OutletId`` for a non-empty literal, for a call site that cannot throw.
func fixtureOutletId(_ raw: String) -> OutletId {
    guard let id = try? OutletId(raw: raw) else {
        preconditionFailure("a fixture outlet id is a non-empty literal")
    }
    return id
}

/// A ``ContextId`` for a non-empty literal, for a call site that cannot throw.
func fixtureContextId(_ raw: String) -> ContextId {
    guard let id = try? ContextId(raw: raw) else {
        preconditionFailure("a fixture context id is a non-empty literal")
    }
    return id
}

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

/// The JSON of an `OutletRegistrationTerms` as the bridges render it (13
/// fields, `registered_at` a decimal string), with `dropping` removed, `name`
/// defaulting to `id`, and `registeredAt` the raw JSON text of
/// `registered_at`.
func termsJson(
    id: String,
    kind: String,
    name: String? = nil,
    registeredAt: String = #""1700000000000""#,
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
/// its arguments, then throws `failure` when the test set one, and otherwise
/// returns the value the test configured.
actor RecordingOutletNative: OutletNamespaceNative {
    enum Call: Equatable {
        case register(name: String, kind: OutletKind)
        case update(name: String, kind: OutletKind)
        case deregister(outletId: String)
        case get(outletId: String)
        case list
        case verify(outletId: String)
        case invokeCrossContextSaga(options: InvokeCrossContextSagaOptions, callerDid: String)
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
    private let updateResult: String
    private let invokeResult: String
    private let sagaResult: SagaResult
    private let sessionId: String
    private let interfaceListResult: [String]
    private let failure: ScpError?

    /// `getResult` defaults to the bridge's `SCP-OUTLET-6002` refusal: the
    /// context holds no outlet until a test says it does.
    init(
        getResult: Result<String, ScpError> = .failure(ScpError.Outlet(msg: "not found", code: "SCP-OUTLET-6002")),
        listResult: [String] = [],
        registerResult: String = "registered",
        updateResult: String = "updated",
        invokeResult: String = "",
        sagaResult: SagaResult = SagaResult(sagaId: "saga", receipt: nil, output: nil),
        sessionId: String = "session",
        interfaceListResult: [String] = [],
        failure: ScpError? = nil
    ) {
        self.getResult = getResult
        self.listResult = listResult
        self.registerResult = registerResult
        self.updateResult = updateResult
        self.invokeResult = invokeResult
        self.sagaResult = sagaResult
        self.sessionId = sessionId
        self.interfaceListResult = interfaceListResult
        self.failure = failure
    }

    private func record(_ call: Call) throws {
        calls.append(call)
        if let failure {
            throw failure
        }
    }

    func register(definition: OutletDefinition) async throws -> String {
        try record(.register(name: definition.name, kind: definition.kind))
        return registerResult
    }

    func update(definition: OutletDefinition) async throws -> String {
        try record(.update(name: definition.name, kind: definition.kind))
        return updateResult
    }

    func deregister(outletId: String) async throws {
        try record(.deregister(outletId: outletId))
    }

    func get(outletId: String) async throws -> String {
        try record(.get(outletId: outletId))
        return try getResult.get()
    }

    func list() async throws -> [String] {
        try record(.list)
        return listResult
    }

    func verify(outletId: String) async throws -> OutletVerificationResult {
        try record(.verify(outletId: outletId))
        return OutletVerificationResult(outletId: outletId, passed: false, failures: [])
    }

    func invokeCrossContextSaga(options: InvokeCrossContextSagaOptions, callerDid: String) async throws -> SagaResult {
        try record(.invokeCrossContextSaga(options: options, callerDid: callerDid))
        return sagaResult
    }

    func sessionCreate(outletId: String, sourceContextId: String, ttlSeconds: UInt64?) async throws -> String {
        try record(.sessionCreate(outletId: outletId, sourceContextId: sourceContextId, ttlSeconds: ttlSeconds))
        return sessionId
    }

    func sessionInvoke(sessionId: String, inputJson: String, ucanToken: String, proofTokens: [String]?) async throws -> String {
        try record(.sessionInvoke(sessionId: sessionId, inputJson: inputJson, ucanToken: ucanToken, proofTokens: proofTokens))
        return invokeResult
    }

    func sessionClose(sessionId: String) async throws {
        try record(.sessionClose(sessionId: sessionId))
    }

    func interfaceExpose(outletId: String, targetContextId: String, rateLimitJson: String?) async throws -> String {
        try record(.interfaceExpose(outletId: outletId, targetContextId: targetContextId, rateLimitJson: rateLimitJson))
        return "{}"
    }

    func interfaceAccept(interfaceJson: String) async throws -> String {
        try record(.interfaceAccept(interfaceJson: interfaceJson))
        return interfaceJson
    }

    func interfaceRevoke(interfaceIdHex: String) async throws -> String {
        try record(.interfaceRevoke(interfaceIdHex: interfaceIdHex))
        return "{}"
    }

    func interfaceList() async throws -> [String] {
        try record(.interfaceList)
        return interfaceListResult
    }
}

/// A UniFFI `Scp` with no Rust pointer that records the outlet calls
/// ``ContextOutletBridge`` makes, each with every argument it received, and
/// the handles and identities it passes. Each return value is derived from
/// the arguments, so a test sees what came back from which call.
/// Inherits `Scp`'s `@unchecked Sendable`; each test touches it from one task.
final class RecordingScp: Scp {
    var calls: [String] = []
    var handles: [ContextHandle] = []
    var identities: [Identity] = []
    var authorities: [OutletStreamAuthority] = []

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
        calls.append("outletRegister:\(definition.name):\(definition.kind)")
        handles.append(handle)
        return "registered:\(definition.name)"
    }

    override func outletUpdate(handle: ContextHandle, definition: OutletDefinition) async throws -> String {
        calls.append("outletUpdate:\(definition.name):\(definition.kind)")
        handles.append(handle)
        return "updated:\(definition.name)"
    }

    override func outletDeregister(handle: ContextHandle, outletId: String) async throws {
        calls.append("outletDeregister:\(outletId)")
        handles.append(handle)
    }

    override func outletVerify(handle: ContextHandle, outletId: String) async throws -> OutletVerificationResult {
        calls.append("outletVerify:\(outletId)")
        handles.append(handle)
        return OutletVerificationResult(outletId: "verified:\(outletId)", passed: false, failures: ["no executor"])
    }

    override func outletInvokeCrossContextSaga(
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
        calls.append(
            "outletInvokeCrossContextSaga:\(targetContextId):\(callerDid):\(outletRegistrationId):\(inputJson):"
                + "\(assertedNonceHex):\(timestampMs):\(chainDepth):\(String(describing: ucanProofId))"
        )
        handles.append(sourceHandle)
        return SagaResult(sagaId: "saga:\(outletRegistrationId)", receipt: nil, output: nil)
    }

    override func outletStreamingSagaOpen(
        sourceHandle: ContextHandle,
        targetContextId: String,
        callerDid: String,
        outletRegistrationId: String,
        inputJson: String,
        assertedNonceHex: String,
        timestampMs: UInt64,
        chainDepth: UInt8,
        authority: OutletStreamAuthority,
        timeoutMs: UInt32?,
        estimatedChunkCount: UInt32?
    ) async throws -> String {
        calls.append(
            "outletStreamingSagaOpen:\(targetContextId):\(callerDid):\(outletRegistrationId):\(inputJson):"
                + "\(assertedNonceHex):\(timestampMs):\(chainDepth):\(String(describing: timeoutMs)):"
                + "\(String(describing: estimatedChunkCount))"
        )
        handles.append(sourceHandle)
        authorities.append(authority)
        return "stream-saga:\(outletRegistrationId)"
    }

    override func outletSessionCreate(
        handle: ContextHandle,
        outletId: String,
        sourceContextId: String,
        ttlSeconds: UInt64?
    ) async throws -> String {
        calls.append("outletSessionCreate:\(outletId):\(sourceContextId):\(String(describing: ttlSeconds))")
        handles.append(handle)
        return "session:\(outletId)"
    }

    override func outletSessionInvoke(
        handle: ContextHandle,
        sessionId: String,
        inputJson: String,
        identity: Identity,
        ucanToken: String,
        proofTokens: [String]?
    ) async throws -> String {
        calls.append("outletSessionInvoke:\(sessionId):\(inputJson):\(ucanToken):\(proofTokens ?? [])")
        handles.append(handle)
        identities.append(identity)
        return "session-output:\(sessionId)"
    }

    override func outletSessionClose(handle: ContextHandle, sessionId: String) async throws {
        calls.append("outletSessionClose:\(sessionId)")
        handles.append(handle)
    }

    override func outletInterfaceExpose(
        handle: ContextHandle,
        outletId: String,
        targetContextId: String,
        rateLimitJson: String?
    ) async throws -> String {
        calls.append("outletInterfaceExpose:\(outletId):\(targetContextId):\(String(describing: rateLimitJson))")
        handles.append(handle)
        return "offer:\(outletId):\(targetContextId)"
    }

    override func outletInterfaceAccept(handle: ContextHandle, interfaceJson: String) async throws -> String {
        calls.append("outletInterfaceAccept:\(interfaceJson)")
        handles.append(handle)
        return "accepted:\(interfaceJson)"
    }

    override func outletInterfaceRevoke(handle: ContextHandle, interfaceIdHex: String) async throws -> String {
        calls.append("outletInterfaceRevoke:\(interfaceIdHex)")
        handles.append(handle)
        return "revoked:\(interfaceIdHex)"
    }
}
