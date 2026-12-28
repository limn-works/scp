@testable import SCP
import XCTest

/// Tests for the §6.2.4 cross-context outlet-invocation sagas behind
/// `ctx.outlets` (`invokeCrossContextSaga`, `invokeCrossContextStreamingSaga`).
///
/// The Swift SDK surfaces the generated UniFFI types directly: the saga
/// terminal is the generated `SagaResult` (faithful nullable), and the
/// non-committed terminals are the generated `ScpError.Saga*` cases. Unlike
/// the Python/TS SDKs (which wrap untyped bridge errors into dedicated SDK
/// classes), there is no re-mapping layer here — the wrapper just
/// `async throws` and the typed error propagates. These tests therefore
/// exercise:
///   - the public type surface (SagaResult faithful pass-through incl. nil;
///     the three typed ScpError.Saga* cases carrying their fields), and
///   - the source-active guard,
///   - end-to-end argument forwarding through the real UniFFI bridge, and
///   - the bridge's refusal of a target context another instance holds.
///
/// The suite links the Rust binary built with `testing`, so
/// contexts and outlet registration run against the real engine.
final class OutletSagaTests: XCTestCase {
    // Implicitly unwrapped because XCTest `setUp` initializes it before any
    // test method runs — the XCTest lifecycle guarantees non-nil.
    // swiftlint:disable:next implicitly_unwrapped_optional
    var scp: SCP!

    override func setUpWithError() throws {
        try super.setUpWithError()
        scp = try SCP(storage: .inMemory)
    }

    override func tearDown() async throws {
        try await scp.shutdown(timeoutMillis: 1000)
        scp = nil
        try await super.tearDown()
    }

    // MARK: - Helpers

    private func makeParams() -> ContextParams {
        ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read", "messages:write", "outlet:call:*", "outlet:register", "context:close"],
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            epochRetention: 8,
            outletRegistrationPolicy: OutletRegistrationPolicy(rules: []),
            memoryScope: .ephemeral,
            ttlSeconds: 3600,
            promotable: false,
            minProtocolVersion: 0,
            maxChainDepth: nil,
            maxNestingDepth: nil,
            sessionCap: nil,
            economicPolicy: nil,
            consequenceRulesJson: nil,
            allowAutomaticAccessRevocation: false,
            capabilityRequirementsJson: nil,
            pseudonymRotation: nil
        )
    }

    private func makeContext(identity: Identity) async throws -> Context {
        try await Context.create(scp: scp, identity: identity, params: makeParams())
    }

    /// 32 hex chars = 16 bytes — a well-formed §6.2.4 asserted-nonce input.
    private let nonceHex = String(repeating: "ab", count: 16)

    private func nowMs() -> UInt64 {
        UInt64(Date().timeIntervalSince1970 * 1000)
    }

    // MARK: - SagaResult (D3: faithful nullable pass-through)

    /// A committed terminal carries the supervisor-minted `sagaId` plus the
    /// signed receipt and captured output bytes verbatim.
    func testSagaResultCarriesReceiptAndOutput() {
        let receipt = Data([0x01, 0x02, 0x03])
        let output = Data([0x04, 0x05])
        let result = SagaResult(sagaId: "saga-1", receipt: receipt, output: output)

        XCTAssertEqual(result.sagaId, "saga-1")
        XCTAssertEqual(result.receipt, receipt)
        XCTAssertEqual(result.output, output)
    }

    /// `receipt` and `output` are surfaced exactly as the bridge returns them
    /// — `nil` when absent, never synthesized.
    func testSagaResultPassesThroughNilReceiptAndOutput() {
        let result = SagaResult(sagaId: "saga-2", receipt: nil, output: nil)

        XCTAssertEqual(result.sagaId, "saga-2")
        XCTAssertNil(result.receipt)
        XCTAssertNil(result.output)
    }

    // MARK: - Typed terminals (D2: ScpError.Saga* surfaced directly)

    /// `SagaAborted` carries `msg`, `code`, and the rate-limit back-off hint
    /// `retryAfterMs` — a concrete cooldown when one exists.
    func testSagaAbortedCarriesRetryAfter() {
        let error = ScpError.SagaAborted(
            msg: "[SCP-SAGA-13001] prepare rejected",
            code: "SCP-SAGA-13001",
            retryAfterMs: 1500
        )
        guard case let ScpError.SagaAborted(msg, code, retryAfterMs) = error else {
            XCTFail("expected ScpError.SagaAborted, got \(error)")
            return
        }
        XCTAssertEqual(msg, "[SCP-SAGA-13001] prepare rejected")
        XCTAssertEqual(code, "SCP-SAGA-13001")
        XCTAssertEqual(retryAfterMs, 1500)
    }

    /// `retryAfterMs` is `nil` (never `0`) when no precise back-off instant
    /// exists — `0` would read as "retry immediately" and re-trip the limit.
    func testSagaAbortedPreservesNilRetryAfter() {
        let error = ScpError.SagaAborted(
            msg: "[SCP-SAGA-13002] hard limit",
            code: "SCP-SAGA-13002",
            retryAfterMs: nil
        )
        guard case let ScpError.SagaAborted(_, _, retryAfterMs) = error else {
            XCTFail("expected ScpError.SagaAborted, got \(error)")
            return
        }
        XCTAssertNil(retryAfterMs)
    }

    /// `SagaNeedsRepair` carries the durable `sagaId` operator-repair handle.
    func testSagaNeedsRepairCarriesSagaId() {
        let error = ScpError.SagaNeedsRepair(
            msg: "[SCP-SAGA-13065] commit retries exhausted",
            code: "SCP-SAGA-13065",
            sagaId: "saga-repair-7"
        )
        guard case let ScpError.SagaNeedsRepair(msg, code, sagaId) = error else {
            XCTFail("expected ScpError.SagaNeedsRepair, got \(error)")
            return
        }
        XCTAssertEqual(msg, "[SCP-SAGA-13065] commit retries exhausted")
        XCTAssertEqual(code, "SCP-SAGA-13065")
        XCTAssertEqual(sagaId, "saga-repair-7")
    }

    /// `SagaBusy` carries the contended context id that forced serialization.
    func testSagaBusyCarriesContendedContext() {
        let error = ScpError.SagaBusy(
            msg: "[SCP-SAGA-13066] participant set overlap",
            code: "SCP-SAGA-13066",
            contendedContext: "ctx-shared-42"
        )
        guard case let ScpError.SagaBusy(msg, code, contendedContext) = error else {
            XCTFail("expected ScpError.SagaBusy, got \(error)")
            return
        }
        XCTAssertEqual(msg, "[SCP-SAGA-13066] participant set overlap")
        XCTAssertEqual(code, "SCP-SAGA-13066")
        XCTAssertEqual(contendedContext, "ctx-shared-42")
    }

    // MARK: - Wrapper guards

    /// The saga's options for an outlet of `target`.
    private func sagaOptions(target: Context, outletId: String = "outlet-weather") throws -> InvokeCrossContextSagaOptions {
        try InvokeCrossContextSagaOptions(
            target: target.id,
            outletId: OutletId(raw: outletId),
            inputJson: #"{"city":"Berlin","unit":"C"}"#,
            assertedNonceHex: nonceHex,
            timestampMs: nowMs(),
            chainDepth: 0
        )
    }

    /// A non-active source context is rejected before any bridge call with
    /// `ScpError.Context` `SCP-CTX-2001`.
    func testSagaRejectsInactiveSourceContext() async throws {
        let identity = try await createInMemoryIdentity(scp)
        let source = try await makeContext(identity: identity)
        let target = try await makeContext(identity: identity)

        try await source.close()

        do {
            _ = try await source.outlets.invokeCrossContextSaga(options: sagaOptions(target: target))
            XCTFail("expected ScpError.Context for an inactive source context")
        } catch let ScpError.Context(_, code) {
            XCTAssertEqual(code, "SCP-CTX-2001")
        }
    }

    // MARK: - End-to-end argument forwarding

    /// With an active source and target, the namespace forwards every option
    /// past the source-active guard into the real saga. Without bidirectional
    /// consent the supervisor reaches a non-committed terminal, so the call
    /// surfaces a typed `ScpError`, never the guard's code.
    ///
    /// This is a bridge-linkage smoke test: per-argument fidelity is the
    /// recording tests' job (`ContextOutletBridgeTests`).
    func testSagaForwardsArgumentsToBridge() async throws {
        try scp.configureLocalTransport(localDid: "did:key:z6MkSwiftSagaForwardTest")
        let identity = try await createInMemoryIdentity(scp)
        let source = try await makeContext(identity: identity)
        let target = try await makeContext(identity: identity)
        // `outlets.register` throws `SCP-OUTLET-6036` until SCP-342 builds the
        // outlet Commit, so the saga names an outlet the target never
        // installed; the bridge still answers with a typed error.
        do {
            let result = try await source.outlets.invokeCrossContextSaga(options: sagaOptions(target: target))
            // A committed terminal (unlikely without consent setup) is still a
            // valid forwarding outcome: the bridge produced a SagaResult.
            XCTAssertFalse(result.sagaId.isEmpty, "committed saga must carry a sagaId")
        } catch let ScpError.Context(_, code) {
            XCTAssertNotEqual(code, "SCP-CTX-2001", "must forward past the source-active guard")
        } catch {
            // Any other ScpError (a typed Saga* terminal or a supervisor-side
            // rejection) means the call reached the real bridge.
            XCTAssertTrue(error is ScpError, "expected a typed ScpError from the bridge, got \(error)")
        }
    }

    // MARK: - A target another instance holds

    /// The target crosses the bridge as its context id, and the bridge
    /// resolves it on the source's instance: a context that only another
    /// `SCP` instance holds is refused with `SCP-OUTLET-6011`, so an id never
    /// reaches a context outside the source's instance.
    func testSagaRefusesATargetAnotherInstanceHolds() async throws {
        let other = try SCP(storage: .inMemory)
        let identity = try await createInMemoryIdentity(scp)
        let source = try await makeContext(identity: identity)
        let foreignIdentity = try await createInMemoryIdentity(other)
        let foreign = try await Context.create(scp: other, identity: foreignIdentity, params: makeParams())

        do {
            _ = try await source.outlets.invokeCrossContextSaga(options: sagaOptions(target: foreign))
            XCTFail("a target another instance holds must be refused")
        } catch let ScpError.Context(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6011")
        }

        let stream = try source.outlets.invokeCrossContextStreamingSaga(options: InvokeCrossContextStreamingSagaOptions(
            target: foreign.id,
            outletId: OutletId(raw: "outlet-weather"),
            inputJson: "{}",
            assertedNonceHex: nonceHex,
            timestampMs: nowMs(),
            chainDepth: 0,
            ucanToken: "ucan-1"
        ))
        do {
            _ = try await stream.aggregate()
            XCTFail("a streaming saga into a target another instance holds must be refused")
        } catch let ScpError.Context(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6011")
        }
        try await other.shutdown(timeoutMillis: 1000)
    }

    /// The real bridge refuses a definition missing a signed term (spec
    /// section 5.4.1) or naming an unknown read area with a validation code
    /// before its `SCP-OUTLET-6036` refusal (SCP-342), so the refusal code
    /// shows the generated record carried each term.
    func testRegisterOutletCarriesReadAreasACapabilityAndATwoEntryCatalog() async throws {
        let identity = try await createInMemoryIdentity(scp)
        let context = try await makeContext(identity: identity)
        do {
            _ = try await context.outlets.register(
                definition: OutletDefinition(
                    name: "summarizer",
                    description: "Summarizes recent messages",
                    kind: .query,
                    readsContext: [.messages, .membership],
                    declaredCapabilities: ["messages:read"],
                    inputSchemaJson: #"{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"}}}"#,
                    outputSchemaJson: #"{"type":"object","properties":{"summary":{"type":"string"}}}"#,
                    aggregateSchemaJson: nil,
                    operatorDid: identity.did(),
                    testVectorsJson: nil,
                    implementationHash: Data(repeating: 0xCD, count: 32),
                    cost: nil,
                    messageCatalog: [
                        OutletMessageTemplate(key: "summary.ready", template: "The summary is ready."),
                        OutletMessageTemplate(key: "summary.empty", template: "No message matched.")
                    ]
                )
            )
            XCTFail("outlets.register must throw SCP-OUTLET-6036 until SCP-342")
        } catch let ScpError.Outlet(_, code) {
            XCTAssertEqual(code, "SCP-OUTLET-6036")
        }
    }
}
