@testable import SCP
import XCTest

/// A message stream on a bridge that has no path to deliver messages.
final class ContextSubscribeTests: XCTestCase {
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

    private func makeParams() -> ContextParams {
        ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read", "messages:write"],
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

    /// The stream ends with `SCP-CTX-2147` in ``Context/lastError``, so a
    /// caller can tell the refusal from a stream that ran and completed.
    func testMessagesReportsTheSubscribeRefusalInLastError() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let context = try await Context.create(
            scp: scp,
            identity: creator,
            params: makeParams()
        )

        var received = 0
        for await _ in try await context.messages {
            received += 1
        }

        XCTAssertEqual(received, 0)
        guard case let .Context(_, code)? = await context.lastError else {
            return XCTFail("expected ScpError.Context in lastError")
        }
        XCTAssertEqual(code, "SCP-CTX-2147")
    }
}
