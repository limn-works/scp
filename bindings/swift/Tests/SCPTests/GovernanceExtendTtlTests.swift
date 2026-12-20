@testable import SCP
import XCTest

/// A TTL extension through the SDK's `governancePropose` wrapper (spec 05
/// section 5.10.1).
final class GovernanceExtendTtlTests: XCTestCase {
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

    /// The only member's proposal carries every member's approval, so the
    /// `ExtendTtl` executes in the same call and lands one `TtlExtended`
    /// leaf. The SDK reads no deadline (the event log projects no
    /// `TtlExtended` payload field), so the test asserts the outcome, the
    /// leaf's presence, its actor and its timestamp.
    func testAnExtendTtlInAOneMemberContextExecutesAtProposal() async throws {
        let admin = try await createInMemoryIdentity(scp)
        let beforeSecs = UInt64(Date().timeIntervalSince1970)
        let context = try await scp.contextCreate(identity: admin, params: ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read", "governance:propose"],
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            memoryScope: .ephemeral,
            ttlSeconds: 3600,
            promotable: false,
            minProtocolVersion: 0,
            maxChainDepth: nil,
            maxNestingDepth: nil,
            sessionCap: nil,
            economicPolicy: nil,
            consequenceRulesJson: nil,
            consequenceConfigJson: nil,
            capabilityRequirementsJson: nil,
            pseudonymRotation: nil
        ))

        let response = try await scp.governancePropose(
            handle: context,
            proposerDid: admin.did(),
            actionJson: #"{"ExtendTtl":{"additional_secs":1800}}"#
        )
        let afterSecs = UInt64(Date().timeIntervalSince1970)
        let decoded = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(response.utf8)) as? [String: Any]
        )

        XCTAssertEqual(decoded["status"] as? String, "Approved", response)
        XCTAssertEqual(decoded["execution_result"] as? String, "TtlExtended", response)
        let extended = try await scp.eventLogQuery(handle: context, filterJson: nil)
            .filter { $0.eventType == "TtlExtended" }
        XCTAssertEqual(extended.count, 1)
        let leaf = try XCTUnwrap(extended.first)
        XCTAssertEqual(leaf.actorDid, admin.did())
        XCTAssertTrue((beforeSecs ... afterSecs).contains(leaf.timestamp), "\(leaf.timestamp)")
    }
}
