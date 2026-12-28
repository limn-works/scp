@testable import SCP
import XCTest

/// The event-log wrappers against the real UniFFI bridge:
/// ``SCP/eventLogQuery(handle:filterJson:)``, ``SCP/eventLogVerify(handle:claimJson:)``,
/// ``generateEventLogCheckpoint(scp:handle:identity:epoch:)`` and
/// ``generateEventLogCheckpointByDid(scp:handle:identity:did:epoch:)`` (SCP-221).
final class EventLogTests: XCTestCase {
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

    /// A one-member `SingleAdmin` context whose log holds its `ContextCreated`
    /// leaf and then a `TtlExtended` leaf: the only member's proposal carries
    /// every approval, so the `ExtendTtl` executes at proposal (spec 05
    /// section 5.10.1).
    private func makeContextWithTwoEvents(admin: Identity) async throws -> ContextHandle {
        let context = try await scp.contextCreate(identity: admin, params: ContextParams(
            mode: .encrypted,
            ceiling: [Capability.Name.messagesRead, "governance:propose"],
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
        ))
        _ = try await scp.governancePropose(
            handle: context,
            proposerDid: admin.did(),
            actionJson: #"{"ExtendTtl":{"additional_secs":1800}}"#
        )
        return context
    }

    /// Each filter the wrapper is handed reaches the bridge: `event_type`
    /// keeps the one `TtlExtended` leaf, `after_sequence` with `limit` returns
    /// the one event after the first, and `after_sequence` at the last event
    /// returns nothing. A wrapper that dropped or rewrote the filter returns
    /// the unfiltered log for each.
    func testEventLogQueryAppliesTheFilterItIsGiven() async throws {
        let admin = try await createInMemoryIdentity(scp)
        let context = try await makeContextWithTwoEvents(admin: admin)

        let all = try await scp.eventLogQuery(handle: context, filterJson: nil)
        XCTAssertGreaterThanOrEqual(all.count, 2, "\(all)")
        let first = try XCTUnwrap(all.first)
        let last = try XCTUnwrap(all.last)
        XCTAssertEqual(first.eventType, "ContextCreated")
        XCTAssertEqual(first.actorDid, admin.did())

        let extended = try await scp.eventLogQuery(
            handle: context,
            filterJson: #"{"event_type":"TtlExtended"}"#
        )
        XCTAssertEqual(extended.map(\.eventType), ["TtlExtended"])
        XCTAssertEqual(extended.map(\.actorDid), [admin.did()])

        let next = try await scp.eventLogQuery(
            handle: context,
            filterJson: #"{"after_sequence":\#(first.sequence),"limit":1}"#
        )
        XCTAssertEqual(next, [all[1]])

        let past = try await scp.eventLogQuery(
            handle: context,
            filterJson: #"{"after_sequence":\#(last.sequence)}"#
        )
        XCTAssertEqual(past, [])
    }

    /// The claim the wrapper is handed reaches the bridge: an inclusion claim
    /// for leaf 1 comes back verified, typed `inclusion`, and naming leaf 1.
    /// A claim with no `type` field is refused with `SCP-VALID-7022`.
    func testEventLogVerifyProvesTheLeafItNames() async throws {
        let admin = try await createInMemoryIdentity(scp)
        let context = try await makeContextWithTwoEvents(admin: admin)

        let proof = try await scp.eventLogVerify(
            handle: context,
            claimJson: #"{"type":"inclusion","leaf_index":1}"#
        )
        XCTAssertTrue(proof.verified)
        XCTAssertEqual(proof.proofType, "inclusion")
        let details = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(proof.detailsJson.utf8)) as? [String: Any]
        )
        XCTAssertEqual(details["leaf_index"] as? Int, 1, proof.detailsJson)

        do {
            _ = try await scp.eventLogVerify(handle: context, claimJson: #"{"leaf_index":1}"#)
            XCTFail("a claim with no type must be refused")
        } catch let ScpError.Validation(_, code) {
            XCTAssertEqual(code, "SCP-VALID-7022")
        }
    }

    /// Each checkpoint helper passes its epoch and its signer through: the
    /// checkpoint names the context, carries the epoch given, and names the
    /// signing identity as sender. The by-DID helper passes its DID too: the
    /// bridge refuses, with `SCP-VALID-7000`, a DID that is not the signing
    /// identity's own.
    func testCheckpointHelpersCarryTheEpochAndTheSender() async throws {
        let admin = try await createInMemoryIdentity(scp)
        let context = try await makeContextWithTwoEvents(admin: admin)

        let checkpoint = try await generateEventLogCheckpoint(
            scp: scp,
            handle: context,
            identity: admin,
            epoch: 3
        )
        XCTAssertEqual(checkpoint.contextId, context.contextId())
        XCTAssertEqual(checkpoint.senderDid, admin.did())
        XCTAssertEqual(checkpoint.epoch, 3)

        let byDid = try await generateEventLogCheckpointByDid(
            scp: scp,
            handle: context,
            identity: admin,
            did: admin.did(),
            epoch: 5
        )
        XCTAssertEqual(byDid.contextId, context.contextId())
        XCTAssertEqual(byDid.senderDid, admin.did())
        XCTAssertEqual(byDid.epoch, 5)

        do {
            _ = try await generateEventLogCheckpointByDid(
                scp: scp,
                handle: context,
                identity: admin,
                did: "did:dht:z6MkSwiftCheckpointOtherMember",
                epoch: 5
            )
            XCTFail("a DID other than the signer's must be refused")
        } catch let ScpError.Validation(_, code) {
            XCTAssertEqual(code, "SCP-VALID-7000")
        }
    }
}
