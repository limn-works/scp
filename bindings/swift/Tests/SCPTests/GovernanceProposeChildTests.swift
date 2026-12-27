@testable import SCP
import XCTest

/// A child context proposed through the bridge's child record (spec 05
/// section 5.13.3), whose `params` the bridge lowers as it lowers
/// `contextCreate`'s, and the opaque `ChildParams` the response carries
/// (`.docs/standards/sdk-common.md` section Child context proposals).
final class GovernanceProposeChildTests: XCTestCase {
    /// The child's creator, single admin and one operator, an `scp:`
    /// identifier.
    private let childAdmin = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"

    private var instance: SCP?

    override func setUpWithError() throws {
        try super.setUpWithError()
        instance = try SCP(storage: .inMemory)
    }

    override func tearDown() async throws {
        try await instance?.shutdown(timeoutMillis: 1000)
        instance = nil
        try await super.tearDown()
    }

    private func scp() throws -> SCP {
        try XCTUnwrap(instance)
    }

    private func params(ceiling: [String]) -> ContextParams {
        ContextParams(
            mode: .encrypted,
            ceiling: ceiling,
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            epochRetention: 8,
            outletRegistrationPolicy: OutletRegistrationPolicy(rules: []),
            memoryScope: .ephemeral,
            ttlSeconds: 0,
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

    private func child(
        parents: [String],
        ceiling: [String] = ["messages:read"],
        operatorThreshold: UInt32 = 1
    ) -> ChildContextProposal {
        ChildContextProposal(
            params: params(ceiling: ceiling),
            creator: childAdmin,
            operatorThreshold: operatorThreshold,
            operators: [ChildContextOperator(operator: childAdmin, role: "admin")],
            leafOperator: childAdmin,
            parents: parents
        )
    }

    private func parent(_ admin: Identity) async throws -> ContextHandle {
        try await scp().contextCreate(
            identity: admin,
            params: params(ceiling: ["messages:read", "governance:propose", "context:child:create"])
        )
    }

    /// The code `body` throws, from any `ScpError` case that carries one.
    private func refusalCode<T>(_ body: () async throws -> T) async -> String? {
        do {
            _ = try await body()
            return nil
        } catch let ScpError.Context(_, code), let ScpError.Validation(_, code) {
            return code
        } catch {
            return "\(type(of: error))"
        }
    }

    /// A one-admin parent executes the child at proposal and returns its
    /// `ChildParams` and `match_hash`; a second parent re-proposes those
    /// bytes and gets the same `match_hash`. No printed form of the response
    /// carries the bytes.
    func testAChildProposedThroughTheRecordExecutesAndACoParentMatchesIt() async throws {
        let scp = try scp()
        let admin = try await createInMemoryIdentity(scp)
        let first = try await parent(admin)
        let second = try await parent(admin)

        let proposed = try await scp.governanceProposeChild(
            handle: first,
            proposerDid: admin.did(),
            proposal: child(parents: [first.contextId(), second.contextId()])
        )
        let body = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(proposed.response.utf8)) as? [String: Any]
        )
        XCTAssertEqual(body["execution_result"] as? String, "ChildContextCreated")
        XCTAssertNil(body["child_params"])
        XCTAssertEqual(proposed.matchHash.utf8.count, 64)
        // The second parent's proposer starts from the serialized form the
        // first parent's proposer sent, and rebuilds the ChildParams from it.
        let sent = proposed.childParams.toHex()
        var dumped = ""
        dump(proposed, to: &dumped)
        for printed in [
            proposed.description, proposed.debugDescription, "\(proposed.childParams)",
            String(reflecting: proposed.childParams), dumped, proposed.response
        ] {
            XCTAssertFalse(printed.contains(sent))
        }

        let coProposed = try await scp.governanceCoProposeChild(
            handle: second,
            proposerDid: admin.did(),
            childParams: ChildParams(fromHex: sent)
        )
        XCTAssertEqual(coProposed.matchHash, proposed.matchHash)
        XCTAssertEqual(coProposed.childParams, proposed.childParams)
        for malformed in [sent.uppercased(), sent + "0", "", "not hex"] {
            let refused = await refusalCode { try ChildParams(fromHex: malformed) }
            XCTAssertEqual(refused, "SCP-CTX-2040")
        }
    }

    /// A parent refuses a child whose parents omit it (`SCP-CTX-2047`), one
    /// whose ceiling its own does not cover (`SCP-CTX-2029`), and a threshold
    /// of 0 (`SCP-CTX-2048`). The bridge's co-propose refuses text that is
    /// not hexadecimal (`SCP-CTX-2040`) and bytes that fail section 5.9.1
    /// check 3 (`SCP-CTX-2048`), and the generic propose refuses a
    /// `CreateChildContext` in any form (`SCP-CTX-2040`).
    func testEachRefusalCarriesItsCode() async throws {
        let scp = try scp()
        let admin = try await createInMemoryIdentity(scp)
        let context = try await parent(admin)
        let contextId = context.contextId()
        let did = admin.did()

        let unlisted = await refusalCode {
            try await scp.governanceProposeChild(
                handle: context, proposerDid: did, proposal: self.child(parents: [String(repeating: "0", count: 64)])
            )
        }
        XCTAssertEqual(unlisted, "SCP-CTX-2047")
        let wider = await refusalCode {
            try await scp.governanceProposeChild(
                handle: context,
                proposerDid: did,
                proposal: self.child(parents: [contextId], ceiling: ["messages:read", "outlet:register"])
            )
        }
        XCTAssertEqual(wider, "SCP-CTX-2029")
        let noThreshold = await refusalCode {
            try await scp.governanceProposeChild(
                handle: context, proposerDid: did, proposal: self.child(parents: [contextId], operatorThreshold: 0)
            )
        }
        XCTAssertEqual(noThreshold, "SCP-CTX-2048")
        let notHex = await refusalCode {
            try await scp.inner.governanceCoProposeChild(handle: context, proposerDid: did, childParamsHex: "not hex")
        }
        XCTAssertEqual(notHex, "SCP-CTX-2040")
        let checkThree = await refusalCode {
            try await scp.inner.governanceCoProposeChild(handle: context, proposerDid: did, childParamsHex: "00")
        }
        XCTAssertEqual(checkThree, "SCP-CTX-2048")

        let proposed = try await scp.governanceProposeChild(
            handle: context, proposerDid: did, proposal: child(parents: [contextId])
        )
        for action in [
            "{\"CreateChildContext\":{\"child_params\":\"\(proposed.childParams.toHex())\"}}",
            "{\"CreateChildContext\":{\"match_hash\":\"\(String(repeating: "00", count: 32))\"}}"
        ] {
            let generic = await refusalCode {
                try await scp.governancePropose(handle: context, proposerDid: did, actionJson: action)
            }
            XCTAssertEqual(generic, "SCP-CTX-2040")
        }
    }
}
