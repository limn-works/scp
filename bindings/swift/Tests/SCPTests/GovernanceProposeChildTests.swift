@testable import SCP
import XCTest

/// A child context proposed through the SDK's typed child record (spec 05
/// section 5.13.3), and the parameter form the SDK writes for it
/// (`.docs/standards/sdk-common.md` section Child context proposals).
final class GovernanceProposeChildTests: XCTestCase {
    /// The child's creator, single admin and one operator, an `scp:`
    /// identifier.
    private let childAdmin = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"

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

    private func child(parents: [String], ceiling: [String] = ["messages:read"]) -> ChildContextProposal {
        ChildContextProposal(
            params: params(ceiling: ceiling),
            creator: childAdmin,
            operatorThreshold: 1,
            operators: [ChildOperator(operator: childAdmin, role: "admin")],
            leafOperator: childAdmin,
            parents: parents
        )
    }

    private func parent(_ admin: Identity) async throws -> ContextHandle {
        try await scp.contextCreate(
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
            return "\(error)"
        }
    }

    /// A one-admin parent executes the child at proposal and returns its
    /// `child_params` and `match_hash`; a second parent re-proposes those
    /// bytes and gets the same `match_hash`.
    func testAChildProposedThroughTheRecordExecutesAndACoParentMatchesIt() async throws {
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
        XCTAssertEqual(body["execution_result"] as? String, "ChildContextCreated", proposed.response)
        XCTAssertEqual(proposed.matchHash.utf8.count, 64)
        XCTAssertFalse(proposed.description.contains(proposed.childParams))

        let coProposed = try await scp.governanceCoProposeChild(
            handle: second,
            proposerDid: admin.did(),
            childParams: proposed.childParams
        )
        XCTAssertEqual(coProposed.matchHash, proposed.matchHash)
        XCTAssertEqual(coProposed.childParams, proposed.childParams)
    }

    /// A parent refuses a child whose parents omit it (`SCP-CTX-2047`) and
    /// one whose ceiling its own does not cover (`SCP-CTX-2029`); the
    /// co-parent form refuses bytes that are not hexadecimal
    /// (`SCP-CTX-2040`) or that fail section 5.9.1 check 3 (`SCP-CTX-2048`).
    func testEachRefusalCarriesItsCode() async throws {
        let admin = try await createInMemoryIdentity(scp)
        let context = try await parent(admin)
        let did = admin.did()

        let unlisted = await refusalCode {
            try await self.scp.governanceProposeChild(
                handle: context, proposerDid: did, proposal: self.child(parents: [String(repeating: "0", count: 64)])
            )
        }
        XCTAssertEqual(unlisted, "SCP-CTX-2047")
        let wider = await refusalCode {
            try await self.scp.governanceProposeChild(
                handle: context,
                proposerDid: did,
                proposal: self.child(parents: [context.contextId()], ceiling: ["messages:read", "outlet:register"])
            )
        }
        XCTAssertEqual(wider, "SCP-CTX-2029")
        let notHex = await refusalCode {
            try await self.scp.governanceCoProposeChild(handle: context, proposerDid: did, childParams: "not hex")
        }
        XCTAssertEqual(notHex, "SCP-CTX-2040")
        let checkThree = await refusalCode {
            try await self.scp.governanceCoProposeChild(handle: context, proposerDid: did, childParams: "00")
        }
        XCTAssertEqual(checkThree, "SCP-CTX-2048")
    }

    /// The parameter form names `params` as the TypeScript `ContextParams`
    /// does, draws no key, and writes each outlet field under its Rust
    /// variant name.
    func testTheParameterFormNamesEveryMemberAsTheBridgeReadsIt() throws {
        let form = try encodeChildProposal(child(parents: ["ab"]))
        XCTAssertFalse(form.contains("context_metadata_key"))
        let decoded = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(form.utf8)) as? [String: [String: Any]]
        )
        let input = try XCTUnwrap(decoded["CreateChildContext"])
        XCTAssertEqual(
            Set(input.keys),
            ["params", "creator", "operator_threshold", "operators", "leaf_operator", "parents"]
        )
        let wire = try XCTUnwrap(input["params"] as? [String: Any])
        XCTAssertEqual(wire["epochRetention"] as? Int, 8)
        XCTAssertEqual(wire["promotionPolicy"] as? String, "no_promotion")
        XCTAssertNil(wire["ttlSeconds"])
        XCTAssertEqual((wire["governance"] as? [String: Any])?["model"] as? String, "single_admin")

        let fields: [OutletField] = [
            .kind, .readsContext, .declaredCapabilities, .name, .description, .operator,
            .schema, .implementation, .testVectors, .cost, .catalog
        ]
        XCTAssertEqual(fields.map(outletFieldName), [
            "Kind", "ReadsContext", "DeclaredCapabilities", "Name", "Description", "Operator",
            "Schema", "Implementation", "TestVectors", "Cost", "Catalog"
        ])
    }
}
