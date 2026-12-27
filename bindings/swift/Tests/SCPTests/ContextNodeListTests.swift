@testable import SCP
import XCTest

/// The create params member `nodeList` and the read ``SCP/contextNodeList(handle:)``:
/// spec 05 §5.12.3.5 (the genesis member), §5.13.3 (the governance-state
/// field), spec 09 §9.6.3 "The record" (the rules a list meets), and
/// `.docs/standards/sdk-common.md` §A node list in the create params.
final class ContextNodeListTests: XCTestCase {
    // Implicitly unwrapped because XCTest `setUp` initializes it before any
    // test method runs — the XCTest lifecycle guarantees non-nil.
    // swiftlint:disable:next implicitly_unwrapped_optional
    var scp: SCP!

    private let list = NodeList(
        entries: [
            "wss://node00.example.com/scp/v1",
            "wss://node01.example.com/scp/v1",
            "wss://node02.example.com/scp/v1"
        ],
        bootstrap: ["ws://8.8.8.1/scp/v1"]
    )

    override func setUpWithError() throws {
        try super.setUpWithError()
        scp = try SCP(storage: .inMemory)
    }

    override func tearDown() async throws {
        try await scp.shutdown(timeoutMillis: 1000)
        scp = nil
        try await super.tearDown()
    }

    /// Encrypted single-admin params whose `nodeList` is `nodeList`.
    private func makeParams(nodeList: NodeList?) throws -> ContextParams {
        try ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read"],
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            epochRetention: 8,
            outletRegistrationPolicy: OutletRegistrationPolicy(rules: []),
            memoryScope: .ephemeral,
            ttlSeconds: 0,
            promotable: false,
            consequenceRules: nil,
            allowAutomaticAccessRevocation: false,
            nodeList: nodeList
        )
    }

    /// The typed initializer carries `nodeList` into the record as written,
    /// and leaves it `nil` when the caller passes none.
    func testTheTypedInitializerCarriesTheNodeList() throws {
        XCTAssertEqual(try makeParams(nodeList: list).nodeList, list)
        XCTAssertNil(try makeParams(nodeList: nil).nodeList)
    }

    /// A create with a list founds a context whose genesis member and
    /// governance-state field hold it; a create with none holds `nil` in both.
    func testASuppliedNodeListIsCommittedAndReadBack() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let handle = try await scp.contextCreate(identity: creator, params: makeParams(nodeList: list))
        let read = try await scp.contextNodeList(handle: handle)
        XCTAssertEqual(read.genesis, list)
        XCTAssertEqual(read.inForce, list)
        XCTAssertEqual(read.paramsHash.count, 64)
        XCTAssertEqual(read.paramsHash, read.paramsHash.lowercased())

        let plain = try await scp.contextCreate(identity: creator, params: makeParams(nodeList: nil))
        let none = try await scp.contextNodeList(handle: plain)
        XCTAssertNil(none.genesis)
        XCTAssertNil(none.inForce)
    }

    /// A list that breaks a rule fails the create with `ScpError.Validation`
    /// and the rule's code.
    func testAListThatBreaksARuleIsRefusedWithItsCode() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let cases: [(NodeList, String)] = [
            (NodeList(entries: Array(list.entries.prefix(2)), bootstrap: list.bootstrap), "SCP-VALID-7160"),
            (NodeList(entries: list.entries, bootstrap: ["wss://boot.example.com/scp/v1"]), "SCP-VALID-7165")
        ]
        for (refused, expected) in cases {
            do {
                _ = try await scp.contextCreate(identity: creator, params: makeParams(nodeList: refused))
                XCTFail("the node list must be refused with \(expected)")
            } catch let ScpError.Validation(_, code) {
                XCTAssertEqual(code, expected)
            }
        }
    }
}
