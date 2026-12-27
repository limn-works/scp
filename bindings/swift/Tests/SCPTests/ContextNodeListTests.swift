@testable import SCP
import XCTest

/// The create params member `nodeList` and the read ``SCP/contextNodeList(context:)``:
/// spec 05 §5.12.3.5 (the genesis member), §5.13.3 (the governance-state
/// field), spec 09 §9.6.3 "The record" (the rules a list meets), and
/// `.docs/standards/sdk-common.md` §A node list in the create params.
final class ContextNodeListTests: XCTestCase {
    // Implicitly unwrapped because XCTest `setUp` initializes it before any
    // test method runs — the XCTest lifecycle guarantees non-nil.
    // swiftlint:disable:next implicitly_unwrapped_optional
    var scp: SCP!

    private let list = ContextNodeList(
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
    private func makeParams(nodeList: ContextNodeList?) throws -> ContextParams {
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

    /// The typed initializer encodes `nodeList` to the JSON object of
    /// `entries` and `bootstrap`, and leaves `nodeListJson` `nil` when the
    /// caller passes none.
    func testTheTypedInitializerEncodesTheNodeList() throws {
        let json = try XCTUnwrap(try makeParams(nodeList: list).nodeListJson)
        let decoded = try JSONDecoder().decode(ContextNodeList.self, from: Data(json.utf8))
        XCTAssertEqual(decoded, list)
        let object = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any]
        )
        XCTAssertEqual(Set(object.keys), ["entries", "bootstrap"])
        XCTAssertNil(try makeParams(nodeList: nil).nodeListJson)
    }

    /// A create with a list founds a context whose genesis member and
    /// governance-state field hold it, read through the `Context` and through
    /// its handle; a create with none holds `nil` in both.
    func testASuppliedNodeListIsCommittedAndReadBack() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let context = try await Context.create(scp: scp, identity: creator, params: makeParams(nodeList: list))
        let read = try await scp.contextNodeList(context: context)
        XCTAssertEqual(read.genesis, list)
        XCTAssertEqual(read.inForce, list)
        XCTAssertEqual(read.paramsHash.count, 64)
        XCTAssertEqual(read.paramsHash, read.paramsHash.lowercased())
        let byHandle = try await scp.contextNodeList(handle: context.handle)
        XCTAssertEqual(byHandle, read)

        let plain = try await scp.contextCreate(identity: creator, params: makeParams(nodeList: nil))
        let none = try await scp.contextNodeList(handle: plain)
        XCTAssertNil(none.genesis)
        XCTAssertNil(none.inForce)
    }

    /// A list that breaks a rule fails the create with `ScpError.Validation`
    /// and the rule's code.
    func testAListThatBreaksARuleIsRefusedWithItsCode() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let cases: [(ContextNodeList, String)] = [
            (ContextNodeList(entries: Array(list.entries.prefix(2)), bootstrap: list.bootstrap), "SCP-VALID-7160"),
            (ContextNodeList(entries: list.entries, bootstrap: ["wss://boot.example.com/scp/v1"]), "SCP-VALID-7165")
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

    /// `nodeListJson` text that is not the JSON object of exactly `entries`
    /// and `bootstrap` fails the create with `SCP-VALID-7000`.
    func testMalformedNodeListJsonIsRefusedWith7000() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let base = try makeParams(nodeList: nil)
        let malformed = [
            "{",
            #"{"entries":["\ud800"],"bootstrap":["ws://8.8.8.1/scp/v1"]}"#,
            #"{"entries":[],"bootstrap":[],"extra":[]}"#,
            #"["wss://node00.example.com/scp/v1"]"#
        ]
        for text in malformed {
            var params = base
            params.nodeListJson = text
            do {
                _ = try await scp.contextCreate(identity: creator, params: params)
                XCTFail("nodeListJson \(text) must be refused with SCP-VALID-7000")
            } catch let ScpError.Validation(_, code) {
                XCTAssertEqual(code, "SCP-VALID-7000", text)
            }
        }
    }

    /// The bridge's read JSON decodes into ``ContextNodeLists``, and text
    /// that is not that JSON throws `SCP-VALID-7000`.
    func testTheReadDecodesTheBridgeJson() throws {
        let json = #"{"genesis":{"entries":["a"],"bootstrap":["b"]},"in_force":null,"params_hash":"00"}"#
        let read = try ContextNodeLists.fromBridge(json)
        XCTAssertEqual(read.genesis, ContextNodeList(entries: ["a"], bootstrap: ["b"]))
        XCTAssertNil(read.inForce)
        XCTAssertEqual(read.paramsHash, "00")
        XCTAssertThrowsError(try ContextNodeLists.fromBridge("{}")) { error in
            guard case let ScpError.Validation(_, code) = error else {
                return XCTFail("expected ScpError.Validation, got \(error)")
            }
            XCTAssertEqual(code, "SCP-VALID-7000")
        }
    }
}
