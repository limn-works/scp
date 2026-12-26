@testable import SCP
import XCTest

/// The two create members no default fills: the outlet registration policy
/// (spec 05 §5.4) and `epochRetention` (§5.16.2 item 11).
///
/// The policy is a required field of the UniFFI `ContextParams` record, so a
/// create call that omits it does not compile. These tests check what the
/// compiler cannot: the bridge refuses a malformed policy and a zero
/// retention with `SCP-VALID-7000`, and the Swift record for the shared
/// fixture (`crates/scp-ffi/common/tests/fixtures/outlet_registration_policy.json`)
/// passes the policy's own decoder. Provenance: RCTX-003 criterion 7.
final class OutletRegistrationPolicyTests: XCTestCase {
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

    /// The `reads_context` bit of each area (spec 05 §5.4.1).
    private static let readAreaBits: [(OutletReadArea, Int)] = [
        (.messages, 0x01), (.eventLog, 0x02), (.membership, 0x04), (.outletRegistry, 0x08)
    ]

    /// The fixture's two rules, written as the Swift record.
    private static let fixturePolicy = OutletRegistrationPolicy(rules: [
        OutletRegistrationRule(
            changes: [.remove, .update],
            updatedFields: [.cost, .operator],
            kinds: [],
            readsAny: [],
            capabilitiesAny: ["messages:read"],
            priceAbove: nil,
            payeeDiffers: false,
            dynamicPrice: true,
            operatorNotIn: [
                "scp:" + String(repeating: "a", count: 52),
                "scp:" + String(repeating: "b", count: 51) + "a"
            ],
            requires: .role(roles: ["admin", "moderator"])
        ),
        OutletRegistrationRule(
            changes: [.add],
            updatedFields: [],
            kinds: [.action, .query],
            readsAny: [.messages, .membership],
            capabilitiesAny: [],
            priceAbove: OutletPriceFloor(currency: "USD", amount: 1000),
            payeeDiffers: true,
            dynamicPrice: false,
            operatorNotIn: nil,
            requires: .vote
        )
    ])

    private func makeParams(
        policy: OutletRegistrationPolicy,
        epochRetention: UInt32 = 8
    ) -> ContextParams {
        ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read"],
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            epochRetention: epochRetention,
            outletRegistrationPolicy: policy,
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

    /// RCTX-003 criterion 7: a policy whose rule repeats an entry and a
    /// retention of 0 are refused with `SCP-VALID-7000`; the empty policy
    /// creates.
    func testCreateContextRequiresOutletRegistrationPolicy() async throws {
        let admin = try await createInMemoryIdentity(scp)
        var repeated = Self.fixturePolicy.rules[1]
        repeated.changes = [.add, .add]
        let refused: [(String, ContextParams)] = [
            ("repeated change", makeParams(policy: OutletRegistrationPolicy(rules: [repeated]))),
            ("zero retention", makeParams(policy: OutletRegistrationPolicy(rules: []), epochRetention: 0))
        ]
        for (name, params) in refused {
            do {
                _ = try await scp.contextCreate(identity: admin, params: params)
                XCTFail("\(name): expected SCP-VALID-7000")
            } catch let ScpError.Validation(_, code) {
                XCTAssertEqual(code, "SCP-VALID-7000", name)
            } catch {
                XCTFail("\(name): expected ScpError.Validation, got \(error)")
            }
        }
        _ = try await scp.contextCreate(
            identity: admin,
            params: makeParams(policy: OutletRegistrationPolicy(rules: []))
        )
    }

    /// The shared fixture, decoded into the Swift record, equals the record
    /// written by hand, and the bridge creates a context from it through the
    /// policy's own decoder.
    func testOutletRegistrationPolicyRoundTripsTheSharedFixture() async throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // SCPTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift
            .deletingLastPathComponent() // bindings
            .deletingLastPathComponent() // repository root
        let fixtureURL = repoRoot.appendingPathComponent(
            "crates/scp-ffi/common/tests/fixtures/outlet_registration_policy.json"
        )
        let wire = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: fixtureURL)) as? [String: Any]
        )
        XCTAssertEqual(Set(wire.keys), ["rules"])
        let rules = try XCTUnwrap(wire["rules"] as? [[String: Any]])
        let decoded = try OutletRegistrationPolicy(rules: rules.map(Self.ruleFromWire))
        XCTAssertEqual(decoded, Self.fixturePolicy)

        let admin = try await createInMemoryIdentity(scp)
        _ = try await scp.contextCreate(identity: admin, params: makeParams(policy: decoded))
    }

    /// Decodes one wire-form rule of the fixture into the Swift record.
    private static func ruleFromWire(_ rule: [String: Any]) throws -> OutletRegistrationRule {
        func strings(_ key: String) throws -> [String] {
            try XCTUnwrap(rule[key] as? [String], key)
        }
        let changes: [OutletChange] = try strings("changes").map {
            switch $0 {
            case "Add": return .add
            case "Update": return .update
            default: return .remove
            }
        }
        let fields: [String: OutletField] = [
            "Kind": .kind, "ReadsContext": .readsContext, "DeclaredCapabilities": .declaredCapabilities,
            "Name": .name, "Description": .description, "Operator": .operator, "Schema": .schema,
            "Implementation": .implementation, "TestVectors": .testVectors, "Cost": .cost,
            "Catalog": .catalog
        ]
        let bits = try XCTUnwrap(rule["reads_any"] as? Int)
        let floor = rule["price_above"] as? [String: Any]
        let requires: OutletApproval = if let role = rule["requires"] as? [String: Any] {
            try .role(roles: XCTUnwrap(role["Role"] as? [String]))
        } else {
            .vote
        }
        return try OutletRegistrationRule(
            changes: changes,
            updatedFields: strings("updated_fields").map { try XCTUnwrap(fields[$0], $0) },
            kinds: strings("kinds").map { $0 == "Query" ? .query : .action },
            readsAny: readAreaBits.filter { bits & $0.1 != 0 }.map(\.0),
            capabilitiesAny: strings("capabilities_any"),
            priceAbove: floor.map {
                try OutletPriceFloor(
                    currency: XCTUnwrap($0["currency"] as? String),
                    amount: XCTUnwrap(try UInt64(XCTUnwrap($0["amount"] as? String)))
                )
            },
            payeeDiffers: XCTUnwrap(rule["payee_differs"] as? Bool),
            dynamicPrice: XCTUnwrap(rule["dynamic_price"] as? Bool),
            operatorNotIn: rule["operator_not_in"] as? [String],
            requires: requires
        )
    }
}
