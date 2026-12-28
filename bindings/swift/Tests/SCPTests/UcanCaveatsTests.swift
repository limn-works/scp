@testable import SCP
import XCTest

/// The invocation caveats `ucanMint` and `ucanDelegate` sign into a token's
/// `nb` (spec 07 section 7.3.8, "Caller-supplied caveats at mint";
/// SCP-OUT-023).
final class UcanCaveatsTests: XCTestCase {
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

    private func outletContext() async throws -> (ContextHandle, String) {
        let admin = try await createInMemoryIdentity(scp)
        let context = try await scp.contextCreate(identity: admin, params: ContextParams(
            mode: .encrypted,
            ceiling: ["messages:write", "outlet_call:*"],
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
        let holder = try await createInMemoryIdentity(scp)
        return (context, holder.did())
    }

    /// The `nb` object of the token's signed JWT payload.
    private func signedNb(_ token: UcanToken) throws -> [String: Any] {
        let segments = token.encoded().split(separator: ".")
        XCTAssertEqual(segments.count, 3)
        var payload = String(segments[1])
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        payload += String(repeating: "=", count: (4 - payload.count % 4) % 4)
        let data = try XCTUnwrap(Data(base64Encoded: payload))
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        return try XCTUnwrap(object["nb"] as? [String: Any])
    }

    /// The code a refused call throws, from the `ScpError` case it carries.
    private func refusalCode(_ call: () async throws -> UcanToken) async -> String? {
        do {
            _ = try await call()
            return nil
        } catch let ScpError.Permission(_, code) {
            return code
        } catch {
            return "\(error)"
        }
    }

    func testUcanMintSignsTheCaveatsIntoNbUnchanged() async throws {
        let (context, holder) = try await outletContext()
        let token = try await scp.ucanMint(
            handle: context,
            memberDid: holder,
            capabilities: ["outlet_call:*"],
            proofs: nil,
            caveats: InvocationCaveats(
                amountMaxPerCall: 100,
                amountMaxCumulative: UInt64.max,
                hoursOfDay: 0x00FF_FFFF,
                daysOfWeek: 0x7F,
                maxCalls: 50,
                rateWindow: RateWindow(max: 10, windowSecs: 60),
                allowedTargetDids: [holder],
                originKind: .action
            )
        )
        let caveats = try signedNb(token)
        XCTAssertEqual(caveats["amountMaxPerCall"] as? String, "100")
        XCTAssertEqual(caveats["amountMaxCumulative"] as? String, String(UInt64.max))
        XCTAssertEqual(caveats["hoursOfDay"] as? Int, 0x00FF_FFFF)
        XCTAssertEqual(caveats["daysOfWeek"] as? Int, 0x7F)
        XCTAssertEqual(caveats["maxCalls"] as? Int, 50)
        let window = try XCTUnwrap(caveats["rateWindow"] as? [String: Int])
        XCTAssertEqual(window, ["max": 10, "windowSecs": 60])
        XCTAssertEqual(caveats["allowedTargetDids"] as? [String], [holder])
        XCTAssertEqual(caveats["originKind"] as? String, "Action")
        XCTAssertEqual(caveats.count, 8)
    }

    func testUcanDelegateNarrowsTheParentCaveatsByTheOverlay() async throws {
        let (context, holder) = try await outletContext()
        let parent = try await scp.ucanMint(
            handle: context,
            memberDid: holder,
            capabilities: ["outlet_call:*"],
            proofs: nil,
            caveats: InvocationCaveats(maxCalls: 10)
        )
        let delegate = { (maxCalls: UInt64) in
            try await self.scp.ucanDelegate(
                handle: context,
                delegatorDid: holder,
                delegateeDid: "did:dht:z6MkSwiftCaveatDelegatee",
                parentToken: parent.encoded(),
                capabilities: parent.capabilities(),
                caveats: InvocationCaveats(maxCalls: maxCalls)
            )
        }
        let child = try await delegate(4)
        XCTAssertEqual(try signedNb(child)["maxCalls"] as? Int, 4)
        let widened = await refusalCode { try await delegate(11) }
        XCTAssertNotNil(widened, "max_calls 11 widens the parent's 10")
    }

    func testUcanMintRefusesCaveatsItCannotSignUnchanged() async throws {
        let (context, holder) = try await outletContext()
        let mask = await refusalCode {
            try await self.scp.ucanMint(
                handle: context,
                memberDid: holder,
                capabilities: ["outlet_call:*"],
                proofs: nil,
                caveats: InvocationCaveats(daysOfWeek: 0x80)
            )
        }
        XCTAssertEqual(mask, "SCP-OUTLET-6114")
        let nonOutlet = await refusalCode {
            try await self.scp.ucanMint(
                handle: context,
                memberDid: holder,
                capabilities: ["messages:write"],
                proofs: nil,
                caveats: InvocationCaveats(maxCalls: 1)
            )
        }
        XCTAssertEqual(nonOutlet, "SCP-PERM-3001")
    }

    /// `daysOfWeek` is a `UInt32`, so a bit above the seven weekday bits
    /// reaches the bridge, and the mask check refuses it with
    /// SCP-OUTLET-6114 instead of the integer conversion truncating it.
    func testUcanMintRefusesADaysOfWeekBitAboveTheWeek() async throws {
        let (context, holder) = try await outletContext()
        let code = await refusalCode {
            try await self.scp.ucanMint(
                handle: context,
                memberDid: holder,
                capabilities: ["outlet_call:*"],
                proofs: nil,
                caveats: InvocationCaveats(daysOfWeek: 0x0100)
            )
        }
        XCTAssertEqual(code, "SCP-OUTLET-6114")
    }
}
