@testable import SCP
import XCTest

/// The UCAN wrappers against the real UniFFI bridge: ``SCP/ucanMint(handle:memberDid:capabilities:proofs:caveats:)``,
/// ``SCP/validateUcanWithResult(handle:encoded:capability:presenterDid:proofTokens:)``
/// over ``SCP/ucanValidate(handle:token:capability:presentingAgentDid:proofTokens:)``,
/// and ``SCP/ucanRevoke(handle:token:revokerDid:)`` (SCP-221).
final class UcanTests: XCTestCase {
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

    /// A `SingleAdmin` context whose ceiling admits both message capabilities.
    private func makeContext(creator: Identity) async throws -> ContextHandle {
        try await scp.contextCreate(identity: creator, params: ContextParams(
            mode: .encrypted,
            ceiling: [Capability.Name.messagesRead, Capability.Name.messagesWrite],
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
    }

    /// The minted token names the creator as issuer, the member passed as
    /// audience, and each capability passed, in order, scoped to the context
    /// as `scp:ctx:{context_id}/{capability}`. A wrapper that dropped or
    /// swapped the member or a capability changes one of the three.
    func testUcanMintCarriesTheAudienceAndEachCapability() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let holder = try await createInMemoryIdentity(scp)
        let context = try await makeContext(creator: creator)
        let contextId = context.contextId()

        let token = try await scp.ucanMint(
            handle: context,
            memberDid: holder.did(),
            capabilities: [Capability.Name.messagesWrite, Capability.Name.messagesRead],
            proofs: nil
        )

        XCTAssertEqual(token.issuer(), creator.did())
        XCTAssertEqual(token.audience(), holder.did())
        XCTAssertEqual(token.capabilities(), [
            "scp:ctx:\(contextId)/messages:write",
            "scp:ctx:\(contextId)/messages:read"
        ])
    }

    /// A token validates for its audience and fails, with the bridge's
    /// `SCP-PERM-3002`, when the presenter is anyone else. Each call takes its
    /// own token, so the nonce one call records cannot decide the other. A
    /// wrapper that dropped the presenter, or reported every call valid,
    /// fails one of the two.
    func testValidateUcanWithResultReportsTheBridgeVerdict() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let holder = try await createInMemoryIdentity(scp)
        let context = try await makeContext(creator: creator)
        let capability = "scp:ctx:\(context.contextId())/messages:write"
        let first = try await scp.ucanMint(
            handle: context,
            memberDid: holder.did(),
            capabilities: [Capability.Name.messagesWrite],
            proofs: nil
        ).encoded()
        let second = try await scp.ucanMint(
            handle: context,
            memberDid: holder.did(),
            capabilities: [Capability.Name.messagesWrite],
            proofs: nil
        ).encoded()

        let valid = await scp.validateUcanWithResult(
            handle: context,
            encoded: first,
            capability: capability,
            presenterDid: holder.did()
        )
        XCTAssertTrue(valid.isValid, valid.failureReason ?? "")
        XCTAssertNil(valid.failureReason)

        let wrongPresenter = await scp.validateUcanWithResult(
            handle: context,
            encoded: second,
            capability: capability,
            presenterDid: creator.did()
        )
        XCTAssertFalse(wrongPresenter.isValid)
        let reason = try XCTUnwrap(wrongPresenter.failureReason)
        XCTAssertTrue(reason.contains("SCP-PERM-3002"), reason)
    }

    /// `ucanRevoke` surfaces the bridge's refusal: no code builds the
    /// revocation Commit until SCP-055, so the bridge answers
    /// `ScpError.Permission` with `SCP-PERM-3031` and changes nothing, and the
    /// token still validates afterwards.
    func testUcanRevokeRefusesWithPerm3031AndTheTokenStillValidates() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let holder = try await createInMemoryIdentity(scp)
        let context = try await makeContext(creator: creator)
        let token = try await scp.ucanMint(
            handle: context,
            memberDid: holder.did(),
            capabilities: [Capability.Name.messagesWrite],
            proofs: nil
        ).encoded()

        do {
            try await scp.ucanRevoke(handle: context, token: token, revokerDid: creator.did())
            XCTFail("ucanRevoke must refuse until SCP-055 builds the revocation Commit")
        } catch let ScpError.Permission(_, code) {
            XCTAssertEqual(code, "SCP-PERM-3031")
        }

        try await scp.ucanValidate(
            handle: context,
            token: token,
            capability: "scp:ctx:\(context.contextId())/messages:write",
            presentingAgentDid: holder.did(),
            proofTokens: nil
        )
    }
}
