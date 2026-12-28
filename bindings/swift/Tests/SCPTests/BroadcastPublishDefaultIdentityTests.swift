@testable import SCP
import XCTest

/// A broadcast publish on a ``Context`` that names no identity signs with the
/// identity the context was created with (story SCP-294).
///
/// The suite links the Rust binary built with `testing` and publishes through
/// the real engine, so a default that resolved to no identity, or to one the
/// engine cannot sign with, fails here.
final class BroadcastPublishDefaultIdentityTests: XCTestCase {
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

    private func makeBroadcastParams() -> ContextParams {
        ContextParams(
            mode: .broadcast,
            ceiling: ["messages:read"],
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            epochRetention: 8,
            outletRegistrationPolicy: OutletRegistrationPolicy(rules: []),
            memoryScope: .full,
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

    /// `broadcastPublish(payload:)` with no identity publishes as the
    /// context's creator, and an explicit identity still publishes.
    ///
    /// A publish goes to a relay, so the test starts an in-memory relay and
    /// configures the instance's transport on it before it creates the
    /// context, as the engine requires.
    func testBroadcastPublishWithoutIdentityPublishesAsTheCreator() async throws {
        let relay = try await Relay.startInMemory(scp: scp)
        defer { relay.shutdown() }
        let author = try await createInMemoryIdentity(scp)
        try await scp.configureRelayTransport(relayUrl: relay.relayUrl, localDid: author.did())
        let ctx = try await Context.create(scp: scp, identity: author, params: makeBroadcastParams())

        try await ctx.broadcastPublish(payload: Data("published with the default identity".utf8))
        try await ctx.broadcastPublish(identity: author, payload: Data("published explicitly".utf8))
    }
}
