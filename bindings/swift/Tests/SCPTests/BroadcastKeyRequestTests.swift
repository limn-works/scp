@testable import SCP
import XCTest

/// The requester wrapping key of a broadcast key request (spec §5.14.2, §9.5)
/// is a 1,665-byte MLKEM1024-P384 public key. Any other value is a caller-input
/// error that every SDK reports as the same validation class with code
/// `SCP-VALID-7007`.
///
/// The suite links the Rust binary built with `testing` and calls
/// `Context.broadcastHandleKeyRequest` against the real engine, so a bridge
/// that mapped the error to another class or code fails here.
final class BroadcastKeyRequestTests: XCTestCase {
    // Implicitly unwrapped because XCTest `setUp` initializes it before any
    // test method runs — the XCTest lifecycle guarantees non-nil.
    // swiftlint:disable:next implicitly_unwrapped_optional
    var scp: SCP!

    private static let invalidFormatCode = "SCP-VALID-7007"

    /// The length of an MLKEM1024-P384 public key (spec §9.5).
    private static let publicKeyLength = 1665

    /// The offset of the public key's P-384 part, whose first byte is the
    /// uncompressed SEC1 tag `0x04`.
    private static let pointOffset = 1568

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

    /// A key one byte short, a key one byte long, a key whose P-384 part lacks
    /// its uncompressed tag, and the 65-byte P-256 point the retired suite
    /// used each throw `ScpError.Validation` with `SCP-VALID-7007`. A valid
    /// MLKEM1024-P384 public key, the positive control, is granted the sealed
    /// key.
    func testWrappingKeyThatIsNotAnMlKemPublicKeyIsAValidationErrorWithValid7007() async throws {
        let valid = try mlkem1024p384PublicKey(seed: Data(repeating: 0x5A, count: 32))
        XCTAssertEqual(valid.count, Self.publicKeyLength)
        let author = try await createInMemoryIdentity(scp)
        let subscriber = try await createInMemoryIdentity(scp)
        let ctx = try await Context.create(scp: scp, identity: author, params: makeBroadcastParams())
        try await ctx.broadcastSubscribe(subscriberDid: subscriber.did())

        var untagged = valid
        untagged[untagged.startIndex + Self.pointOffset] = 0x02
        let cases: [(String, Data)] = [
            ("one byte short", valid.prefix(Self.publicKeyLength - 1)),
            ("one byte long", valid + Data([0])),
            ("P-384 tag", untagged),
            ("65 bytes", Data(repeating: 0x04, count: 65))
        ]
        for (name, key) in cases {
            do {
                _ = try await ctx.broadcastHandleKeyRequest(
                    authorDid: author.did(),
                    requesterDid: subscriber.did(),
                    wrappingPubkey: key
                )
                XCTFail("\(name): expected ScpError.Validation")
            } catch let ScpError.Validation(msg, code) {
                XCTAssertEqual(code, Self.invalidFormatCode, name)
                XCTAssertTrue(
                    msg.contains("must be a 1665-byte MLKEM1024-P384 public key"),
                    "\(name): \(msg)"
                )
            } catch {
                XCTFail("\(name): expected ScpError.Validation, got \(error)")
            }
        }

        let sealed = try await ctx.broadcastHandleKeyRequest(
            authorDid: author.did(),
            requesterDid: subscriber.did(),
            wrappingPubkey: valid
        )
        XCTAssertNotNil(sealed, "a registered subscriber with a valid wrapping key is granted the key")
    }
}
