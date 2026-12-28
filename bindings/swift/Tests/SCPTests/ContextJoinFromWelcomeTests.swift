@testable import SCP
import XCTest

/// Tests for the ADR-049 Phase 2J / FFI-02 Option A membership handshake ops:
/// `SCP.reserveKeyPackage(identity:)`,
/// `SCP.inviteMember(identity:contextId:inviteeDid:inviteeKeyPackage:)`,
/// and `Context.joinFromWelcome(scp:identity:sealed:reservationId:)`.
///
/// The suite links the Rust binary built with `testing`, so
/// reservation, the sealed-invitation producer, and the join-side custody /
/// validation gates run against the real engine (like `ScpClassTests` /
/// `OutletSagaTests`). `inviteMember` under a `SingleAdmin` context whose admin
/// holds `governance:propose` (the only capability the invite gate enforces)
/// seals unilaterally in-process
/// (the 0xFF02-capable invitee `KeyPackage` comes from `reserveKeyPackage`), so
/// the sealed happy path IS exercised. A full happy-path JOIN additionally
/// requires the joiner to open that specific creator-signed bundle — a two-party
/// MLS handshake not reproducible in a single-process unit test — so, mirroring
/// the co-located Rust bridge tests, the join tests exercise: the reserve
/// round-trip, single-use distinctness, the local-custody gate on both ops
/// (fails BEFORE the `KeyPackage` is consumed), the DID validation gate, the
/// runtime's P-256 `enc` check, and the real bundle opener rejecting a bogus
/// bundle.
final class ContextJoinFromWelcomeTests: XCTestCase {
    // Implicitly unwrapped because XCTest `setUp` initializes it before any
    // test method runs — the XCTest lifecycle guarantees non-nil.
    // swiftlint:disable:next implicitly_unwrapped_optional
    var scp: SCP!

    /// The canonical missing-key-material code the local-custody gate raises.
    private static let nonCustodiedCode = "SCP-IDENT-1054"

    /// A valid creator DID for the join gate tests (custody-gate / enc-length
    /// checks fire before the bundle is opened, so the value need only parse).
    private static let sampleCreatorDid = "did:dht:z6MkCreatorForWelcomeJoinTest"

    /// A valid 1,665-byte MLKEM1024-P384 `enc` (spec 09 §9.5), encapsulated to
    /// a key nobody in the test holds, so a join with it passes the runtime's
    /// `enc` check and fails at a later gate.
    private static func wellFormedEnc() throws -> Data {
        let unrelated = try mlkem1024p384PublicKey(seed: Data(repeating: 0x3C, count: 32))
        return try testingMlkem1024p384Encapsulate(hostPublic: unrelated).enc
    }

    override func setUpWithError() throws {
        try super.setUpWithError()
        scp = try SCP(storage: .inMemory)
    }

    override func tearDown() async throws {
        try await scp.shutdown(timeoutMillis: 1000)
        scp = nil
        try await super.tearDown()
    }

    // MARK: - Helpers

    /// A syntactically valid canonical 64-hex context id (ADR-056).
    private func makeContextId() -> String {
        String(repeating: "ab", count: 32)
    }

    /// Legible params for a `SingleAdmin` context. The invite gate enforces only
    /// `governance:propose` (routed through the actor governance gate). The
    /// SingleAdmin creator holds every capability in the declared ceiling, so
    /// the ceiling below declares `governance:propose` and `inviteMember`
    /// seals unilaterally.
    private func makeInviteParams() -> ContextParams {
        ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read", "messages:write", "member:invite", "governance:propose"],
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
        )
    }

    /// Builds a ``SealedInvitation`` from its wire fields — the reshaped
    /// `joinFromWelcome` input (replacing the old loose params/welcome).
    private func makeSealed(
        creatorDid: String,
        enc: Data,
        ciphertext: Data,
        contextId: String? = nil
    ) -> SealedInvitation {
        SealedInvitation(
            contextId: contextId ?? makeContextId(),
            creatorDid: creatorDid,
            enc: enc,
            ciphertext: ciphertext
        )
    }

    /// Loads `did` as a DID-only, non-custodied handle (`core_id == nil`) — the
    /// handle shape `identityLoad` returns, which the local-custody gate rejects.
    private func loadNonCustodied(_ did: String) async throws -> Identity {
        try await scp.identityLoad(did: did)
    }

    /// Asserts `body` throws `ScpError.Identity` carrying the given code.
    private func assertIdentityCode<T>(
        _ expectedCode: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () async throws -> T
    ) async {
        do {
            _ = try await body()
            XCTFail("expected ScpError.Identity(\(expectedCode)) to be thrown", file: file, line: line)
        } catch let ScpError.Identity(_, code) {
            XCTAssertEqual(code, expectedCode, "unexpected identity code", file: file, line: line)
        } catch {
            XCTFail("expected ScpError.Identity, got \(error)", file: file, line: line)
        }
    }

    // MARK: - reserveKeyPackage

    /// A custodied identity reserves a single-use `KeyPackage`; both the opaque
    /// reservation id and the PUBLIC `KeyPackage` bytes come back non-empty.
    func testReserveKeyPackageRoundTrip() async throws {
        let joiner = try await createInMemoryIdentity(scp)

        let reservation = try await scp.reserveKeyPackage(identity: joiner)

        XCTAssertFalse(reservation.reservationId.isEmpty, "reservation id must be non-empty")
        XCTAssertFalse(reservation.keyPackagePublic.isEmpty, "public KeyPackage bytes must be non-empty")
    }

    /// Each reservation is single-use: two reserves under the SAME identity
    /// yield distinct reservation ids AND distinct public `KeyPackage` bytes.
    func testReserveProducesDistinctSingleUseKeyPackages() async throws {
        let joiner = try await createInMemoryIdentity(scp)

        let first = try await scp.reserveKeyPackage(identity: joiner)
        let second = try await scp.reserveKeyPackage(identity: joiner)

        XCTAssertNotEqual(
            first.reservationId,
            second.reservationId,
            "each reserve must mint a fresh single-use reservation id"
        )
        XCTAssertNotEqual(
            first.keyPackagePublic,
            second.keyPackagePublic,
            "each reserve must produce a distinct single-use KeyPackage"
        )
    }

    /// A DID-only (non-custodied) handle cannot reserve — the local-custody gate
    /// fails closed with the canonical `SCP-IDENT-1054` before any pool draw.
    func testReserveRejectsNonCustodiedIdentity() async throws {
        let created = try await createInMemoryIdentity(scp)
        let loaded = try await loadNonCustodied(created.did())

        await assertIdentityCode(Self.nonCustodiedCode) {
            try await self.scp.reserveKeyPackage(identity: loaded)
        }
    }

    // MARK: - inviteMember

    /// SingleAdmin invite reaches the real capability-checked seal path. A
    /// creator whose admin holds `governance:propose` (the only capability the
    /// invite gate enforces) invites a real 0xFF02-capable reserved invitee
    /// `KeyPackage`. The invite forwards through the wrapper into the live
    /// engine, PASSES the governance authorization gate, and proceeds to the
    /// HPKE seal — failing only when the runtime tries to resolve the invitee's
    /// `#active` key.
    ///
    /// The sealed `.sealed(...)` HAPPY PATH is NOT reachable in a single-process
    /// UniFFI test: `identityCreate` on the UniFFI bridge does not publish the
    /// minted DID document to a resolver-visible store (unlike the PyO3 / napi
    /// bridges, which wire a shared test DHT so an in-process peer can resolve
    /// it), so the creator cannot resolve the invitee's `#active` key to bind the
    /// recipient HPKE. The reachable, deterministic assertion is therefore that
    /// the invite penetrates authorization and fails at invitee-key resolution
    /// (`SCP-CTX-2001`, message names the invitee) — which is strictly DEEPER
    /// than the ceiling gate, so it also proves the invite ceiling authorized the
    /// operation. The NAPI SDK exercises the full `.sealed` happy path.
    func testInviteMemberReachesSealPathPastAuthorization() async throws {
        let creator = try await createInMemoryIdentity(scp)
        let ctx = try await Context.create(scp: scp, identity: creator, params: makeInviteParams())

        let invitee = try await createInMemoryIdentity(scp)
        let reservation = try await scp.reserveKeyPackage(identity: invitee)

        do {
            let outcome = try await scp.inviteMember(
                identity: creator,
                contextId: ctx.contextId,
                inviteeDid: invitee.did(),
                inviteeKeyPackage: reservation.keyPackagePublic
            )
            // If a future UniFFI identity_create begins publishing the DID doc,
            // the seal will succeed — accept the SUCCESS outcome too rather than
            // pinning the current cross-bridge gap as a permanent expectation.
            // The `bundle` is a `SealedInvitation` directly usable as the join
            // input.
            let contextId = await ctx.contextId
            switch outcome {
            case let .sealed(bundle, _):
                // Sealed to the invitee's MLKEM1024-P384 wrapping key: 1,568
                // ML-KEM bytes, then an uncompressed P-384 point.
                XCTAssertEqual(bundle.enc.count, 1665, "an MLKEM1024-P384 enc is 1,665 bytes")
                XCTAssertEqual(bundle.enc[bundle.enc.startIndex + 1568], 0x04, "an uncompressed SEC1 P-384 point")
                XCTAssertFalse(bundle.ciphertext.isEmpty, "sealed bundle ciphertext must be non-empty")
                XCTAssertEqual(bundle.contextId, contextId)
                XCTAssertEqual(bundle.creatorDid, creator.did())
            }
        } catch let ScpError.Context(msg, code) {
            // Reachable path on UniFFI: authorization passed; the seal fails at
            // invitee `#active`-key resolution (the identity-create-no-publish
            // gap). Asserting the message names the invitee proves we reached the
            // seal step, not an earlier ceiling/auth rejection.
            XCTAssertFalse(code.isEmpty, "context error must carry a code")
            XCTAssertTrue(
                msg.contains("invitee"),
                "expected the failure to reach invitee-key resolution (past the auth gate), got: \(msg)"
            )
        }
    }

    /// A DID-only (non-custodied) inviter cannot sign an invitation — the invite
    /// resolves the inviter's `#active` signing key from local custody and fails
    /// closed with `SCP-IDENT-1054` before any context lookup or KeyPackage use.
    func testInviteMemberRejectsNonCustodiedInviter() async throws {
        let created = try await createInMemoryIdentity(scp)
        let loaded = try await loadNonCustodied(created.did())
        let invitee = try await createInMemoryIdentity(scp)
        let reservation = try await scp.reserveKeyPackage(identity: invitee)

        await assertIdentityCode(Self.nonCustodiedCode) {
            try await self.scp.inviteMember(
                identity: loaded,
                contextId: self.makeContextId(),
                inviteeDid: invitee.did(),
                inviteeKeyPackage: reservation.keyPackagePublic
            )
        }
    }

    // MARK: - joinFromWelcome

    /// The joiner's routing pseudonym is DERIVED from its locally-custodied
    /// identity, so a non-custodied joiner hard-fails at the derivation seam
    /// (`SCP-IDENT-1054`) BEFORE the single-use `KeyPackage` is consumed.
    func testJoinFromWelcomeRejectsNonCustodiedJoiner() async throws {
        let created = try await createInMemoryIdentity(scp)
        let loaded = try await loadNonCustodied(created.did())

        await assertIdentityCode(Self.nonCustodiedCode) {
            try await Context.joinFromWelcome(
                scp: self.scp,
                identity: loaded,
                sealed: self.makeSealed(
                    creatorDid: Self.sampleCreatorDid,
                    enc: Self.wellFormedEnc(),
                    ciphertext: Data([0x00, 0x01, 0x02])
                ),
                reservationId: "unused-reservation-id"
            )
        }
    }

    /// A malformed `sealed.creatorDid` is rejected by the shared `validate_did`
    /// gate with `ScpError.Validation`, before the bundle is opened.
    func testJoinFromWelcomeRejectsMalformedCreatorDid() async throws {
        let joiner = try await createInMemoryIdentity(scp)

        do {
            _ = try await Context.joinFromWelcome(
                scp: scp,
                identity: joiner,
                sealed: makeSealed(
                    creatorDid: "not-a-did",
                    enc: Self.wellFormedEnc(),
                    ciphertext: Data([0x00])
                ),
                reservationId: "unused-reservation-id"
            )
            XCTFail("expected a malformed creator DID to be rejected")
        } catch let ScpError.Validation(_, code) {
            XCTAssertFalse(code.isEmpty, "validation error must carry a code")
        } catch {
            XCTFail("expected ScpError.Validation, got \(error)")
        }
    }

    /// A custodied joiner with a real reservation but an HPKE `enc` that is not
    /// a 1,665-byte MLKEM1024-P384 encapsulation is rejected by the runtime
    /// (`ScpError.Validation`, `SCP-VALID-7005`) before any custody call or the reservation is
    /// consumed (spec 09 §9.16.2 Open step 1). The retired 32-byte X25519 and
    /// 65-byte P-256 widths are rejected like any other length, and so is a
    /// well-sized `enc` whose P-384 part lacks its uncompressed tag.
    func testJoinFromWelcomeRejectsAnEncThatIsNotAnMlKemEncapsulation() async throws {
        let joiner = try await createInMemoryIdentity(scp)
        let reservation = try await scp.reserveKeyPackage(identity: joiner)
        let valid = try Self.wellFormedEnc()
        var untagged = valid
        untagged[untagged.startIndex + 1568] = 0x02

        for enc in [
            Data([0x00, 0x01, 0x02]),
            Data(repeating: 0x00, count: 32),
            Data(repeating: 0x04, count: 65),
            valid.prefix(1664),
            untagged
        ] {
            do {
                _ = try await Context.joinFromWelcome(
                    scp: scp,
                    identity: joiner,
                    sealed: makeSealed(
                        creatorDid: Self.sampleCreatorDid,
                        enc: enc,
                        ciphertext: Data(repeating: 0xEE, count: 64)
                    ),
                    reservationId: reservation.reservationId
                )
                XCTFail("expected a \(enc.count)-byte HPKE enc to be rejected")
            } catch let ScpError.Validation(_, code) {
                XCTAssertEqual(code, "SCP-VALID-7005")
            } catch {
                XCTFail("expected ScpError.Validation, got \(error)")
            }
        }
    }

    /// With a custodied joiner, a real reservation, and a valid MLKEM1024-P384 `enc`, a bogus
    /// (garbage) sealed bundle reaches the real HPKE opener and is rejected with
    /// an `ScpError` — the join does not silently succeed.
    func testJoinFromWelcomeRejectsBogusBundle() async throws {
        let joiner = try await createInMemoryIdentity(scp)
        let reservation = try await scp.reserveKeyPackage(identity: joiner)

        do {
            let ctx = try await Context.joinFromWelcome(
                scp: scp,
                identity: joiner,
                sealed: makeSealed(
                    creatorDid: Self.sampleCreatorDid,
                    enc: Self.wellFormedEnc(),
                    ciphertext: Data(repeating: 0xEE, count: 64)
                ),
                reservationId: reservation.reservationId
            )
            _ = ctx
            XCTFail("expected a bogus sealed bundle to be rejected by the HPKE opener")
        } catch is ScpError {
            // Expected: the garbage bundle fails to open / install; the bridge
            // rolls back the reversible state and surfaces a typed ScpError.
        } catch {
            XCTFail("expected ScpError, got \(error)")
        }
    }
}
