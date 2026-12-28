// Composite signing key tests for the AppleKeyCustody adapter.
//
// A composite signing key (spec 09 §9.5, ML-DSA-87 with ECDSA P-384) is its
// 32-byte seed in a Keychain generic-password item, readable only while the
// device is unlocked (spec 17 §17.8, the iOS and macOS row). The adapter
// signs by handing the seed to the bridge's `signWithCompositeSeed` and
// reports the public key `compositePublicKey` derives. Every signature here
// is checked by the bridge's independent `testingCompositeVerify`, never by
// the adapter itself.
//
// See spec 09 §9.5 and §9.5.1, spec 17 §17.8, ADR-073 decisions 1 and 12,
// and ADR-025 (Apple Platform Adapter).

#if os(iOS) || os(macOS)

    import Foundation
    import os
    @testable import SCP
    import Security
    import Testing

    /// The §9.5 context string of an `#active` key.
    private let activeContext = "SCP-ACTIVE-SIGNATURE-V1"

    /// The code of the `ScpError.Crypto` `body` threw, or a description of
    /// whatever else happened.
    private func cryptoCode(_ body: () async throws -> Void) async -> String {
        do {
            try await body()
            return "no error"
        } catch let error as ScpError {
            if case let .Crypto(_, code) = error {
                return code
            }
            return "non-crypto ScpError: \(error)"
        } catch {
            return "non-ScpError: \(error)"
        }
    }

    /// Records an issue unless `error` is `.wrongKeyType`.
    private func expectWrongKeyType(_ error: PlatformError?) {
        guard case .wrongKeyType = error else {
            Issue.record("expected wrongKeyType, got \(String(describing: error))")
            return
        }
    }

    /// Records an issue unless `error` is `.keyNotFound`.
    private func expectKeyNotFound(_ error: PlatformError?) {
        guard case .keyNotFound = error else {
            Issue.record("expected keyNotFound, got \(String(describing: error))")
            return
        }
    }

    /// Whether `needle` occurs as a contiguous run anywhere in `haystack`.
    private func contains(_ haystack: Data, _ needle: Data) -> Bool {
        !needle.isEmpty && haystack.range(of: needle) != nil
    }

    final class AppleKeyCustodyCompositeTests: Sendable {
        private let keyIds = KeyIdRecorder()
        private let custody: AppleKeyCustody

        init() {
            custody = keyIds.custody()
        }

        deinit {
            keyIds.purge()
        }

        // MARK: - Mint, sign, verify

        /// A composite key the adapter mints reports a 2,689-byte public key
        /// and signs the whole message into a 4,732-byte field that the
        /// bridge's verifier accepts under that key and the context given.
        /// Fails if the adapter signs with another key, signs a digest, or
        /// drops the context.
        @Test("a composite key signs a message the bridge verifier accepts under its public key and context")
        func compositeKeySignsAVerifiableField() async throws {
            let handle = try await custody.generateKeypair(keyType: "composite-signing")
            let publicKey = try await custody.publicKey(handle)
            #expect(publicKey.count == 2689)

            let message = Data("composite custody round trip".utf8)
            let field = try await custody.signComposite(handle, message: message, context: activeContext)
            #expect(field.count == 4732)
            #expect(try testingCompositeVerify(
                publicKey: publicKey, message: message, context: activeContext, signature: field
            ))
            #expect(try !testingCompositeVerify(
                publicKey: publicKey, message: Data("another message".utf8), context: activeContext, signature: field
            ))
            #expect(try !testingCompositeVerify(
                publicKey: publicKey, message: message, context: "SCP-HOST-SIGNATURE-V1", signature: field
            ))
            #expect(custody.custodyType(handle) == "software")
            try await custody.destroyKey(handle)
        }

        /// The bridge's callback custody mints a composite key through the
        /// adapter, reads its public key, and signs through `signComposite`;
        /// the field verifies under the key the adapter reported.
        @Test("the bridge mints and signs with a composite key through the adapter")
        func bridgeSignsThroughTheAdapter() async throws {
            let bridge = TestingCallbackCustody(provider: custody)
            let keyId = try await bridge.generateKeypair(keyType: .compositeSigning)
            let publicKey = try await bridge.publicKey(keyId: keyId)
            #expect(publicKey.count == 2689)
            #expect(try publicKey == (await custody.publicKey(keyId)))

            for context in ["", activeContext, "SCP-HOST-SIGNATURE-V1"] {
                let message = Data("bridge \(context)".utf8)
                let field = try await bridge.signComposite(keyId: keyId, message: message, context: context)
                #expect(try testingCompositeVerify(
                    publicKey: publicKey, message: message, context: context, signature: field
                ))
            }
            try await bridge.destroyKey(keyId: keyId)
            #expect(!KeyIdRecorder.itemExists(keyId))
        }

        /// A context string §9.5 does not register, and the recovery context
        /// a composite key never signs under, are refused by the bridge
        /// helper with its typed error.
        @Test("signComposite refuses an unregistered context and the recovery context")
        func unregisteredContextIsRefused() async throws {
            let handle = try await custody.generateKeypair(keyType: "composite-signing")
            for context in ["SCP-NOT-A-CONTEXT", "SCP-RECOVERY-SIGNATURE-V1"] {
                await #expect(throws: ScpError.self) {
                    _ = try await custody.signComposite(handle, message: Data("m".utf8), context: context)
                }
            }
            try await custody.destroyKey(handle)
        }

        // MARK: - Reporting and restart

        /// Through the provider protocol a composite key reports its type,
        /// its role and its public key, and a second adapter over the same
        /// Keychain (an app restart) reports the same and signs a field that
        /// verifies. Fails if the type, role or seed is not persisted.
        @Test("a composite key reports its type and role, and a reopened adapter signs with it")
        func compositeKeySurvivesARestart() async throws {
            let provider: any KeyCustodyProvider = custody
            let keyId = try await provider.generateKeypair(keyType: .compositeSigning, role: .identity)
            let minted = try await provider.getPublicKey(keyId: keyId)
            #expect(minted.keyType == .compositeSigning)
            #expect(minted.role == .identity)
            #expect(minted.publicKey.count == 2689)

            let reopened: any KeyCustodyProvider = keyIds.custody()
            let reported = try await reopened.getPublicKey(keyId: keyId)
            #expect(reported.keyType == .compositeSigning)
            #expect(reported.role == .identity)
            #expect(reported.publicKey == minted.publicKey)

            let message = Data("after restart".utf8)
            let field = try await reopened.signComposite(keyId: keyId, message: message, context: activeContext)
            #expect(try testingCompositeVerify(
                publicKey: minted.publicKey, message: message, context: activeContext, signature: field
            ))
            try await reopened.destroyKey(keyId: keyId)
        }

        /// The bridge reopens its adapter over the same custody records
        /// around a new adapter over the same Keychain, and the composite key
        /// it minted before still signs a field that verifies.
        @Test("a bridge reopened around a new adapter still signs with the composite key")
        func bridgeReopenKeepsTheCompositeKey() async throws {
            let first = TestingCallbackCustody(provider: custody)
            let keyId = try await first.generateKeypair(keyType: .compositeSigning)
            let publicKey = try await first.publicKey(keyId: keyId)

            let second = try first.reopen(provider: keyIds.custody())
            let message = Data("reopened bridge".utf8)
            let field = try await second.signComposite(keyId: keyId, message: message, context: activeContext)
            #expect(try testingCompositeVerify(
                publicKey: publicKey, message: message, context: activeContext, signature: field
            ))
            try await second.destroyKey(keyId: keyId)
        }

        // MARK: - Destroy and absence

        /// A destroyed composite key is gone from the Keychain, and every
        /// operation on it, through the adapter and through the provider,
        /// reports key-not-found.
        @Test("a destroyed composite key is gone and reports key-not-found")
        func destroyedCompositeKeyIsNotFound() async throws {
            let handle = try await custody.generateKeypair(keyType: "composite-signing")
            let attestation = try await custody.destroyKey(handle)
            #expect(attestation.confirmed)
            #expect(attestation.method == .softwareOnly)
            #expect(!KeyIdRecorder.itemExists(handle))

            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.signComposite(handle, message: Data("m".utf8), context: activeContext)
            })
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.publicKey(handle)
            })
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.destroyKey(handle)
            })
            let provider: any KeyCustodyProvider = custody
            #expect(await cryptoCode {
                _ = try await provider.signComposite(keyId: handle, message: Data("m".utf8), context: activeContext)
            } == "SCP-CRYPTO-4006")
            #expect(provider.custodyType(keyId: handle) == "in_memory")
        }

        @Test("signComposite and getPublicKey report an id the Keychain never held as SCP-CRYPTO-4006")
        func unknownIdIsKeyNotFound() async {
            let provider: any KeyCustodyProvider = custody
            let unknown = keyIds.next()
            #expect(await cryptoCode {
                _ = try await provider.signComposite(keyId: unknown, message: Data("m".utf8), context: activeContext)
            } == "SCP-CRYPTO-4006")
            #expect(await cryptoCode { _ = try await provider.getPublicKey(keyId: unknown) } == "SCP-CRYPTO-4006")
        }

        // MARK: - Type separation

        /// A composite key signs only through `signComposite`: `sign`,
        /// `decapsulate` and both pseudonym derivations refuse it, and
        /// `signComposite` refuses an Ed25519 key and an MLKEM1024-P384 key,
        /// each before any key material is read.
        @Test("a composite key and the other key types refuse each other's operations with wrongKeyType")
        func compositeTypeSeparation() async throws {
            let composite = try await custody.generateKeypair(keyType: "composite-signing")
            let ed25519 = try await custody.generateKeypair(keyType: "ed25519")
            let kem = try await custody.generateKeypair(keyType: "hpke-mlkem1024-p384")
            let enc = try testingMlkem1024p384Encapsulate(hostPublic: await custody.publicKey(kem)).enc

            expectWrongKeyType(await #expect(throws: PlatformError.self) {
                _ = try await custody.sign(composite, data: Data("m".utf8))
            })
            expectWrongKeyType(await #expect(throws: PlatformError.self) {
                _ = try await custody.decapsulate(composite, enc: enc)
            })
            expectWrongKeyType(await #expect(throws: PlatformError.self) {
                _ = try await custody.derivePseudonym(composite, contextId: Data("ctx".utf8))
            })
            expectWrongKeyType(await #expect(throws: PlatformError.self) {
                _ = try await custody.deriveRotatablePseudonym(composite, contextId: Data("ctx".utf8), pseudonymEpoch: 1)
            })
            for other in [ed25519, kem] {
                expectWrongKeyType(await #expect(throws: PlatformError.self) {
                    _ = try await custody.signComposite(other, message: Data("m".utf8), context: activeContext)
                })
            }

            let provider: any KeyCustodyProvider = custody
            #expect(await cryptoCode {
                _ = try await provider.sign(keyId: composite, message: Data("m".utf8))
            } == "SCP-CRYPTO-4060")
            #expect(await cryptoCode {
                _ = try await provider.signComposite(keyId: ed25519, message: Data("m".utf8), context: activeContext)
            } == "SCP-CRYPTO-4060")

            try await custody.destroyKey(composite)
            try await custody.destroyKey(ed25519)
            try await custody.destroyKey(kem)
        }

        // MARK: - Storage (spec 17 §17.8)

        /// PQ-011 criterion 6 for the Apple adapter. The key's item holds its
        /// seed in `kSecValueData`, the value the Keychain encrypts at rest
        /// under the class key of `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
        /// (spec 17 §17.8): the test proves the value is the seed by deriving
        /// the reported public key from it, then reads every attribute the
        /// Keychain stores in the clear (account, service, label, generic,
        /// comment) and finds the seed in none, in raw, base64 or hex form.
        /// Fails if the adapter caches the seed in an attribute, as it does
        /// the public key.
        @Test("no Keychain attribute of a composite key holds its seed")
        func storedAttributesHoldNoSeed() async throws {
            let handle = try await custody.generateKeypair(keyType: "composite-signing")
            let publicKey = try await custody.publicKey(handle)
            let seed = try #require(KeyIdRecorder.storedData(handle))
            #expect(seed.count == 32)
            #expect(try compositePublicKey(seed: seed) == publicKey, "the item's value is the key's seed")

            let attributes = try #require(KeyIdRecorder.attributes(handle))
            let forms = [
                seed,
                Data(seed.base64EncodedString().utf8),
                Data(seed.map { String(format: "%02x", $0) }.joined().utf8)
            ]
            for (name, value) in attributes {
                let bytes: Data? = switch value {
                case let data as Data: data
                case let text as String: Data(text.utf8)
                default: nil
                }
                guard let bytes else { continue }
                for form in forms {
                    #expect(!contains(bytes, form), "attribute \(name) holds the seed")
                }
            }
            try await custody.destroyKey(handle)
        }

        // MARK: - End to end

        /// The joiner's identity lives in the adapter; `reserveKeyPackage`
        /// mints its MLKEM1024-P384 wrapping key there, the creator seals the
        /// invitation to it, and the join opens the seal through the
        /// adapter's `decapsulate`. Both instances shut down and every key
        /// the adapter minted is destroyed on every exit path.
        @Test("a joiner whose custody is the adapter opens a sealed invitation")
        func joinerOpensASealedInvitation() async throws {
            let counting = DecapsulateCounter(inner: custody)
            let creatorScp = try SCP(storage: .inMemory)
            // The joiner creates with a provider, which needs persistent
            // storage (spec section 17.3).
            let joinerDir = try persistentTestDirectory()
            defer { try? FileManager.default.removeItem(at: joinerDir) }
            let joinerScp = try persistentTestScp(at: joinerDir)

            var failure: (any Error)?
            do {
                try await joinAndOpen(creatorScp: creatorScp, joinerScp: joinerScp, provider: counting)
            } catch {
                failure = error
            }
            do {
                try await creatorScp.shutdown(timeoutMillis: 1000)
                try await joinerScp.shutdown(timeoutMillis: 1000)
            } catch {
                failure = failure ?? error
            }
            for keyId in keyIds.drawn {
                do {
                    try await custody.destroyKey(keyId)
                } catch PlatformError.keyNotFound {
                    // Consumed by the join, or never created.
                } catch {
                    failure = failure ?? error
                }
                #expect(!KeyIdRecorder.itemExists(keyId))
            }
            if let failure {
                throw failure
            }
            #expect(counting.decapsulations >= 1, "the join must open the seal through the adapter")
        }

        private func joinAndOpen(creatorScp: SCP, joinerScp: SCP, provider: DecapsulateCounter) async throws {
            let creator = try await createInMemoryIdentity(creatorScp)
            // The two instances resolve each other's DIDs, as two processes
            // sharing the Mainline DHT do.
            try testingShareDidResolver(source: creatorScp.inner, target: joinerScp.inner)
            let joiner = try await joinerScp.identityCreateWithCustody(provider: provider)
            let reservation = try await joinerScp.reserveKeyPackage(identity: joiner)

            let context = try await creatorScp.contextCreate(identity: creator, params: ContextParams(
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
            ))
            let outcome = try await creatorScp.inviteMember(
                identity: creator,
                contextId: context.contextId(),
                inviteeDid: joiner.did(),
                inviteeKeyPackage: reservation.keyPackagePublic
            )
            guard case let .sealed(bundle, _) = outcome else {
                Issue.record("inviteMember did not seal: \(outcome)")
                return
            }
            let joined = try await joinerScp.contextJoinFromWelcome(
                identity: joiner,
                sealed: bundle,
                reservationId: reservation.reservationId
            )
            #expect(joined.contextId() == context.contextId())
        }
    }

    /// A `KeyCustodyProvider` that forwards every member to an
    /// `AppleKeyCustody` and counts the `decapsulate` calls the bridge makes,
    /// so a test shows a seal was opened through the adapter.
    private final class DecapsulateCounter: KeyCustodyProvider, Sendable {
        private let inner: AppleKeyCustody
        private let count = OSAllocatedUnfairLock(initialState: 0)

        init(inner: AppleKeyCustody) {
            self.inner = inner
        }

        /// The `decapsulate` calls so far.
        var decapsulations: Int {
            count.withLock { $0 }
        }

        func sign(keyId: String, message: Data) async throws -> Data {
            try await inner.sign(keyId: keyId, message: message)
        }

        func signComposite(keyId: String, message: Data, context: String) async throws -> Data {
            try await inner.signComposite(keyId: keyId, message: message, context: context)
        }

        func getPublicKey(keyId: String) async throws -> CustodyPublicKey {
            try await inner.getPublicKey(keyId: keyId)
        }

        func destroyKey(keyId: String) async throws {
            try await inner.destroyKey(keyId: keyId)
        }

        func generateKeypair(keyType: CustodyKeyType, role: CustodyKeyRole) async throws -> String {
            try await inner.generateKeypair(keyType: keyType, role: role)
        }

        func decapsulate(keyId: String, enc: Data) async throws -> Data {
            count.withLock { $0 += 1 }
            return try await inner.decapsulate(keyId: keyId, enc: enc)
        }

        func derivePseudonym(keyId: String, contextId: Data) async throws -> Data {
            try await inner.derivePseudonym(keyId: keyId, contextId: contextId)
        }

        func deriveRotatablePseudonym(keyId: String, contextId: Data, pseudonymEpoch: UInt64) async throws -> Data {
            try await inner.deriveRotatablePseudonym(keyId: keyId, contextId: contextId, pseudonymEpoch: pseudonymEpoch)
        }

        func custodyType(keyId: String) -> String {
            inner.custodyType(keyId: keyId)
        }
    }

#endif // os(iOS) || os(macOS)
