// Key custody conformance tests for the AppleKeyCustody adapter.
//
// These tests validate the `KeyCustodyProvider` contract using the real
// Apple Keychain backend. Each test creates keys with unique handles
// and cleans up after itself to prevent Keychain pollution.
//
// The pseudonym derivation known-answer test verifies cross-platform
// determinism with the canonical Rust reference implementation
// (`derive_pseudonym` in `scp-crypto/src/pseudonym.rs`), asserting
// the literal spec §25.19 vectors for both the static (v1) and rotatable (v2)
// derivations.
//
// ## Pseudonym derivation (spec §9.10.4.A, §9.10.4.1)
//
// The HMAC key is a private-derived `pseudonym_secret`, NEVER the public key
// (public-key keying would be a membership-enumeration oracle). For software
// custody, `pseudonym_secret = HKDF-SHA256(ed25519_private_seed,
// salt="scp-pseudonym-secret-v1")` until the identity key moves to P-256
// (SCP-315), which is cross-platform
// deterministic; for
// hardware custody (Secure Enclave) it is a device-local secret and the
// pseudonym is device-local by design. The earlier ADR-027 amendment proposing
// public-key keying was rejected.
//
// v1 (static):   seed = HMAC-SHA256(pseudonym_secret, contextId || "scp-pseudonym")
// v2 (rotatable): seed = HMAC-SHA256(pseudonym_secret,
//                          contextId || BE64(epoch) || "scp-pseudonym-v2")
// d = HKDF-Expand-SHA256(seed, "SCP-PSEUDONYM-P256-V1", 48) mod (n - 1) + 1;
// the pseudonym is the 33-byte compressed P-256 point d * G. The custody
// stores no pseudonym key: it returns the point, computed by the shared Rust
// helper, and nothing else.
//
// See spec §9.10.4.A, §9.10.4.1, §25.19, ADR-025 (Apple Platform Adapter), and
// ADR-006 (KeyCustody trait).

#if os(iOS) || os(macOS)

    import CommonCrypto
    import CryptoKit
    import Foundation
    @testable import SCP
    import Testing

    // MARK: - Hex helper

    /// Decodes an even-length lowercase hex string into raw bytes.
    ///
    /// Used to load the literal §25.19 known-answer vectors without any
    /// self-derivation, so a regression in the derivation cannot mask itself.
    private func hexToData(_ hex: String) throws -> Data {
        guard hex.count % 2 == 0 else {
            throw PlatformError.custodyError("hex string must have even length")
        }
        var data = Data(capacity: hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index ..< next], radix: 16) else {
                throw PlatformError.custodyError("invalid hex byte in '\(hex)'")
            }
            data.append(byte)
            index = next
        }
        return data
    }

    /// Records an issue unless `error` is `.keyNotFound`, the case a missing
    /// or destroyed key must report.
    private func expectKeyNotFound(_ error: PlatformError?) {
        guard case .keyNotFound = error else {
            Issue.record("expected keyNotFound, got \(String(describing: error))")
            return
        }
    }

    private func expectWrongKeyType(_ error: PlatformError?) {
        guard case .wrongKeyType = error else {
            Issue.record("expected wrongKeyType, got \(String(describing: error))")
            return
        }
    }

    // MARK: - AppleKeyCustody Tests

    final class AppleKeyCustodyTests: Sendable {
        private let keyIds = KeyIdRecorder()
        private let custody: AppleKeyCustody

        init() {
            custody = keyIds.custody()
        }

        deinit {
            keyIds.purge()
        }

        // MARK: - generateKeypair

        @Test("generateKeypair returns non-empty handle for Ed25519")
        func generateEd25519Keypair() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            #expect(!handle.isEmpty, "handle should be a non-empty UUID string")
            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("generateKeypair rejects unknown key type")
        func generateUnknownKeyType() async {
            await #expect(throws: PlatformError.self) {
                _ = try await custody.generateKeypair(keyType: "rsa-4096")
            }
        }

        // MARK: - sign

        @Test("sign with Ed25519 key produces 64-byte signature")
        func signEd25519() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let data = Data("hello world".utf8)
            let signature = try await custody.sign(handle, data: data)
            #expect(signature.count == 64, "Ed25519 signature must be 64 bytes")
            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("sign with an HPKE P-256 key throws wrongKeyType")
        func signHpkeP256Fails() async throws {
            let handle = try await custody.generateKeypair(keyType: "hpke-p256")
            expectWrongKeyType(await #expect(throws: PlatformError.self) {
                _ = try await custody.sign(handle, data: Data("test".utf8))
            })
            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("sign with destroyed key throws keyNotFound")
        func signDestroyedKey() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            try await custody.destroyKey(handle)
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.sign(handle, data: Data("test".utf8))
            })
        }

        @Test("Ed25519 signature verifies with CryptoKit")
        func signatureVerifies() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let message = Data("important message".utf8)

            let signature = try await custody.sign(handle, data: message)
            let publicKeyBytes = try await custody.publicKey(handle)

            // Verify using CryptoKit
            let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: publicKeyBytes)
            let isValid = publicKey.isValidSignature(signature, for: message)
            #expect(isValid, "signature must verify against the public key")

            // Cleanup
            try await custody.destroyKey(handle)
        }

        // MARK: - publicKey

        @Test("publicKey returns 32 bytes for Ed25519")
        func publicKeyEd25519() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let pubKey = try await custody.publicKey(handle)
            #expect(pubKey.count == 32, "Ed25519 public key must be 32 bytes")
            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("publicKey with destroyed handle throws keyNotFound")
        func publicKeyDestroyedHandle() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            try await custody.destroyKey(handle)
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.publicKey(handle)
            })
        }

        @Test("publicKey reads from metadata cache without accessing key material")
        func publicKeyFromMetadataCache() async throws {
            // Generate a key -- the public key should be cached in metadata.
            let handle = try await custody.generateKeypair(keyType: "ed25519")

            // Read the public key via the API.
            let pubKey = try await custody.publicKey(handle)
            #expect(pubKey.count == 32)

            // Verify the cached public key matches a fresh derivation from
            // the private key bytes (read directly from Keychain).
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccount as String: "scp.key.\(handle)",
                kSecReturnData as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne
            ]
            var result: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            #expect(status == errSecSuccess)
            if let privData = result as? Data {
                let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: privData)
                #expect(
                    pubKey == signingKey.publicKey.rawRepresentation,
                    "cached public key must match derived public key"
                )
            }

            // Cleanup
            try await custody.destroyKey(handle)
        }

        // MARK: - destroyKey

        @Test("destroyKey returns attestation with softwareOnly method")
        func destroyKeyAttestation() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let attestation = try await custody.destroyKey(handle)
            #expect(attestation.method == .softwareOnly)
            #expect(attestation.confirmed == true)
        }

        @Test("destroyKey makes subsequent operations fail")
        func destroyKeyMakesOperationsFail() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            try await custody.destroyKey(handle)

            // All operations should now fail with keyNotFound.
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.sign(handle, data: Data("test".utf8))
            })
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.publicKey(handle)
            })
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.destroyKey(handle)
            })
        }

        // MARK: - dhAgree

        @Test("dhAgree with HPKE P-256 keys produces matching shared secrets")
        func dhAgreeProducesMatchingSecrets() async throws {
            let aliceHandle = try await custody.generateKeypair(keyType: "hpke-p256")
            let bobHandle = try await custody.generateKeypair(keyType: "hpke-p256")

            let alicePub = try await custody.publicKey(aliceHandle)
            let bobPub = try await custody.publicKey(bobHandle)

            let secretAB = try await custody.dhAgree(aliceHandle, peerPublic: bobPub)
            let secretBA = try await custody.dhAgree(bobHandle, peerPublic: alicePub)

            #expect(secretAB.count == 32, "shared secret must be 32 bytes")
            #expect(secretAB == secretBA, "both sides must compute the same shared secret")

            // Cleanup
            try await custody.destroyKey(aliceHandle)
            try await custody.destroyKey(bobHandle)
        }

        @Test("dhAgree with Ed25519 key throws wrongKeyType")
        func dhAgreeEd25519Fails() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let peer = Data(repeating: 0, count: 32)
            await #expect {
                _ = try await custody.dhAgree(handle, peerPublic: peer)
            } throws: { error in
                if case PlatformError.wrongKeyType = error {
                    return true
                }
                return false
            }
            // Cleanup
            try await custody.destroyKey(handle)
        }

        // MARK: - decapsulate

        /// An MLKEM1024-P384 key the adapter generates holds its seed in the
        /// Keychain and decapsulates through the shared Rust helper to the
        /// secret the bridge's independent encapsulation oracle produced,
        /// both directly and through the bridge's callback custody. Fails if
        /// the adapter stores, reports or uses the key under another type.
        @Test("an MLKEM1024-P384 key decapsulates an encapsulation to its public key, directly and through the bridge")
        func mlkem1024p384DecapsulatesTheOraclesEncapsulation() async throws {
            let handle = try await custody.generateKeypair(keyType: "hpke-mlkem1024-p384")
            let publicKey = try await custody.publicKey(handle)
            #expect(publicKey.count == 1665)
            let sealed = try testingMlkem1024p384Encapsulate(hostPublic: publicKey)
            let shared = try await custody.decapsulate(handle, enc: sealed.enc)
            #expect(shared == sealed.sharedSecret)

            let bridge = TestingCallbackCustody(provider: custody)
            let bridged = try await bridge.generateKeypair(keyType: .hpkeMlKem1024P384)
            let bridgedPublic = try await bridge.publicKey(keyId: bridged)
            let bridgedSealed = try testingMlkem1024p384Encapsulate(hostPublic: bridgedPublic)
            #expect(try await bridge.decapsulate(keyId: bridged, enc: bridgedSealed.enc) == bridgedSealed.sharedSecret)

            try await bridge.destroyKey(keyId: bridged)
            try await custody.destroyKey(handle)
            expectKeyNotFound(await #expect(throws: PlatformError.self) {
                _ = try await custody.decapsulate(handle, enc: sealed.enc)
            })
        }

        @Test("decapsulate refuses a signing key and an HPKE P-256 key with wrongKeyType")
        func decapsulateRefusesOtherKeyTypes() async throws {
            // A well-formed enc, so the refusal is the key type's and not the enc check's.
            let kem = try await custody.generateKeypair(keyType: "hpke-mlkem1024-p384")
            let enc = try testingMlkem1024p384Encapsulate(hostPublic: await custody.publicKey(kem)).enc
            try await custody.destroyKey(kem)
            for keyType in ["ed25519", "hpke-p256"] {
                let handle = try await custody.generateKeypair(keyType: keyType)
                await #expect {
                    _ = try await custody.decapsulate(handle, enc: enc)
                } throws: { error in
                    if case PlatformError.wrongKeyType = error {
                        return true
                    }
                    return false
                }
                try await custody.destroyKey(handle)
            }
        }

        @Test("decapsulate refuses a malformed enc with SCP-CRYPTO-4076, before it reads any key")
        func decapsulateRefusesMalformedEnc() async throws {
            let handle = try await custody.generateKeypair(keyType: "hpke-mlkem1024-p384")
            let hostPublic = try await custody.publicKey(handle)
            let enc = try testingMlkem1024p384Encapsulate(hostPublic: hostPublic).enc
            var offCurve = enc
            offCurve[offCurve.count - 1] ^= 1
            var untagged = enc
            untagged[1568] = 0x02
            try await custody.destroyKey(handle)
            // The key is gone, so an enc checked after the key lookup would be
            // keyNotFound; each is the enc's own code instead. The off-curve
            // enc passes the SDK's check and reaches the helper, which needs
            // a live key, so it runs below.
            for bad in [Data(count: 0), Data(enc.prefix(1664)), enc + Data([0]), untagged] {
                await #expect {
                    _ = try await custody.decapsulate(handle, enc: bad)
                } throws: { error in
                    if case let ScpError.Crypto(_, code) = error {
                        return code == "SCP-CRYPTO-4076"
                    }
                    return false
                }
            }
            let live = try await custody.generateKeypair(keyType: "hpke-mlkem1024-p384")
            await #expect {
                _ = try await custody.decapsulate(live, enc: offCurve)
            } throws: { error in
                if case let ScpError.Crypto(_, code) = error {
                    return code == "SCP-CRYPTO-4076"
                }
                return false
            }
            try await custody.destroyKey(live)
        }

        // MARK: - derivePseudonym

        @Test("derivePseudonym is deterministic for same inputs")
        func derivePseudonymDeterministic() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let contextId = Data("test-context".utf8)

            let first = try await custody.derivePseudonym(handle, contextId: contextId)
            let second = try await custody.derivePseudonym(handle, contextId: contextId)

            #expect(first.count == 33)
            #expect(first == second, "same identity key + same context_id = same pseudonym")

            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("derivePseudonym produces different keys for different contexts")
        func derivePseudonymDifferentContexts() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")

            let pseudoA = try await custody.derivePseudonym(handle, contextId: Data("context-a".utf8))
            let pseudoB = try await custody.derivePseudonym(handle, contextId: Data("context-b".utf8))

            #expect(pseudoA != pseudoB, "different contexts must produce different pseudonyms")

            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("derivePseudonym with an HPKE P-256 key throws wrongKeyType")
        func derivePseudonymHpkeP256Fails() async throws {
            let handle = try await custody.generateKeypair(keyType: "hpke-p256")
            expectWrongKeyType(await #expect(throws: PlatformError.self) {
                _ = try await custody.derivePseudonym(handle, contextId: Data("ctx".utf8))
            })
            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("destroying an identity makes its pseudonyms underivable while a bystander still derives")
        func destroyIdentityMakesPseudonymsUnderivable() async throws {
            let identity = try await custody.generateKeypair(keyType: "ed25519")
            let bystander = try await custody.generateKeypair(keyType: "ed25519")
            let contextId = Data("context-a".utf8)
            let bystanderV1 = try await custody.derivePseudonym(bystander, contextId: contextId)
            let bystanderV2 = try await custody.deriveRotatablePseudonym(
                bystander, contextId: contextId, pseudonymEpoch: 3
            )
            _ = try await custody.derivePseudonym(identity, contextId: contextId)

            let attestation = try await custody.destroyKey(identity)
            #expect(attestation.confirmed)

            let v1Error = await #expect(throws: PlatformError.self) {
                _ = try await custody.derivePseudonym(identity, contextId: contextId)
            }
            let v2Error = await #expect(throws: PlatformError.self) {
                _ = try await custody.deriveRotatablePseudonym(
                    identity, contextId: contextId, pseudonymEpoch: 3
                )
            }
            for error in [v1Error, v2Error] {
                guard case .keyNotFound = error else {
                    Issue.record("expected keyNotFound, got \(String(describing: error))")
                    continue
                }
            }
            #expect(try await custody.derivePseudonym(bystander, contextId: contextId) == bystanderV1)
            #expect(
                try await custody.deriveRotatablePseudonym(
                    bystander, contextId: contextId, pseudonymEpoch: 3
                ) == bystanderV2
            )

            try await custody.destroyKey(bystander)
        }

        // MARK: - custodyType

        @Test("custodyType returns 'software' for all keys")
        func custodyTypeReturnsSoftware() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            #expect(
                custody.custodyType(handle) == "software",
                "Keychain-backed keys report CustodyType::Software"
            )
            // Cleanup
            try await custody.destroyKey(handle)
        }

        // MARK: - Unique handles

        @Test("each generateKeypair call returns a unique handle")
        func uniqueHandles() async throws {
            let handle1 = try await custody.generateKeypair(keyType: "ed25519")
            let handle2 = try await custody.generateKeypair(keyType: "hpke-p256")
            let handle3 = try await custody.generateKeypair(keyType: "ed25519")

            #expect(handle1 != handle2)
            #expect(handle2 != handle3)
            #expect(handle1 != handle3)

            // Cleanup
            try await custody.destroyKey(handle1)
            try await custody.destroyKey(handle2)
            try await custody.destroyKey(handle3)
        }
    }

    // MARK: - Store Tests

    /// How a key's Keychain item is stored over an existing one.
    final class AppleKeyCustodyStoreTests: Sendable {
        private let keyIds = KeyIdRecorder()
        private let custody: AppleKeyCustody

        init() {
            custody = keyIds.custody()
        }

        deinit {
            keyIds.purge()
        }

        /// The `kSecAttrComment` of the generic-password item for `account`.
        private func keychainComment(_ account: String) -> String? {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccount as String: account,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne
            ]
            var result: AnyObject?
            guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
                  let attrs = result as? [String: Any]
            else { return nil }
            return attrs[kSecAttrComment as String] as? String
        }

        /// Sets `attributes` on the generic-password item for `account`.
        private func updateKeychainItem(_ account: String, _ attributes: [String: Any]) -> OSStatus {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccount as String: account
            ]
            return SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        }

        @Test("storing a key over an existing item replaces it")
        func storeReplacesTheExistingItem() async throws {
            let handle = keyIds.next()
            let account = "scp.key.\(handle)"
            let first = Data(repeating: 0x11, count: 32)
            let second = Data(repeating: 0x22, count: 32)
            try custody.storePrivateKeyBytes(first, for: handle, keyType: .ed25519, role: .identity, publicKeyBytes: first)
            // A kept item would still carry this mark.
            #expect(updateKeychainItem(account, [kSecAttrComment as String: "kept"]) == errSecSuccess)

            try custody.storePrivateKeyBytes(second, for: handle, keyType: .ed25519, role: .identity, publicKeyBytes: second)
            #expect(keychainComment(account) == nil)
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccount as String: account,
                kSecReturnData as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne
            ]
            var result: AnyObject?
            #expect(SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess)
            #expect(result as? Data == second)

            try await custody.destroyKey(handle)
        }
    }

    // MARK: - Rotatable Pseudonym Tests

    /// Tests for the v2 (rotatable, epoch-bound) pseudonym derivation and the
    /// cross-platform §25.19 known-answer vectors covering both v1 and v2.
    final class AppleKeyCustodyRotatablePseudonymTests: Sendable {
        private let keyIds = KeyIdRecorder()
        private let custody: AppleKeyCustody

        init() {
            custody = keyIds.custody()
        }

        deinit {
            keyIds.purge()
        }

        @Test("deriveRotatablePseudonym is deterministic for same inputs")
        func deriveRotatablePseudonymDeterministic() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let contextId = Data("test-context".utf8)

            let first = try await custody.deriveRotatablePseudonym(
                handle, contextId: contextId, pseudonymEpoch: 1
            )
            let second = try await custody.deriveRotatablePseudonym(
                handle, contextId: contextId, pseudonymEpoch: 1
            )

            #expect(first == second, "same identity key + same context_id + same epoch = same pseudonym")

            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("deriveRotatablePseudonym produces different keys for different epochs")
        func deriveRotatablePseudonymDifferentEpochs() async throws {
            let handle = try await custody.generateKeypair(keyType: "ed25519")
            let contextId = Data("rotating-context".utf8)

            let epoch1 = try await custody.deriveRotatablePseudonym(
                handle, contextId: contextId, pseudonymEpoch: 1
            )
            let epoch2 = try await custody.deriveRotatablePseudonym(
                handle, contextId: contextId, pseudonymEpoch: 2
            )

            #expect(epoch1 != epoch2, "different epochs must produce different pseudonyms")

            // Cleanup
            try await custody.destroyKey(handle)
        }

        @Test("deriveRotatablePseudonym with an HPKE P-256 key throws wrongKeyType")
        func deriveRotatablePseudonymHpkeP256Fails() async throws {
            let handle = try await custody.generateKeypair(keyType: "hpke-p256")
            expectWrongKeyType(await #expect(throws: PlatformError.self) {
                _ = try await custody.deriveRotatablePseudonym(
                    handle, contextId: Data("ctx".utf8), pseudonymEpoch: 1
                )
            })
            // Cleanup
            try await custody.destroyKey(handle)
        }

        /// One §25.19 pseudonym vector: identity scalar (the ikm) and the v1 and
        /// v2 (epoch 1) points over "context-alpha".
        struct PseudonymVector {
            let scalar: String
            let staticPoint: String
            let rotatedPoint: String
        }

        /// §25.19 vectors 30 and 31, every hex value copied verbatim from the
        /// spec. The seed-to-scalar step under the §25.2 label
        /// "SCP-TEST-VECTOR-KEY-V1" is pinned by `spec_25_19_vectors_30_31` in
        /// `crates/scp-crypto/src/pseudonym.rs`, so this test installs the
        /// scalar directly.
        static let pseudonymVectors: [PseudonymVector] = [
            PseudonymVector(
                scalar: "32c69e4a096fadd1a8d0a21e0a97f124d5c4c8c5b15b96027beadb91c2f3ec64",
                staticPoint: "0367e9d3809d6f9bc6854132aff27c2a399463bb516db76f844d79a7b0453c8f72",
                rotatedPoint: "0276c50b92dacbe6ae1a3761d007b7fe75016a4c076f214694c95d13162ff24479"
            ),
            PseudonymVector(
                scalar: "65d56a863d03d31ea15ade82f677058d5bbe53afedc6ff7d2b8846aa25a1bc2b",
                staticPoint: "0239f7c3213f3567183fd2fcf7aec6c884bc70e0e694c42053284a4b5ebef4fe2d",
                rotatedPoint: "037967cfe8d3111cdd72288ea3f444c15b710300323162fec63ca9036af73754e3"
            )
        ]

        /// Cross-platform known-answer test (KAT) for pseudonym derivation.
        ///
        /// Asserts the Swift `AppleKeyCustody` pseudonym derivations reproduce
        /// the canonical spec §25.19 vectors byte-for-byte, proving the Swift
        /// adapter is wire-compatible with the Rust `derive_pseudonym`
        /// reference (`scp-crypto/src/pseudonym.rs`) across all SDKs.
        ///
        /// Both vectors use `context_id = "context-alpha"` (ASCII). For each
        /// identity scalar the test asserts:
        /// - v1 (`derivePseudonym`) public key equals the literal §25.19 hex.
        /// - v2 epoch 1 (`deriveRotatablePseudonym`) public key equals the
        ///   literal §25.19 hex.
        /// - v1 ≠ v2 (domain separation between `"scp-pseudonym"` and
        ///   `"scp-pseudonym-v2"`).
        @Test("pseudonym derivation matches §25.19 known-answer vectors")
        func pseudonymKnownAnswerVectors() async throws {
            let contextId = Data("context-alpha".utf8)

            for vector in Self.pseudonymVectors {
                let ikm = try hexToData(vector.scalar)
                let v1Expected = try hexToData(vector.staticPoint)
                let v2Expected = try hexToData(vector.rotatedPoint)

                // Store the ikm as the Ed25519 identity seed the derivation reads.
                let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: ikm)
                let handle = keyIds.next()
                try custody.storePrivateKeyBytes(
                    ikm, for: handle, keyType: .ed25519, role: .identity,
                    publicKeyBytes: signingKey.publicKey.rawRepresentation
                )

                // v1 (static) pseudonym.
                let staticPseudonym = try await custody.derivePseudonym(handle, contextId: contextId)
                #expect(
                    staticPseudonym == v1Expected,
                    "v1 pseudonym must match the §25.19 KAT vector"
                )

                // v2 (rotatable) pseudonym at epoch 1.
                let rotatablePseudonym = try await custody.deriveRotatablePseudonym(
                    handle, contextId: contextId, pseudonymEpoch: 1
                )
                #expect(
                    rotatablePseudonym == v2Expected,
                    "v2 (epoch=1) pseudonym must match the §25.19 KAT vector"
                )

                // Domain separation: v1 and v2 must differ.
                #expect(
                    staticPseudonym != rotatablePseudonym,
                    "v1 and v2 derivations must differ (domain separation)"
                )

                // Cleanup
                try await custody.destroyKey(handle)
            }
        }
    }

    // MARK: - BiometricPolicy Tests

    final class AppleKeyCustodyBiometricPolicyTests: Sendable {
        private let keyIds = KeyIdRecorder()

        deinit {
            keyIds.purge()
        }

        // MARK: - Default behavior preserved

        @Test("BiometricPolicy.none preserves existing behavior")
        func biometricNoneMatchesCurrentBehavior() async throws {
            let custodyDefault = AppleKeyCustody(accessGroup: nil)
            let custodyExplicit = AppleKeyCustody(accessGroup: nil, biometricPolicy: .none)

            // Both should generate keys identically.
            let handle1 = try await custodyDefault.generateKeypair(keyType: "ed25519")
            defer { KeyIdRecorder.purge([handle1]) }
            let handle2 = try await custodyExplicit.generateKeypair(keyType: "ed25519")
            defer { KeyIdRecorder.purge([handle2]) }

            // Both should sign successfully.
            let data = Data("test".utf8)
            let sig1 = try await custodyDefault.sign(handle1, data: data)
            let sig2 = try await custodyExplicit.sign(handle2, data: data)

            #expect(sig1.count == 64)
            #expect(sig2.count == 64)

            // Cleanup
            try await custodyDefault.destroyKey(handle1)
            try await custodyExplicit.destroyKey(handle2)
        }

        // MARK: - custodyType reflects biometric policy

        @Test("custodyType returns 'software' for BiometricPolicy.none")
        func custodyTypeNone() async throws {
            let custodyNone = keyIds.custody(policy: .none)
            let handle = try await custodyNone.generateKeypair(keyType: "ed25519")
            #expect(custodyNone.custodyType(handle) == "software")
            try await custodyNone.destroyKey(handle)
        }

        @Test("custodyType returns 'in_memory', the weakest custody, for an id the Keychain does not hold, under either policy")
        func custodyTypeUnknownId() {
            let unknown = String(UInt64.random(in: .min ... .max))
            #expect(AppleKeyCustody(accessGroup: nil, biometricPolicy: .none).custodyType(unknown) == "in_memory")
            #expect(AppleKeyCustody(accessGroup: nil, biometricPolicy: .required).custodyType(unknown) == "in_memory")
        }

        // MARK: - BiometricPolicy.required creates biometric-gated keys

        /// Whether the Keychain supports biometric-protected items in this
        /// environment. CLI test runners and CI lack the entitlement
        /// (`errSecMissingEntitlement` / `-34018`).
        private static var biometricKeychainAvailable: Bool = {
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                .biometryCurrentSet, nil
            ) else { return false }
            let tag = "scp.test.biometric-probe"
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccount as String: tag,
                kSecValueData as String: Data([0x42]),
                kSecAttrAccessControl as String: access
            ]
            let status = SecItemAdd(query as CFDictionary, nil)
            if status == errSecSuccess {
                SecItemDelete(
                    [kSecClass as String: kSecClassGenericPassword,
                     kSecAttrAccount as String: tag] as CFDictionary
                )
                return true
            }
            // -34018 = errSecMissingEntitlement
            return status != -34018
        }()

        /// Verifies that a key stored with `.required` biometric policy uses
        /// `SecAccessControl` with `.biometryCurrentSet`.
        ///
        /// Note: On simulator without enrolled biometrics, the key creation
        /// succeeds but biometric-gated access will fall back to passcode.
        /// Full biometric prompt testing requires a device with enrolled
        /// biometrics -- see ADR-025 Biometric gating for manual testing steps.
        @Test(
            "BiometricPolicy.required stores key with biometric access control",
            .enabled(if: biometricKeychainAvailable, "Requires Keychain biometric entitlements")
        )
        func biometricRequiredStoresWithAccessControl() async throws {
            let custodyBio = keyIds.custody(policy: .required)
            let handle = try await custodyBio.generateKeypair(keyType: "ed25519")

            // Verify the key exists and has an access control attribute by
            // querying the Keychain for attributes.
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrAccount as String: "scp.key.\(handle)",
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitOne
            ]
            var result: AnyObject?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            #expect(status == errSecSuccess, "key should exist in Keychain")

            if let attrs = result as? [String: Any] {
                // When SecAccessControl is set, kSecAttrAccessControl is present
                // in the returned attributes and kSecAttrAccessible is NOT set
                // (they are mutually exclusive in the Keychain).
                let hasAccessControl = attrs[kSecAttrAccessControl as String] != nil
                #expect(
                    hasAccessControl,
                    "biometric key must have kSecAttrAccessControl set"
                )
            }

            #expect(custodyBio.custodyType(handle) == "software_biometric")

            // Cleanup
            try await custodyBio.destroyKey(handle)
        }

        // MARK: - BiometricPolicy enum equality

        @Test("BiometricPolicy raw values")
        func biometricPolicyRawValues() {
            #expect(BiometricPolicy.none.rawValue == "none")
            #expect(BiometricPolicy.required.rawValue == "required")
            #expect(BiometricPolicy.none != BiometricPolicy.required)
        }

        // MARK: - biometricPolicy property is accessible

        @Test("biometricPolicy is stored and accessible")
        func biometricPolicyStored() {
            let custodyNone = AppleKeyCustody(accessGroup: nil, biometricPolicy: .none)
            let custodyReq = AppleKeyCustody(accessGroup: nil, biometricPolicy: .required)
            #expect(custodyNone.biometricPolicy == .none)
            #expect(custodyReq.biometricPolicy == .required)
        }
    }

    // MARK: - UniFFI KeyCustodyProvider conformance

    /// Calls every member of the UniFFI `KeyCustodyProvider` protocol through a
    /// value typed `any KeyCustodyProvider`, so each test exercises exactly the
    /// surface the bridge calls (`crates/scp-ffi/uniffi/src/lib.rs`).
    final class AppleKeyCustodyProviderConformanceTests: Sendable {
        private let keyIds = KeyIdRecorder()
        private let adapter: AppleKeyCustody

        init() {
            adapter = keyIds.custody()
        }

        deinit {
            keyIds.purge()
        }

        private var provider: any KeyCustodyProvider {
            adapter
        }

        /// Runs `body` and returns the code of the `ScpError.Crypto` it threw,
        /// or a description of whatever else happened.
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

        /// Stores `seed` as an identity Ed25519 key under a fresh decimal id.
        private func storeIdentitySeed(_ seed: Data) throws -> String {
            let handle = keyIds.next()
            let signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
            try adapter.storePrivateKeyBytes(
                seed, for: handle, keyType: .ed25519, role: .identity,
                publicKeyBytes: signingKey.publicKey.rawRepresentation
            )
            return handle
        }

        @Test("generateKeypair returns a canonical decimal UInt64 id")
        func generatedIdIsCanonicalDecimal() async throws {
            let keyId = try await provider.generateKeypair(keyType: .ed25519, role: .identity)
            let parsed = try #require(UInt64(keyId))
            #expect(String(parsed) == keyId, "id must be the canonical decimal form")
            try await provider.destroyKey(keyId: keyId)
        }

        @Test("an identity Ed25519 key reports its type, role and 32-byte public key, and signs")
        func identityKeyRoundTrip() async throws {
            let keyId = try await provider.generateKeypair(keyType: .ed25519, role: .identity)
            let reported = try await provider.getPublicKey(keyId: keyId)
            #expect(reported.keyType == .ed25519)
            #expect(reported.role == .identity)
            #expect(reported.publicKey.count == 32)

            let message = Data("conformance".utf8)
            let signature = try await provider.sign(keyId: keyId, message: message)
            let verifier = try Curve25519.Signing.PublicKey(rawRepresentation: reported.publicKey)
            #expect(verifier.isValidSignature(signature, for: message))

            #expect(provider.custodyType(keyId: keyId) == "software")
            try await provider.destroyKey(keyId: keyId)
        }

        @Test("an operational HPKE P-256 key reports its role and agrees with a CryptoKit peer")
        func operationalHpkeP256Agreement() async throws {
            let keyId = try await provider.generateKeypair(keyType: .hpkeP256, role: .operational)
            let reported = try await provider.getPublicKey(keyId: keyId)
            #expect(reported.keyType == .hpkeP256)
            #expect(reported.role == .operational)

            let peer = P256.KeyAgreement.PrivateKey()
            let shared = try await provider.dhAgree(keyId: keyId, peerPublic: peer.publicKey.x963Representation)
            let expected = try peer.sharedSecretFromKeyAgreement(
                with: P256.KeyAgreement.PublicKey(x963Representation: reported.publicKey)
            ).withUnsafeBytes { Data($0) }
            #expect(shared == expected)
            try await provider.destroyKey(keyId: keyId)
        }

        /// `dhAgree` refuses an Ed25519 key id: an Ed25519 key never agrees,
        /// so the bridge reports the custody failure code.
        @Test("dhAgree on an Ed25519 key id is refused")
        func ed25519AgreementIsRefused() async throws {
            let seed = try hexToData("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            let peerPublic = try hexToData("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
            let keyId = try storeIdentitySeed(seed)

            let code = await cryptoCode {
                _ = try await provider.dhAgree(keyId: keyId, peerPublic: peerPublic)
            }
            #expect(code == "SCP-CRYPTO-4060")
            try await provider.destroyKey(keyId: keyId)
        }

        @Test("both pseudonym members return the 33-byte §25.19 point unchanged")
        func pseudonymOutputIsTheCompressedPoint() async throws {
            let contextId = Data("context-alpha".utf8)
            for vector in AppleKeyCustodyRotatablePseudonymTests.pseudonymVectors {
                let keyId = try storeIdentitySeed(hexToData(vector.scalar))
                let staticPoint = try await provider.derivePseudonym(keyId: keyId, contextId: contextId)
                let rotatedPoint = try await provider.deriveRotatablePseudonym(
                    keyId: keyId, contextId: contextId, pseudonymEpoch: 1
                )
                #expect(staticPoint.count == 33)
                #expect(try staticPoint == hexToData(vector.staticPoint))
                #expect(rotatedPoint.count == 33)
                #expect(try rotatedPoint == hexToData(vector.rotatedPoint))
                try await provider.destroyKey(keyId: keyId)
            }
        }

        @Test("every keyed member reports an unknown id as SCP-CRYPTO-4006")
        func unknownIdIsKeyNotFound() async {
            let unknown = String(UInt64.random(in: .min ... .max))
            let peer = P256.KeyAgreement.PrivateKey().publicKey.x963Representation
            let context = Data("ctx".utf8)
            let notFound = "SCP-CRYPTO-4006"
            #expect(await cryptoCode { _ = try await provider.sign(keyId: unknown, message: context) } == notFound)
            #expect(await cryptoCode { _ = try await provider.getPublicKey(keyId: unknown) } == notFound)
            #expect(await cryptoCode { try await provider.destroyKey(keyId: unknown) } == notFound)
            #expect(await cryptoCode { _ = try await provider.dhAgree(keyId: unknown, peerPublic: peer) } == notFound)
            #expect(await cryptoCode { _ = try await provider.derivePseudonym(keyId: unknown, contextId: context) } == notFound)
            #expect(await cryptoCode {
                _ = try await provider.deriveRotatablePseudonym(keyId: unknown, contextId: context, pseudonymEpoch: 1)
            } == notFound)
            #expect(provider.custodyType(keyId: unknown) == "in_memory")
        }

        @Test("a destroyed key is not found afterwards")
        func destroyedKeyIsKeyNotFound() async throws {
            let keyId = try await provider.generateKeypair(keyType: .ed25519, role: .identity)
            try await provider.destroyKey(keyId: keyId)
            let code = await cryptoCode {
                _ = try await provider.derivePseudonym(keyId: keyId, contextId: Data("ctx".utf8))
            }
            #expect(code == "SCP-CRYPTO-4006")
            #expect(provider.custodyType(keyId: keyId) == "in_memory")
        }

        @Test("a wrong-type operation is the custody error SCP-CRYPTO-4060")
        func wrongTypeIsCustodyError() async throws {
            let keyId = try await provider.generateKeypair(keyType: .hpkeP256, role: .operational)
            let code = await cryptoCode { _ = try await provider.sign(keyId: keyId, message: Data("m".utf8)) }
            #expect(code == "SCP-CRYPTO-4060")
            try await provider.destroyKey(keyId: keyId)
        }

        /// The adapter itself is the provider: `identityCreateWithCustody`
        /// mints the identity key through it, and the key it reports is the
        /// one the Keychain holds in the identity role.
        @Test("identityCreateWithCustody takes the adapter as its provider")
        func identityCreateWithCustodyTakesTheAdapter() async throws {
            let dir = try persistentTestDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let scp = try persistentTestScp(at: dir)
            let identity = try await scp.identityCreateWithCustody(provider: adapter)
            #expect(identity.custodyType() == "os_keystore")
            let verifyingKey = try hexToData(#require(identity.verifyingKey()))
            let matches = try adapter.keyIds(cachingPublicKey: verifyingKey)
            #expect(matches.count == 1, "exactly one Keychain item holds the identity key")
            for keyId in matches {
                let reported = try await provider.getPublicKey(keyId: keyId)
                #expect(reported.keyType == .ed25519)
                #expect(reported.role == .identity)
                #expect(reported.publicKey == verifyingKey)
                try await provider.destroyKey(keyId: keyId)
            }
            try await scp.shutdown(timeoutMillis: 1000)
        }

        /// Spec section 17.3: an identity created with the adapter loads on a
        /// new instance over the same storage with the adapter, and a
        /// single-admin proposal signs with the identity key the earlier
        /// instance minted. A plain load is refused with `SCP-IDENT-1003`,
        /// and a second load while the first is live with `SCP-IDENT-1008`.
        @Test("identityLoadWithCustody reloads the identity on a new instance with the adapter")
        func identityLoadWithCustodyReloadsTheIdentity() async throws {
            let dir = try persistentTestDirectory()
            defer { try? FileManager.default.removeItem(at: dir) }
            let first = try persistentTestScp(at: dir)
            let did = try await first.identityCreateWithCustody(provider: adapter).did()
            try await first.shutdown(timeoutMillis: 1000)

            let second = try persistentTestScp(at: dir)
            #expect(await scpErrorCode { _ = try await second.identityLoad(did: did) } == "SCP-IDENT-1003")
            let loaded = try await second.identityLoadWithCustody(did: did, provider: adapter)
            #expect(loaded.did() == did)
            #expect(loaded.custodyType() == "os_keystore")
            let context = try await second.contextCreate(identity: loaded, params: ContextParams(
                mode: .encrypted,
                ceiling: ["messages:read", "governance:propose", "member:ban"],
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
            ))
            let response = try await second.governancePropose(
                handle: context,
                proposerDid: did,
                actionJson: #"{"SuspendCapability":{"did":"\#(did)","capabilities":["MessagesWrite"]}}"#
            )
            #expect(response.contains(#""status":"Approved""#), "\(response)")
            #expect(
                await scpErrorCode { _ = try await second.identityLoadWithCustody(did: did, provider: adapter) }
                    == "SCP-IDENT-1008"
            )
            try await second.shutdown(timeoutMillis: 1000)
        }

        /// Spec section 17.3: callback custody is refused on storage that
        /// does not persist, on create and on load, with `SCP-STORAGE-8000`.
        @Test("in-memory storage refuses a callback custody create and load with SCP-STORAGE-8000")
        func inMemoryStorageRefusesCallbackCustody() async throws {
            let scp = try SCP(storage: .inMemory)
            #expect(
                await scpErrorCode { _ = try await scp.identityCreateWithCustody(provider: adapter) }
                    == "SCP-STORAGE-8000"
            )
            #expect(
                await scpErrorCode {
                    _ = try await scp.identityLoadWithCustody(
                        did: "did:dht:ab3ii3ef4mbcu5rmhkbf5yctwnodzx6a65ghazmtu1ydzhfzezby",
                        provider: adapter
                    )
                } == "SCP-STORAGE-8000"
            )
            try await scp.shutdown(timeoutMillis: 1000)
        }

        /// The JSON label escapes `/` as `\/`, so a lookup that matched the
        /// label text missed every key whose base64 form holds a `/`.
        @Test("keyIds finds a key whose base64 public key contains a slash")
        func keyIdsFindsSlashBearingKey() async throws {
            var minted: [String] = []
            var target: (keyId: String, publicKey: Data)?
            for _ in 0 ..< 64 where target == nil {
                let keyId = try await provider.generateKeypair(keyType: .ed25519, role: .operational)
                minted.append(keyId)
                let publicKey = try await provider.getPublicKey(keyId: keyId).publicKey
                if publicKey.base64EncodedString().contains("/") {
                    target = (keyId, publicKey)
                }
            }
            let found = try #require(target, "64 random keys all lacked a slash in base64")
            #expect(try adapter.keyIds(cachingPublicKey: found.publicKey) == [found.keyId])
            for keyId in minted {
                try await provider.destroyKey(keyId: keyId)
            }
            #expect(try adapter.keyIds(cachingPublicKey: found.publicKey).isEmpty)
        }

        @Test("custodyType reports in_memory for an id the Keychain does not hold under a biometric policy")
        func biometricCustodyTypeUnknownId() {
            let gated: any KeyCustodyProvider = AppleKeyCustody(accessGroup: nil, biometricPolicy: .required)
            #expect(gated.custodyType(keyId: String(UInt64.random(in: .min ... .max))) == "in_memory")
        }
    }

#endif // os(iOS) || os(macOS)
