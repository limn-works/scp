// The test-harness custody signs key events through the bridge's testing
// export.
//
// PQ-013: UniFFI exports, under its `testing` feature alone,
// `testingKeyEventSeedGenerate`, `TestingKeyEventSeed` and
// `testingSignKeyEvent`, through which `KeyEventHarnessCustody`
// (TestHarnessCustody.swift) signs a key event with a seed held in Rust
// memory. A composite key's signature field verifies through the bridge's
// independent `testingCompositeVerify` under the key and context it was
// signed with and under no other; a recovery key signs a 16,224-byte SLH-DSA
// signature under the recovery context alone; an unknown kind or context is
// refused with `SCP-CRYPTO-4060`.
//
// See spec 09 §9.5 and §9.5.1, and spec 17 §17.8.

import Foundation
@testable import SCP
import Testing

private let rootContext = "SCP-ROOT-SIGNATURE-V1"
private let activeContext = "SCP-ACTIVE-SIGNATURE-V1"
private let recoveryContext = "SCP-RECOVERY-SIGNATURE-V1"
private let keyEventPreimage = Data("a whole key-event preimage, spec 09 section 9.5.1".utf8)

/// The code of the `ScpError.Crypto` `body` threw, or a description of
/// whatever else happened.
private func cryptoCode(_ body: () throws -> Void) -> String {
    do {
        try body()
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

@Suite("Key-event signing through the testing export")
struct TestingKeyEventSigningTests {
    @Test("a composite key-event signature verifies under its key and context only")
    func compositeSignatureVerifies() throws {
        let custody = KeyEventHarnessCustody()
        let keyId = try custody.generate(kind: "composite")
        #expect(try custody.kind(keyId) == "composite")
        let publicKey = try custody.publicKey(keyId)
        #expect(publicKey.count == 2689)

        let field = try custody.signKeyEvent(keyId, preimage: keyEventPreimage, context: rootContext)
        #expect(field.count == 4732)
        #expect(try testingCompositeVerify(
            publicKey: publicKey, message: keyEventPreimage, context: rootContext, signature: field
        ))
        #expect(try !testingCompositeVerify(
            publicKey: publicKey, message: keyEventPreimage, context: activeContext, signature: field
        ))
        #expect(try !testingCompositeVerify(
            publicKey: publicKey, message: keyEventPreimage + Data([0x21]), context: rootContext, signature: field
        ))

        let other = try custody.publicKey(custody.generate(kind: "composite"))
        #expect(other != publicKey)
        #expect(try !testingCompositeVerify(
            publicKey: other, message: keyEventPreimage, context: rootContext, signature: field
        ))
    }

    @Test("a recovery key signs under the recovery context alone")
    func recoveryKeySignsUnderRecoveryOnly() throws {
        let custody = KeyEventHarnessCustody()
        let recovery = try custody.generate(kind: "recovery")
        #expect(try custody.kind(recovery) == "recovery")
        #expect(try custody.publicKey(recovery).count == 48)
        let signature = try custody.signKeyEvent(recovery, preimage: keyEventPreimage, context: recoveryContext)
        #expect(signature.count == 16224)
        #expect(cryptoCode {
            _ = try custody.signKeyEvent(recovery, preimage: keyEventPreimage, context: rootContext)
        } == "SCP-CRYPTO-4060")

        let composite = try custody.generate(kind: "composite")
        #expect(cryptoCode {
            _ = try custody.signKeyEvent(composite, preimage: keyEventPreimage, context: recoveryContext)
        } == "SCP-CRYPTO-4060")
    }

    @Test("an unknown kind or an unregistered context is SCP-CRYPTO-4060")
    func unknownKindOrContextIsRefused() throws {
        let custody = KeyEventHarnessCustody()
        #expect(cryptoCode { _ = try custody.generate(kind: "p256") } == "SCP-CRYPTO-4060")
        let keyId = try custody.generate(kind: "composite")
        #expect(cryptoCode {
            _ = try custody.signKeyEvent(keyId, preimage: keyEventPreimage, context: "SCP-NOT-A-CONTEXT")
        } == "SCP-CRYPTO-4060")
    }
}
