// Outlet invocation: register an outlet and invoke it within a context.
//
// Demonstrates OutletDefinition construction and outlet invocation through
// an explicit `SCP` instance (ADR-048).

import CryptoKit
import Foundation
import SCP

@main
struct OutletInvocation {
    static func main() async throws {
        let scp = try SCP(storage: .inMemory)
        defer { Task { try? await scp.shutdown(timeout: 5) } }

        let identity = try await scp.identityCreate(custody: .encryptedFile)

        let implementationSource = try Data(contentsOf: URL(fileURLWithPath: #filePath))
        let weatherOutlet = OutletDefinition(
            name: "weather",
            description: "Get current weather for a city",
            kind: .action,
            readsContext: [],
            declaredCapabilities: [],
            inputSchemaJson: #"{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}"#,
            outputSchemaJson: #"{"type":"object","properties":{"tempC":{"type":"number"},"condition":{"type":"string"}}}"#,
            aggregateSchemaJson: nil,
            operatorDid: identity.did(),
            testVectorsJson: #"[{"input":{"city":"Berlin"},"expected_output":{"tempC":18,"condition":"cloudy"},"description":"Berlin"}]"#,
            // The SHA-256 of the artifact that implements the outlet: this file.
            implementationHash: Data(SHA256.hash(data: implementationSource)),
            cost: nil,
            messageCatalog: []
        )

        let handle = try await scp.contextCreate(identity: identity, params: contextParams())

        // Today this throws ScpError.Outlet with SCP-OUTLET-6036: no outlet
        // Commit can be built and no operator signature verified until SCP-342.
        let outletId = try await scp.outletRegister(handle: handle, definition: weatherOutlet)
        print("Registered outlet: \(outletId)")

        let resultJson = try await scp.outletInvoke(
            handle: handle,
            outletId: "weather",
            inputJson: #"{"city":"Berlin"}"#,
            identity: identity,
            ucanToken: nil,
            proofTokens: nil,
            spendingUcanJwt: nil
        )
        print("Weather result: \(resultJson)")

        try await scp.contextClose(handle: handle, identity: identity)
    }

    /// An encrypted context whose ceiling lets its admin register and call outlets.
    private static func contextParams() -> ContextParams {
        ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read", "messages:write", "outlet:call:*", "outlet:register"],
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
}
