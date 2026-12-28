// Outlet registration: register an outlet in a context and list the outlets
// the context holds.
//
// Demonstrates OutletDefinition construction and the `ctx.outlets` namespace
// on a context of an explicit `SCP` instance (ADR-048).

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

        let ctx = try await Context.create(scp: scp, identity: identity, params: contextParams())

        // The bridge validates the definition, then refuses with
        // ScpError.Outlet SCP-OUTLET-6036: no outlet Commit can be built and no
        // operator signature verified until SCP-342.
        do {
            let outletId = try await ctx.outlets.register(definition: weatherOutlet)
            print("Registered outlet: \(outletId.raw)")
        } catch let ScpError.Outlet(msg, code) {
            print("Registration refused (\(code)): \(msg)")
        }

        // List what the context holds: nothing, until registration succeeds.
        // The README's Outlets section shows invoke, sessions and the two
        // cross-context sagas on a registered outlet.
        for outlet in try await ctx.outlets.list() {
            print("\(outlet.name) (\(outlet.outletId.raw)) registered at \(outlet.registeredAt)")
        }

        try await ctx.close()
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
