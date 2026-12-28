/// Outlet registration and listing within a context.
///
/// Demonstrates defining an outlet with JSON schemas and test vectors, the
/// `ctx.outlets.register` call, and listing the outlets the context holds. No
/// outlet Commit can be built until SCP-342, so `register` throws
/// ``ScpError/Outlet(msg:code:)`` with `SCP-OUTLET-6036` and the example
/// prints that code.
///
/// The operator's identity comes from a caller-supplied
/// ``KeyCustodyProvider``, the `os_keystore` custody request of spec section
/// 3.2.2.
///
/// Prerequisites:
///   - Add the SCP Swift package to your project
///   - import SCP
///
/// Usage:
///   try await ToolsExample.run(provider: myProvider, storagePassphrase: passphrase)

import CryptoKit
import Foundation
import SCP

enum ToolsExample {
    static func run(provider: KeyCustodyProvider, storagePassphrase: String) async throws {
        let storageDir = try FileManager.default
            .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
            .appendingPathComponent("scp-tools-example")
        let scp = try SCP.withStorage(sqliteDir: storageDir, passphrase: storagePassphrase)

        // 1. Create an identity for the outlet operator.
        let operatorIdentity = try await scp.identityCreateWithCustody(provider: provider)
        print("Operator DID: \(operatorIdentity.did())")

        // 2. Create a context whose ceiling allows registering and invoking Query outlets.
        let params = ContextParams(
            mode: .encrypted,
            ceiling: [
                Capability.Name.messagesRead,
                Capability.Name.outletRegister,
                Capability.Name.outletQueryAll,
            ],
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
        )
        let ctx = try await Context.create(scp: scp, identity: operatorIdentity, params: params)
        print("Context: \(await ctx.contextId)")

        // 3. Define a calculator outlet with JSON schemas and test vectors.
        let implementationSource = try Data(contentsOf: URL(fileURLWithPath: #filePath))
        let calculator = OutletDefinition(
            name: "calculator",
            description: "A simple arithmetic calculator",
            kind: .query,
            // The calculator reads no context content and exercises no
            // capability through the invoker's handle.
            readsContext: [],
            declaredCapabilities: [],
            inputSchemaJson: """
            {
                "type": "object",
                "properties": {
                    "a": {"type": "number"},
                    "b": {"type": "number"},
                    "op": {"type": "string", "enum": ["add", "sub", "mul"]}
                },
                "required": ["a", "b", "op"]
            }
            """,
            outputSchemaJson: """
            {
                "type": "object",
                "properties": {"result": {"type": "number"}},
                "required": ["result"]
            }
            """,
            aggregateSchemaJson: nil,
            operatorDid: operatorIdentity.did(),
            testVectorsJson: """
            [
                {"input": {"a": 2, "b": 3, "op": "add"}, "expected_output": {"result": 5}, "description": "2 + 3 = 5"},
                {"input": {"a": 7, "b": 3, "op": "mul"}, "expected_output": {"result": 21}, "description": "7 * 3 = 21"}
            ]
            """,
            // The SHA-256 of the artifact that implements the outlet; this
            // example is its own implementation.
            implementationHash: Data(SHA256.hash(data: implementationSource)),
            cost: nil,
            messageCatalog: []
        )

        // 4. Register the outlet. The bridge validates the definition, then
        //    refuses with SCP-OUTLET-6036: no outlet Commit can be built until
        //    SCP-342.
        do {
            let outletId = try await ctx.outlets.register(definition: calculator)
            print("\nOutlet registered: \(outletId.raw)")
        } catch ScpError.Outlet(_, let code) {
            print("\nRegistration refused: \(code)")
        }

        // 5. List the outlets the context holds.
        for outlet in try await ctx.outlets.list() {
            print("  \(outlet.name): \(outlet.outletId.raw)")
        }

        try await scp.shutdown()
        print("\nOutlet operations complete.")
    }
}
