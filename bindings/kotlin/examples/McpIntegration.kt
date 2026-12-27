/**
 * MCP integration: expose SCP outlets via MCP and consume external MCP servers.
 *
 * Registers an outlet through `scp.outlets(handle, identity).register` with the UniFFI
 * `OutletDefinition` record. MCP server/client functionality is not yet
 * wired through the FFI bridge -- this example shows the outlet registration
 * pattern and documents the planned MCP surface.
 *
 * Prerequisites:
 *   implementation("works.limn:scp-kt:0.1.0")
 *
 * Usage:
 *   ./gradlew run --args="mcp"
 */

package works.limn.scp.examples

import kotlinx.coroutines.runBlocking
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletKind
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.StorageConfig
import works.limn.scp.CustodyType
import works.limn.scp.SCP
import works.limn.scp.outlets
import java.io.File
import java.security.MessageDigest

/**
 * @param storage Where the instance keeps its state.
 * @param implementationArtifact The artifact that implements the outlet; its
 *   SHA-256 is the registration's implementation hash (spec section 5.4.1).
 */
fun mcpIntegrationExample(
    storage: StorageConfig,
    implementationArtifact: File,
) = runBlocking {
    val scp = SCP(storage)
    val operator = scp.identityCreate(CustodyType.ENCRYPTED_FILE)
    println("Operator: ${operator.did()}")

    // A context whose ceiling admits registering and calling outlets.
    val handle =
        scp.contextCreate(
            identity = operator,
            params =
                ContextParams(
                    mode = ContextMode.ENCRYPTED,
                    ceiling = listOf("messages:read", "messages:write", "outlet:call:*", "outlet:register"),
                    ceilingPolicy = CeilingPolicy.IMMUTABLE,
                    governance = GovernancePolicy.SingleAdmin,
                    epochRetention = 8u,
                    outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
                    memoryScope = MemoryScope.EPHEMERAL,
                    ttlSeconds = 3600uL,
                    promotable = false,
                    minProtocolVersion = 0.toUShort(),
                    maxChainDepth = null,
                    maxNestingDepth = null,
                    sessionCap = null,
                    economicPolicy = null,
                    consequenceRulesJson = null,
                    allowAutomaticAccessRevocation = false,
                    capabilityRequirementsJson = null,
                    pseudonymRotation = null,
                ),
        )

    val outlet =
        OutletDefinition(
            name = "summarize",
            description = "Summarize text content",
            kind = OutletKind.QUERY,
            readsContext = emptyList(),
            declaredCapabilities = emptyList(),
            inputSchemaJson = """{"type":"object","properties":{"text":{"type":"string"},"maxWords":{"type":"integer"}},"required":["text"]}""",
            outputSchemaJson = """{"type":"object","properties":{"summary":{"type":"string"}}}""",
            aggregateSchemaJson = null,
            operatorDid = operator.did(),
            testVectorsJson = null,
            implementationHash = MessageDigest.getInstance("SHA-256").digest(implementationArtifact.readBytes()),
            cost = null,
            messageCatalog = emptyList(),
        )

    // Today this throws ScpException with SCP-OUTLET-6036: no outlet Commit
    // can be built and no operator signature verified until SCP-342.
    val outletId = scp.outlets(handle, operator).register(outlet)
    println("Registered outlet: ${outletId.raw}")

    // MCP server/client operations are not yet wired through the FFI bridge.
    // When available, the pattern will be:
    //
    //   // Start an MCP server exposing context outlets
    //   val server = bridge.mcp.serve(contextHandle, transport = "stdio")
    //
    //   // Connect as an MCP client
    //   val client = bridge.mcp.connect("ws://localhost:8080/mcp")
    //   val outlets = client.listTools()
    //   val result = client.callOutlet("summarize", """{"text":"..."}""")
    //
    println("(MCP server/client not yet available via FFI bridge)")

    scp.contextClose(handle = handle, identity = operator)
    println("Context closed.")
}
