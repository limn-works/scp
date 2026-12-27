/**
 * Outlet invocation: register an outlet with test vectors and invoke it.
 *
 * Builds the UniFFI `OutletDefinition` record, registers it through
 * `scp.outlets(handle, identity).register`, and invokes it through the
 * namespace's `invoke`, draining the stream to its aggregate. Every
 * term of the signed registration (spec section 5.4.1) is a required field.
 *
 * Prerequisites:
 *   implementation("works.limn:scp-kt:0.1.0")
 *
 * Usage:
 *   ./gradlew run --args="outlet-invocation"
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
 * @param ucanToken A UCAN granting the invoker `outlet_call:` on the outlet.
 */
fun outletInvocationExample(
    storage: StorageConfig,
    implementationArtifact: File,
    ucanToken: String,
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

    val weatherOutlet =
        OutletDefinition(
            name = "weather",
            description = "Get current weather for a city",
            kind = OutletKind.ACTION,
            readsContext = emptyList(),
            declaredCapabilities = emptyList(),
            inputSchemaJson = """{"type":"object","properties":{"city":{"type":"string"},"unit":{"type":"string"}},"required":["city"]}""",
            outputSchemaJson = """{"type":"object","properties":{"tempC":{"type":"number"},"condition":{"type":"string"}}}""",
            aggregateSchemaJson = null,
            operatorDid = operator.did(),
            testVectorsJson =
                """[{"input":{"city":"Berlin"},"expected_output":{"tempC":18,"condition":"cloudy"},"description":"Berlin"}]""",
            implementationHash = MessageDigest.getInstance("SHA-256").digest(implementationArtifact.readBytes()),
            cost = null,
            messageCatalog = emptyList(),
        )

    // Today this throws ScpException with SCP-OUTLET-6036: no outlet Commit
    // can be built and no operator signature verified until SCP-342.
    val outlets = scp.outlets(handle, operator)
    val outletId = outlets.register(weatherOutlet)
    println("Registered outlet: ${outletId.raw}")

    val aggregate =
        outlets
            .invoke(outletId = outletId, inputJson = """{"city":"Berlin"}""", ucanToken = ucanToken)
            .aggregate()
    println("Weather result: ${aggregate.value}")

    scp.contextClose(handle = handle, identity = operator)
    println("Context closed.")
}
