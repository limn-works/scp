/**
 * Outlet registration, listing, and invocation within a context.
 *
 * Demonstrates defining an outlet with JSON schemas and test vectors, the
 * `scp.outlets(handle, identity).register` call, and invoking each outlet the
 * context holds under a UCAN token scoped to it. No outlet Commit can be
 * built until SCP-342, so `register` throws [ScpException.Outlet] with
 * `SCP-OUTLET-6036` and the example prints that code; `list()` then lists the
 * outlets the context does hold.
 *
 * The operator's identity comes from a caller-supplied [KeyCustodyProvider].
 * [works.limn.scp.CustodyType] states which identity creations a build
 * without the `testing` feature refuses.
 *
 * Prerequisites:
 *   implementation("works.limn:scp-kt:0.1.0")
 *
 * Usage:
 *   toolsExample(myProvider, File(context.filesDir, "scp-tools"), passphrase, File(context.packageCodePath))
 */

package works.limn.scp.examples

import kotlinx.coroutines.runBlocking
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.KeyCustodyProvider
import uniffi.scp.MemoryScope
import uniffi.scp.OutletDefinition
import uniffi.scp.OutletKind
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import works.limn.scp.Capability
import works.limn.scp.SCP
import works.limn.scp.outlets
import java.io.File
import java.security.MessageDigest

fun toolsExample(
    provider: KeyCustodyProvider,
    storageDir: File,
    storagePassphrase: String,
    // The artifact that implements the outlet; its SHA-256 is the
    // registration's implementation hash (spec section 5.4.1).
    implementationArtifact: File,
) = runBlocking {
    val scp = SCP.withSqlite(storageDir, storagePassphrase)

    // 1. Create an identity for the outlet operator.
    val operator = scp.identityCreateWithCustody(provider)
    println("Operator DID: ${operator.did()}")

    // 2. Create a context whose ceiling allows registering and invoking Query outlets.
    val params =
        ContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling = listOf(Capability.MESSAGES_READ, Capability.OUTLET_REGISTER, Capability.OUTLET_QUERY_ALL),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
            memoryScope = MemoryScope.EPHEMERAL,
            ttlSeconds = 0uL,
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
        )
    val handle = scp.contextCreate(operator, params)
    println("Context: ${handle.contextId()}")

    // 3. Define a calculator outlet with JSON schemas and test vectors.
    val calculator =
        OutletDefinition(
            name = "calculator",
            description = "A simple arithmetic calculator",
            kind = OutletKind.QUERY,
            // The calculator reads no context content and exercises no
            // capability through the invoker's handle.
            readsContext = emptyList(),
            declaredCapabilities = emptyList(),
            inputSchemaJson =
                """
                {
                    "type": "object",
                    "properties": {
                        "a": {"type": "number"},
                        "b": {"type": "number"},
                        "op": {"type": "string", "enum": ["add", "sub", "mul"]}
                    },
                    "required": ["a", "b", "op"]
                }
                """.trimIndent(),
            outputSchemaJson =
                """
                {
                    "type": "object",
                    "properties": {"result": {"type": "number"}},
                    "required": ["result"]
                }
                """.trimIndent(),
            aggregateSchemaJson = null,
            operatorDid = operator.did(),
            testVectorsJson =
                """
                [
                    {"input": {"a": 2, "b": 3, "op": "add"}, "expected_output": {"result": 5}, "description": "2 + 3 = 5"},
                    {"input": {"a": 7, "b": 3, "op": "mul"}, "expected_output": {"result": 21}, "description": "7 * 3 = 21"}
                ]
                """.trimIndent(),
            implementationHash = MessageDigest.getInstance("SHA-256").digest(implementationArtifact.readBytes()),
            cost = null,
            messageCatalog = emptyList(),
        )

    // 4. Register the outlet. The bridge validates the definition, then
    //    refuses with SCP-OUTLET-6036: no outlet Commit can be built until
    //    SCP-342.
    val outlets = scp.outlets(handle, operator)
    try {
        val outletId = outlets.register(calculator)
        println("\nOutlet registered: ${outletId.raw}")
    } catch (e: ScpException.Outlet) {
        println("\nRegistration refused: ${e.code}")
    }

    // 5. Invoke each outlet the context holds, under a UCAN token scoped to
    //    that one Query outlet, draining the stream to its aggregate.
    for (outlet in outlets.list()) {
        val token =
            scp.ucanMint(
                handle = handle,
                memberDid = operator.did(),
                capabilities = listOf(Capability.outletQuery(outlet.outletId.raw)),
                proofs = null,
            )
        val aggregate =
            outlets
                .invoke(
                    outletId = outlet.outletId,
                    inputJson = """{"a":7,"b":3,"op":"mul"}""",
                    ucanToken = token.encoded(),
                ).aggregate()
        println("  ${outlet.name}: ${aggregate.value}")
    }

    // SCP.shutdown takes a CoroutineBridge, and the SDK ships no NativeBindings
    // implementation to build one with, so this example cannot shut the
    // instance down. The finalizer logs a warning when the JVM collects it.
    println("\nOutlet operations complete.")
}
