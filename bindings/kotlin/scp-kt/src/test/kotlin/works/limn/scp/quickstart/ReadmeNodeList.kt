// The node-list example from `bindings/kotlin/README.md`, copied byte for byte
// below the package line. `ReadmeQuickStartTest` fails when the copy and the
// README block differ, and runs `foundWithNodeList`, so the README block
// compiles and refuses the list it names. Edit both copies together.

package works.limn.scp.quickstart

import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.GovernancePolicy
import uniffi.scp.Identity
import uniffi.scp.MemoryScope
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.ScpException
import works.limn.scp.ContextNodeList
import works.limn.scp.ContextNodeLists
import works.limn.scp.SCP
import works.limn.scp.TypedContextParams

/**
 * Founds a context with a node list that passes every rule, reads the list
 * back, and returns the code a two-entry list is refused with.
 */
suspend fun foundWithNodeList(
    scp: SCP,
    identity: Identity,
): Pair<ContextNodeLists, String?> {
    val nodeList =
        ContextNodeList(
            entries =
                listOf(
                    "wss://node00.example.com/scp/v1",
                    "wss://node01.example.com/scp/v1",
                    "wss://node02.example.com/scp/v1",
                ),
            bootstrap = listOf("ws://8.8.8.1/scp/v1"),
        )

    fun params(list: ContextNodeList) =
        TypedContextParams(
            mode = ContextMode.ENCRYPTED,
            ceiling = listOf("messages:read", "messages:write"),
            ceilingPolicy = CeilingPolicy.IMMUTABLE,
            governance = GovernancePolicy.SingleAdmin,
            epochRetention = 8u,
            outletRegistrationPolicy = OutletRegistrationPolicy(rules = emptyList()),
            memoryScope = MemoryScope.EPHEMERAL,
            ttlSeconds = 3600uL,
            promotable = false,
            consequenceRules = null,
            allowAutomaticAccessRevocation = false,
            nodeList = list,
        )
    val ctx = scp.contextCreate(identity = identity, params = params(nodeList))
    val read = scp.contextNodeList(handle = ctx)

    val twoEntries = ContextNodeList(entries = nodeList.entries.take(2), bootstrap = nodeList.bootstrap)
    return try {
        scp.contextCreate(identity = identity, params = params(twoEntries))
        read to null
    } catch (e: ScpException.Validation) {
        read to e.code
    }
}
