// The node-list example from `bindings/swift/README.md`, copied byte for byte
// below this header. `ReadmeQuickStartTests` fails when the copy and the README
// block differ, and runs `foundWithNodeList`, so the README block compiles and
// refuses the list it names. Edit both copies together.

import Foundation
import SCP

/// Founds a context with a node list that passes every rule, reads the list
/// back, and returns the code a two-entry list is refused with.
func foundWithNodeList(scp: SCP, identity: Identity) async throws -> (ContextNodeLists, String?) {
    let nodeList = ContextNodeList(
        entries: [
            "wss://node00.example.com/scp/v1",
            "wss://node01.example.com/scp/v1",
            "wss://node02.example.com/scp/v1"
        ],
        bootstrap: ["ws://8.8.8.1/scp/v1"]
    )
    func params(_ list: ContextNodeList) throws -> ContextParams {
        try ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read", "messages:write"],
            ceilingPolicy: .immutable,
            governance: .singleAdmin,
            epochRetention: 8,
            outletRegistrationPolicy: OutletRegistrationPolicy(rules: []),
            memoryScope: .ephemeral,
            ttlSeconds: 3600,
            promotable: false,
            consequenceRules: nil,
            allowAutomaticAccessRevocation: false,
            nodeList: list
        )
    }
    let ctx = try await scp.contextCreate(identity: identity, params: params(nodeList))
    let read = try await scp.contextNodeList(handle: ctx)

    let twoEntries = ContextNodeList(entries: Array(nodeList.entries.prefix(2)), bootstrap: nodeList.bootstrap)
    do {
        _ = try await scp.contextCreate(identity: identity, params: params(twoEntries))
        return (read, nil)
    } catch let ScpError.Validation(_, code) {
        return (read, code)
    }
}
