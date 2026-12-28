# SCP Swift SDK

> `SCP` -- Shared Context Protocol for Swift

Cryptographic identity, encrypted contexts, capability-based auth, and outlet invocation for AI agents. Built on Rust via UniFFI, distributed as XCFramework.

## Install

Add to your `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/limn-works/scp-swift", from: "0.1.0"),
]
```

## Quick Start

This quick start runs only against an XCFramework built with the `testing` feature (`./build-xcframework.sh --dev`). A release build has no independent next-set substrate, so it throws `SCP-IDENT-1100` for `CustodyType.encryptedFile`. Set `SCP_KEY_PASSPHRASE` before you run it: the identity's keys go to `$HOME/.scp/keys.bin`, sealed under that passphrase.

```swift
import Foundation
import SCP

func runQuickStart() async throws {
    // Every call goes through an SCP instance, which takes a required storage backend.
    let scp = try SCP(storage: .inMemory)

    // Create a cryptographic identity (DID) whose keys live in the encrypted key file.
    let identity = try await scp.identityCreate(custody: .encryptedFile)
    print("DID: \(identity.did())")

    // Create an encrypted context that this identity administers.
    let ctx = try await scp.contextCreate(
        identity: identity,
        params: ContextParams(
            mode: .encrypted,
            ceiling: ["messages:read", "messages:write", "context:close"],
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
    )

    // Send a message (MLS-encrypted, signed, provenance-tagged).
    try await scp.contextSend(
        handle: ctx,
        identity: identity,
        payload: Data("Hello from SCP".utf8),
        spendingUcanJwt: nil
    )

    try await scp.contextClose(handle: ctx, identity: identity)
    try await scp.shutdown()
}
```

`Tests/SCPTests/ReadmeQuickStart.swift` holds a copy of the block above, and `ReadmeQuickStartTests` checks that the copy matches this file and runs it.

## Founding a Context with a Node List

A context founded with the `ContextParams` member `nodeList` publishes a node list (spec 09 §9.6.3). `ContextNodeList` labels its two lists, `entries` and `bootstrap`, so they cannot change places, and the typed `ContextParams` initializer encodes it to the UniFFI member `nodeListJson`. The bridge checks the list before any key is generated and refuses a list that breaks a rule with `ScpError.Validation` carrying the rule's code:

| Rule | Code |
|------|------|
| `entries` holds 3 to 16 URLs, `bootstrap` 1 to 15 | `SCP-VALID-7160` |
| A URL is at most 128 bytes long | `SCP-VALID-7161` |
| A URL is a node URL: scheme `ws` or `wss`, a path that ends in `/scp/v1`, and for `ws` a host that is an address literal | `SCP-VALID-7162` |
| A URL is in its canonical form (spec 09 §9.18.2): lowercase host, no default port | `SCP-VALID-7163` |
| An entry's host is no local address literal, such as `127.0.0.1` | `SCP-VALID-7164` |
| A bootstrap URL's host is a public address literal, not a host name | `SCP-VALID-7165` |
| A bootstrap URL's host is not a local address literal | `SCP-VALID-7166` |
| No URL repeats within a list | `SCP-VALID-7167` |
| Each list is in strictly ascending byte order | `SCP-VALID-7168` |
| No two URLs of one list name one node (equal port, path and host) | `SCP-VALID-7169` |

`nodeListJson` text that is not the JSON object of exactly `entries` and `bootstrap` is refused with `SCP-VALID-7000`. The UniFFI create names no template. `scp.contextNodeList(context:)` reads the genesis list, the list in force and `paramsHash`; `contextNodeList(handle:)` takes the handle.

```swift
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
```

`Tests/SCPTests/ReadmeNodeList.swift` holds a compiled copy of this block, and `ReadmeQuickStartTests` checks it against this file and runs it.

## Outlets

`ctx.outlets` holds a context's outlet verbs: `register`, `invoke`, `update`, `get`, `list`, `verify`, `deregister`, `invokeCrossContextSaga` and `invokeCrossContextStreamingSaga`, with the sub-namespaces `sessions` (`open`, `invoke`, `close`) and `offers` (`propose`, `accept`, `revoke`, `list`).

`ctx.outlets.invoke` and `ctx.outlets.sessions.invoke` are distinct verbs. `ctx.outlets.invoke(outletId:inputJson:ucanToken:)` opens one stream with no session and returns an `InvocationHandle`, which you iterate chunk by chunk or drain with `aggregate()`. `ctx.outlets.sessions.invoke(sessionId:inputJson:ucanToken:)` calls through a session that `ctx.outlets.sessions.open` returned. A context id is a `ContextId`, an outlet id an `OutletId` and a session id a `SessionId`; none of the three is a `String` or another of them, so the compiler rejects one passed where another belongs. `try ctx.id` is the context's own `ContextId`, so no caller wraps `ctx.contextId` by hand.

```swift
import Foundation
import SCP

/// Reads the context's outlets, then calls the `weather` outlet as a stream,
/// through a session, and from another context.
func callWeather(
    ctx: Context,
    sourceContextId: ContextId,
    targetContextId: ContextId,
    ucanToken: String
) async throws {
    // list and get read the context's registered outlets.
    guard let weather = try await ctx.outlets.list().first(where: { $0.name == "weather" }) else {
        return
    }
    let registration = try await ctx.outlets.get(outletId: weather.outletId)
    print("Registered at: \(registration.registeredAt)")

    // invoke: one stream, drained to its End aggregate.
    let aggregate = try await ctx.outlets.invoke(
        outletId: weather.outletId,
        inputJson: #"{"city":"Berlin"}"#,
        ucanToken: ucanToken
    ).aggregate()
    print("Aggregate: \(aggregate.value)")

    // sessions.open, sessions.invoke, sessions.close: calls through an open session.
    let sessionId = try await ctx.outlets.sessions.open(outletId: weather.outletId, sourceContextId: sourceContextId)
    let output = try await ctx.outlets.sessions.invoke(
        sessionId: sessionId,
        inputJson: #"{"city":"Paris"}"#,
        ucanToken: ucanToken
    )
    print("Session output: \(output)")
    try await ctx.outlets.sessions.close(sessionId: sessionId)

    // invokeCrossContextSaga: an outlet of another context, from this one,
    // as a saga that blocks until it commits. The caller is the identity ctx
    // is bound to, and the source is ctx itself.
    let saga = try await ctx.outlets.invokeCrossContextSaga(options: InvokeCrossContextSagaOptions(
        target: targetContextId,
        outletId: weather.outletId,
        inputJson: #"{"city":"Rome"}"#,
        assertedNonceHex: freshNonceHex(),
        timestampMs: UInt64(Date().timeIntervalSince1970 * 1000),
        chainDepth: 0
    ))
    print("Saga \(saga.sagaId) committed")

    // invokeCrossContextStreamingSaga: the same call as a stream of chunks.
    let streamed = try await ctx.outlets.invokeCrossContextStreamingSaga(options: InvokeCrossContextStreamingSagaOptions(
        target: targetContextId,
        outletId: weather.outletId,
        inputJson: #"{"city":"Oslo"}"#,
        assertedNonceHex: freshNonceHex(),
        timestampMs: UInt64(Date().timeIntervalSince1970 * 1000),
        chainDepth: 0,
        ucanToken: ucanToken,
        estimatedChunkCount: 8
    )).aggregate()
    print("Streamed aggregate: \(streamed.value)")
}

/// 16 random bytes as 32 hex characters, the saga's freshness nonce.
func freshNonceHex() -> String {
    (0 ..< 16).map { _ in String(format: "%02x", UInt8.random(in: 0 ... 255)) }.joined()
}
```

`Tests/SCPTests/ReadmeOutlets.swift` holds a compiled copy of this block, and `ReadmeQuickStartTests` checks it against this file.

Omit `ttlSeconds` and the session persists for the lifetime of the context; set it and the outlet's context garbage-collects the session once it expires (spec 06 §6.2.1).

`register(definition:)` takes an `OutletDefinition` whose `kind` (`.query` or `.action`) has no default; the bridge validates the definition and then refuses with `SCP-OUTLET-6036`, because no code builds the outlet Commit until SCP-342. `update(definition:)` and `deregister(outletId:)` refuse with `SCP-OUTLET-6036` for the same reason, after the bridge validates their argument and before any lookup. `verify(outletId:)` refuses an outlet the context does not hold with `SCP-OUTLET-6002` and a registered one with `SCP-OUTLET-6037`, because no executor runs test vectors until SCP-026. `offers` proposes, accepts, revokes and lists outlet interfaces with other contexts. Every verb throws the `ScpError` case and code the bridge raised.

## Platform Support

- iOS >= 17
- macOS >= 14

## API Reference

Generated from source via DocC. Build locally:

```bash
swift package generate-documentation --target SCP
```

Published API docs are generated on every release by CI.

## Examples

See [`examples/`](./examples/) for runnable code:

| File | Description |
|------|-------------|
| `BasicMessaging.swift` | Create identity, context, send/receive messages. Sending to a second member and receiving do not work yet; see the file header |
| `OutletInvocation.swift` | Register and invoke a outlet with test vectors |
| `McpIntegration.swift` | Expose SCP outlets via MCP JSON-RPC server |
| `MultiAgent.swift` | Coordinate multiple agents in a shared context. Messaging between them does not work yet; see the file header |

## Error Handling

SCP calls throw cases of the `ScpError` enum, such as `ScpError.Context(msg:code:)`, whose `code` is machine-readable. Here `contextSend` to a context that has already been closed throws `ScpError.Context`, and the function returns its code.

```swift
import Foundation
import SCP

/// Sends `payload` to `ctx`; returns the error code when the context rejects the send.
func sendReportingRejection(
    scp: SCP,
    ctx: ContextHandle,
    identity: Identity,
    payload: Data
) async throws -> String? {
    do {
        try await scp.contextSend(handle: ctx, identity: identity, payload: payload, spendingUcanJwt: nil)
        return nil
    } catch let ScpError.Context(msg, code) {
        print("[\(code)] \(msg)")
        return code
    }
}
```

`Tests/SCPTests/ReadmeErrorHandling.swift` holds a compiled copy of this block, and `ReadmeQuickStartTests` checks it against this file and calls it on a closed context.

## Source

- Scaffold: `.docs/scaffold/swift.md`
- Standards: `.docs/standards/swift.md`
- API sketch: `.docs/sketch.md`
