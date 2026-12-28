# SCP Kotlin SDK

> `works.limn:scp-kt` -- Shared Context Protocol for Kotlin

Cryptographic identity, encrypted contexts, capability-based auth, and outlet invocation for AI agents. Built on Rust via UniFFI with Kotlin coroutines.

## Install

```kotlin
// build.gradle.kts
dependencies {
    implementation("works.limn:scp-kt:0.1.0")
}
```

## Quick Start

This quick start runs only with a native library built with the `testing` feature (`./gradlew :scp-kt:test -Pscp.uniffi.cargoFeatures=testing` builds one). A release build has no independent next-set substrate, so it refuses every identity creation with `SCP-IDENT-1100` (ADR-062 §Decision 6). Set `SCP_KEY_PASSPHRASE` before you run it: the identity's keys go to `$HOME/.scp/keys.bin`, sealed under that passphrase.

```kotlin
import uniffi.scp.CeilingPolicy
import uniffi.scp.ContextMode
import uniffi.scp.ContextParams
import uniffi.scp.GovernancePolicy
import uniffi.scp.MemoryScope
import uniffi.scp.OutletRegistrationPolicy
import uniffi.scp.StorageConfig
import works.limn.scp.CustodyType
import works.limn.scp.SCP

suspend fun main() {
    // Every call goes through an SCP instance, which takes a required storage backend.
    val scp = SCP(StorageConfig.InMemory)

    // Create a cryptographic identity (DID) whose keys live in $HOME/.scp/keys.bin,
    // sealed under the SCP_KEY_PASSPHRASE environment variable.
    val identity = scp.identityCreate(custody = CustodyType.ENCRYPTED_FILE)
    println("DID: ${identity.did()}")

    // Create an encrypted context that this identity administers.
    val ctx =
        scp.contextCreate(
            identity = identity,
            params =
                ContextParams(
                    mode = ContextMode.ENCRYPTED,
                    ceiling = listOf("messages:read", "messages:write", "context:close"),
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

    // Send a message (MLS-encrypted, signed, provenance-tagged).
    scp.contextSend(
        handle = ctx,
        identity = identity,
        payload = "Hello from SCP".toByteArray(),
        spendingUcanJwt = null,
    )

    scp.contextClose(handle = ctx, identity = identity)
}
```

`scp-kt/src/test/kotlin/works/limn/scp/quickstart/ReadmeQuickStart.kt` holds a copy of the block above, and `ReadmeQuickStartTest` checks that the copy matches this file and runs it.

## Outlets

The Kotlin SDK has no `Context` type, so `scp.outlets(handle, identity)` returns the `OutletNamespace` that the other SDKs reach as `ctx.outlets`. The namespace is bound to one context and to the identity that invokes through it. `outlets.invoke(...)` opens a stream outside any session and returns an `InvocationHandle`. `outlets.sessions.invoke(...)` calls the outlet through a session that `sessions.open` opened (spec 06 §6.2.1) and returns the output JSON. `ContextId`, `OutletId` and `SessionId` are three distinct types, so the compiler rejects a context id passed where an outlet id belongs and an outlet id passed where a session id belongs. `handle.id` is a context's own id as a `ContextId`. An outlet input is a JSON string named `inputJson`. `invokeCrossContextSaga` and `invokeCrossContextStreamingSaga` run the spec 06 §6.2.4 cross-context sagas from the namespace's context, as its identity, into `options.target`; neither options type has a source or caller member.

```kotlin
import uniffi.scp.ContextHandle
import uniffi.scp.Identity
import works.limn.scp.ContextId
import works.limn.scp.InvokeCrossContextSagaOptions
import works.limn.scp.SCP
import works.limn.scp.outlets

suspend fun callWeather(
    scp: SCP,
    ctx: ContextHandle,
    identity: Identity,
    sourceContextId: ContextId,
    targetContextId: ContextId,
    ucanToken: String,
    nonceHex: String,
) {
    val outlets = scp.outlets(ctx, identity)

    // list and get read the context's registered outlets.
    val weather = outlets.list().first { it.name == "weather" }
    println("Registered at: ${outlets.get(weather.outletId).registeredAt}")

    // invoke: one stream, drained to its End aggregate.
    val aggregate =
        outlets.invoke(outletId = weather.outletId, inputJson = """{"city":"Berlin"}""", ucanToken = ucanToken).aggregate()
    println("Aggregate: ${aggregate.value}")

    // sessions.open, sessions.invoke, sessions.close: calls through an open session.
    val sessionId = outlets.sessions.open(outletId = weather.outletId, sourceContextId = sourceContextId)
    val output = outlets.sessions.invoke(sessionId = sessionId, inputJson = """{"city":"Paris"}""", ucanToken = ucanToken)
    println("Session output: $output")
    outlets.sessions.close(sessionId)

    // invokeCrossContextSaga: an outlet of another context, from this one.
    val saga =
        outlets.invokeCrossContextSaga(
            InvokeCrossContextSagaOptions(
                target = targetContextId,
                outletId = weather.outletId,
                inputJson = """{"city":"Rome"}""",
                assertedNonceHex = nonceHex,
                timestampMs = System.currentTimeMillis().toULong(),
                chainDepth = 0u,
            ),
        )
    println("Cross-context saga ${saga.sagaId} output: ${saga.output?.decodeToString()}")
}
```

Omit `ttlSeconds` and the session persists for the lifetime of the context; set it and the outlet's context garbage-collects the session once it expires (spec 06 §6.2.1).

`register(definition)` takes an `OutletDefinition` whose `kind` (`OutletKind.QUERY` or `OutletKind.ACTION`) has no default; the bridge validates the definition and then refuses with `SCP-OUTLET-6036`, because no code builds the outlet Commit until SCP-342. `update(definition)` and `deregister(outletId)` refuse with `SCP-OUTLET-6036` for the same reason, after the bridge validates their argument and before any lookup. `verify(outletId)` refuses an outlet the context does not hold with `SCP-OUTLET-6002` and a registered one with `SCP-OUTLET-6037`, because no executor runs test vectors until SCP-026. `offers` proposes, accepts, revokes and lists outlet interfaces with other contexts. Every verb throws the `ScpException` variant and code the bridge raised.

## Requirements

- Kotlin >= 2.0
- JVM >= 11
- kotlinx-coroutines-core

## API Reference

Generated from source via KDoc / Dokka. Build locally:

```bash
./gradlew dokkaGeneratePublicationHtml
```

Published API docs are generated on every release by CI.

## Examples

See [`examples/`](./examples/) for runnable code:

| File | Description |
|------|-------------|
| `BasicMessaging.kt` | Create identity, context, send/receive messages |
| `OutletInvocation.kt` | Register and invoke a outlet with test vectors |
| `McpIntegration.kt` | Expose SCP outlets via MCP JSON-RPC server |
| `MultiAgent.kt` | Coordinate multiple agents in a shared context |

## Error Handling

SCP calls throw subclasses of `uniffi.scp.ScpException`, such as `ScpException.Context`, each with `msg` and a machine-readable `code`. Here `contextSend` to a context that has already been closed throws `ScpException.Context`, and the function returns its code.

```kotlin
import uniffi.scp.ContextHandle
import uniffi.scp.Identity
import uniffi.scp.ScpException
import works.limn.scp.SCP

/** Sends [payload] to [ctx]; returns the error code when the context rejects the send. */
suspend fun sendReportingRejection(
    scp: SCP,
    ctx: ContextHandle,
    identity: Identity,
    payload: ByteArray,
): String? =
    try {
        scp.contextSend(handle = ctx, identity = identity, payload = payload, spendingUcanJwt = null)
        null
    } catch (e: ScpException.Context) {
        println("[${e.code}] ${e.msg}")
        e.code
    }
```

`scp-kt/src/test/kotlin/works/limn/scp/quickstart/ReadmeErrorHandling.kt` holds a compiled copy of this block, and `ReadmeQuickStartTest` checks it against this file and calls it on a closed context.

## Android Lifecycle and Compose

The `works.limn:scp-kt-android` artifact ties SCP resources to Android lifecycles (ADR-028); `works.limn:scp-kt` stays free of Android dependencies.

- `flow.asLifecycleFlow(owner, minActiveState)` collects a stream only while `owner` is at `minActiveState` or above and ends the collection when `owner` reaches `DESTROYED`. A context subscription collected this way is released whenever its collection stops: with the default `STARTED`, the subscription closes at ON_STOP and a new one opens at ON_START; with `CREATED`, it stays open through ON_STOP so the app keeps receiving in the background.
- `ScpViewModel` is the base class for a ViewModel that owns SCP resources. Register each context with `trackContext`, and set `scpInstance` and `scpBridge` to the `SCP` instance the ViewModel owns. When Android clears the ViewModel, `onCleared` leaves every tracked context and then calls `SCP.shutdown` on `scpInstance`, on a coroutine of its own, and returns without waiting. Override `onCleanupFailure` to act on a `leave` that failed.
- In Compose, `rememberScpContext` runs its `onDispose` callback when the composable leaves composition; that callback launches `leave` on a scope that outlives the composable. `rememberScpFlow`, `rememberScpStateIn` and `rememberScpEventList` expose a stream as Compose `State` and stop collecting on disposal. One `ScpHotStreams`, held by the app container or by a ViewModel every screen shares, serves `rememberContextEvents` and `rememberIncomingMessages`, and its owner calls its `close()` once every screen that used it has left composition.

## Founding a Context with a Node List

A context founded with the `TypedContextParams` member `nodeList` publishes a node list (spec 09 §9.6.3). `ContextNodeList` takes `entries` and `bootstrap` by name only, so they cannot change places, and `TypedContextParams` encodes it to the UniFFI member `nodeListJson`. The bridge checks the list before any key is generated and refuses a list that breaks a rule with `ScpException.Validation` carrying the rule's code:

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

A URL holding a lone surrogate, and `nodeListJson` text that is not the JSON object of exactly `entries` and `bootstrap`, are refused with `SCP-VALID-7000`. The UniFFI create names no template. `scp.contextNodeList(handle)` reads the genesis list, the list in force and `paramsHash`.

```kotlin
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
```

`scp-kt/src/test/kotlin/works/limn/scp/quickstart/ReadmeNodeList.kt` holds a compiled copy of this block, and `ReadmeQuickStartTest` checks it against this file and runs it.

## Publishing

### Local

Publish to Maven Local for integration testing:

```bash
./gradlew publishToMavenLocal
```

Artifacts are written to `~/.m2/repository/works/limn/scp-kt/`.

### Maven Central (Release)

Release publishing uses Sonatype OSSRH staging. Required environment variables:

| Variable | Purpose |
|----------|---------|
| `MAVEN_CENTRAL_USERNAME` | Sonatype OSSRH username |
| `MAVEN_CENTRAL_TOKEN` | Sonatype OSSRH token |
| `GPG_KEY_ID` | GPG signing key ID (short form) |
| `GPG_PRIVATE_KEY` | ASCII-armored GPG private key |
| `GPG_PASSPHRASE` | GPG key passphrase |

```bash
./gradlew publish
```

This deploys to the Sonatype staging repository. After deploy:

1. Log in to https://s01.oss.sonatype.org
2. Find the staging repository under "Staging Repositories"
3. Close the repository (runs Maven Central validation rules)
4. Release the repository (promotes to Maven Central)

### Snapshots

Snapshot versions (version ending in `-SNAPSHOT`) publish to the Sonatype snapshots repository automatically when using `./gradlew publish`.

### CI Pipeline

Release publishing is triggered by tagged releases in CI. The workflow:

1. CI detects a version tag (e.g., `v0.1.0`)
2. Runs `./gradlew build` (ktlint + detekt + compile + test)
3. Runs `./gradlew publish` with signing credentials from GitHub Actions secrets
4. Staging repository is closed and released via Sonatype API

## Source

- Scaffold: `.docs/scaffold/kotlin.md`
- Standards: `.docs/standards/kotlin.md`
- API sketch: `.docs/sketch.md`
