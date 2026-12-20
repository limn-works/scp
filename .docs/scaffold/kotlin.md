# Kotlin SDK Scaffold

> Source of truth: .docs/specs/, .docs/sketch.md, .docs/adrs/. This file is downstream of those documents.

Build blueprint for the SCP Kotlin SDK: package structure, UniFFI bridge patterns, build configuration, and type definitions. See `.docs/standards/kotlin.md` for coding standards (style rules, linting, testing, CI).

## Package Layout

```
bindings/kotlin/
  build.gradle.kts              # Root build config
  settings.gradle.kts
  scp-kt/
    build.gradle.kts             # SDK module build
    src/
      main/kotlin/works/limn/scp/
        Identity.kt              # Identity class
        Context.kt               # Context class, Membership
        Tools.kt                 # ToolDefinition, TestVector data classes
        Trust.kt                 # evaluateTrust(), TrustEvaluation
        EventLog.kt              # EventLog class, Event, Proof, Checkpoint
        Errors.kt                # Exception hierarchy (ScpException → subtypes)
        Transport.kt             # TransportConfig, relay connection
        Types.kt                 # Shared types: Message, Provenance, Capability
        Ucan.kt                  # UCAN validate(), mint(), revoke(), delegate()
        Mcp.kt                   # serveMcp(), McpClient
        internal/
          NativeLib.kt           # UniFFI-generated native bindings (auto-generated)
      main/resources/
        libscp_ffi.so            # Linux native library (bundled in JAR)
        libscp_ffi.dylib         # macOS native library
        scp_ffi.dll              # Windows native library
      test/kotlin/works/limn/scp/
        IdentityTest.kt
        ContextTest.kt
        ToolsTest.kt
        UcanTest.kt
        TransportTest.kt
        EventLogTest.kt
        McpTest.kt
        conformance/
          ConformanceTest.kt
```

## UniFFI Bridge

UniFFI generates Kotlin bindings from a single UDL (Universal Definition Language) file shared with Swift.

### UDL definition

Located at `crates/scp-ffi/uniffi/src/scp.udl`:

```
interface Scp {
  [Throws=ScpError]
  Created identity_create(IdentityConfig config, SignerPlan signers);

  [Throws=ScpError]
  Identity identity_load(bytes identifier);

  [Throws=ScpError]
  ResolutionOutcome identity_resolve(bytes identifier);

  [Throws=ScpError]
  AcceptedNodeList? identity_node_list();
};

interface Identity {
  bytes identifier();
  CustodyType custody_type();

  [Throws=ScpError]
  EventOutcome rotate_active(RotationReason reason, SignerPlan signers);
};

interface Context {
  string context_id();
  string state();

  [Throws=ScpError]
  void send(bytes payload);

  [Throws=ScpError]
  ToolResult invoke_tool(string tool_id, string input_json);
};
```

UniFFI generates:
- `NativeLib.kt` — JNA bindings to the Rust shared library
- Kotlin classes wrapping each interface
- Kotlin enums for error types

### Async bridging

UniFFI supports Kotlin coroutines via `uniffi-kotlin-multiplatform`. This SDK wraps blocking FFI calls in `Dispatchers.IO` to avoid depending on the multiplatform plugin until it stabilizes:

```kotlin
class Context internal constructor(private val handle: ContextHandle) {
    val contextId: String get() = handle.contextId()
    val state: String get() = handle.state()

    suspend fun send(payload: ByteArray) = withContext(Dispatchers.IO) {
        handle.send(payload)
    }

    suspend fun invokeTool(toolId: String, input: Map<String, Any>): Map<String, Any> =
        withContext(Dispatchers.IO) {
            val json = Json.encodeToString(input)
            val result = handle.invokeTool(toolId, json)
            Json.decodeFromString(result)
        }

    fun receiveFlow(): Flow<Message> = callbackFlow {
        handle.subscribe { envelope ->
            trySend(envelope.toMessage())
        }
        awaitClose { handle.unsubscribe() }
    }
}
```

## build.gradle.kts

```kotlin
plugins {
    kotlin("jvm") version "2.0.0"
    kotlin("plugin.serialization") version "2.0.0"
    id("org.jlleitschuh.gradle.ktlint") version "12.1.0"
    id("io.gitlab.arturbosch.detekt") version "1.23.7"
}

group = "works.limn"
artifactId = "scp-kt"
version = "0.1.0"

kotlin {
    jvmToolchain(11)
}

dependencies {
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.10.0")
    implementation("net.java.dev.jna:jna:5.18.1")  // UniFFI JNA dependency

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11+")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
}

tasks.test {
    useJUnitPlatform()
}

detekt {
    config.setFrom("detekt.yml")
    buildUponDefaultConfig = true
}
```

## Data Classes

```kotlin
data class Message(
    val senderIdentifier: ByteArray,
    val content: ByteArray,
    val timestamp: Long,
    val sequence: Long,
    val contextId: String,
    val provenance: Provenance? = null,
)

data class ToolDefinition(
    val name: String,
    val description: String,
    val inputSchema: Map<String, Any>,
    val outputSchema: Map<String, Any>,
    val operator: String,  // identifier text (03-identity.md §3.1)
    val kind: OutletKind,  // Query or Action (§5.4.2)
    val readsContext: Set<OutletReadArea>,  // areas the executor reads (§5.4.1)
    val declaredCapabilities: List<String>,  // §5.3.1 names, no repeats
    val messageCatalog: List<OutletMessageTemplate>,
    val implementationHash: ByteArray,  // 32-byte SHA-256 (§5.4.1)
    val testVectors: List<TestVector>? = null,
)
```

## Exception Hierarchy

```kotlin
open class ScpException(
    message: String,
    val code: String,  // e.g., "SCP-CTX-2001"
) : Exception(message)

class IdentityException(message: String, code: String) : ScpException(message, code)
class ContextException(message: String, code: String) : ScpException(message, code)
class PermissionException(message: String, code: String) : ScpException(message, code)
class CryptoException(message: String, code: String) : ScpException(message, code)
class TransportException(message: String, code: String) : ScpException(message, code)
class ToolException(message: String, code: String) : ScpException(message, code)
class ValidationException(message: String, code: String) : ScpException(message, code)
```

## Identity Class

```kotlin
class Identity internal constructor(private val handle: IdentityHandle) {
    val identifier: ByteArray get() = handle.identifier()
    val custodyType: CustodyType get() = handle.custodyType()

    suspend fun rotateActive(reason: RotationReason, signers: SignerPlan): EventOutcome =
        withContext(Dispatchers.IO) { handle.rotateActive(reason, signers) }
}

class SCP internal constructor(private val core: Scp) {
    // IdentityConfig is the config object
    // `.docs/standards/construction.md` states. Its `custody` slot carries
    // the bridge's KeyCustodyConfig and carries no default, because that
    // slot decides where an identity's private key lives. The identity's
    // records live in this instance's store, so the config names no store
    // (03-identity.md §3.10.10). No free Identity.create exists.
    suspend fun identityCreate(config: IdentityConfig, signers: SignerPlan): Created =
        withContext(Dispatchers.IO) { Created.fromCore(core.identityCreate(config, signers)) }

    suspend fun identityLoad(identifier: ByteArray): Identity =
        withContext(Dispatchers.IO) { Identity(core.identityLoad(identifier)) }
}
```

### Node and identity types

| Concept | Kotlin |
|---------|--------|
| Canonical node URL, validated at construction | `NodeUrl` |
| A context's node address, read-only: `url` and optional `bridge` | `NodeAddress` |
| The accepted node list, read-only: `entries` and `nodeListSequence` | `AcceptedNodeList` |
| Read the accepted node list, `null` where the instance holds none | `scp.identityNodeList()` |
| Witness choice, name-bound | `WitnessChoice.CommunityDefault`, `WitnessChoice.Designated(witnesses)`, `WitnessChoice.NoWitness` |
| One identity's handle, returned by `scp.identityCreate` (as `Created.identity`) and `scp.identityLoad` | `Identity` |

## Resource Management

`SCP`, `Relay`, `Node` (`scp-kt`), and `ScpHotStreams` (`scp-kt-android`) each expose their teardown as one `suspend` function, `SCP.shutdown(bridge, timeout)`, `Relay.shutdown()`, `Node.shutdown()`, and `ScpHotStreams.close()`, and implement no `AutoCloseable` or `Closeable`, so no `use { }` block applies to them. `.docs/standards/sdk-common.md` §"Kotlin: why no `Closeable`" states why.

## Maven Central Publishing

Published as `works.limn:scp-kt` on Maven Central.

```kotlin
// Consumer usage
dependencies {
    implementation("works.limn:scp-kt:0.1.0")
}
```

Package includes:
- Kotlin source + compiled classes
- Native libraries for Linux (x86_64, aarch64), macOS (x86_64, aarch64), Windows (x86_64) bundled in JAR resources
- JNA dependency for UniFFI native bridge
