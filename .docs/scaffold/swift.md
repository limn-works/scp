> Source of truth: .docs/specs/, .docs/sketch.md, .docs/adrs/. This file is downstream of those documents.

# Swift SDK Scaffold

Build blueprint for the SCP Swift SDK: package structure, UniFFI bridge patterns, XCFramework build, and type definitions. See `.docs/standards/swift.md` for coding standards (Swift conventions, safety rules, concurrency, testing, CI).

## UniFFI Bridge

UniFFI generates Swift bindings from the same UDL file used for Kotlin (`crates/scp-ffi/uniffi/src/scp.udl`).

UniFFI generates:
- `ScpBindings.swift` — Swift classes, enums, and functions wrapping the Rust FFI
- XCFramework-compatible headers and module maps

### Async bridging

UniFFI supports Swift concurrency via `CheckedContinuation`:

```swift
public actor Context {
    private let handle: ContextHandle

    public func send(_ payload: Data) async throws {
        try await withCheckedThrowingContinuation { continuation in
            handle.send(payload) { error in
                if let error { continuation.resume(throwing: error.toScpError()) }
                else { continuation.resume() }
            }
        }
    }

    public var messages: AsyncStream<Message> {
        AsyncStream { continuation in
            handle.subscribe { envelope in
                continuation.yield(envelope.toMessage())
            } onComplete: {
                continuation.finish()
            }
        }
    }
}
```

## Package Layout

```
bindings/swift/
  Package.swift                   # SPM package definition
  Sources/
    SCP/
      Identity.swift              # Identity class
      Context.swift               # Context actor, Membership
      Tools.swift                 # ToolDefinition, TestVector structs
      Trust.swift                 # evaluateTrust(), TrustEvaluation
      EventLog.swift              # EventLog class, Event, Proof, Checkpoint
      Errors.swift                # Error hierarchy (ScpError enum)
      Transport.swift             # TransportConfig, relay connection
      Types.swift                 # Shared types: Message, Provenance, Capability
      Ucan.swift                  # UCAN validate(), mint(), revoke()
      Mcp.swift                   # serveMcp(), McpClient
      Internal/
        ScpBindings.swift         # UniFFI-generated bindings (auto-generated)
  Tests/
    SCPTests/
      IdentityTests.swift
      ContextTests.swift
      ToolsTests.swift
      UcanTests.swift
      TransportTests.swift
      EventLogTests.swift
      McpTests.swift
      Conformance/
        ConformanceTests.swift
```

## Package.swift

```swift
// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "SCP",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        .library(name: "SCP", targets: ["SCP"]),
    ],
    targets: [
        .binaryTarget(
            name: "ScpFFI",
            path: "ScpFFI.xcframework"
        ),
        .target(
            name: "SCP",
            dependencies: ["ScpFFI"],
            path: "Sources/SCP"
        ),
        .testTarget(
            name: "SCPTests",
            dependencies: ["SCP"],
            path: "Tests/SCPTests"
        ),
    ]
)
```

## XCFramework Build

The Rust shared library is compiled into an XCFramework for SPM distribution:

```bash
# Build Rust for all Apple targets
cargo build --release --target aarch64-apple-ios
cargo build --release --target aarch64-apple-ios-sim
cargo build --release --target x86_64-apple-ios
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin

# Create fat library for iOS simulator
lipo -create \
  target/aarch64-apple-ios-sim/release/libscp_ffi.a \
  target/x86_64-apple-ios/release/libscp_ffi.a \
  -output libscp_ffi_sim.a

# Create fat library for macOS
lipo -create \
  target/aarch64-apple-darwin/release/libscp_ffi.a \
  target/x86_64-apple-darwin/release/libscp_ffi.a \
  -output libscp_ffi_macos.a

# Create XCFramework
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libscp_ffi.a -headers include/ \
  -library libscp_ffi_sim.a -headers include/ \
  -library libscp_ffi_macos.a -headers include/ \
  -output ScpFFI.xcframework
```

## SDK Type Definitions

### Identity

```swift
public struct Identity: Sendable {
    public let identifier: Data
    public let custodyType: CustodyType

    private let handle: IdentityHandle

    public func rotateActive(reason: RotationReason, signers: SignerPlan) async throws -> EventOutcome { ... }
}

extension SCP {
    /// `IdentityConfig` is the config object
    /// `.docs/standards/construction.md` states. Its `custody` slot carries the
    /// bridge's `KeyCustodyConfig` and carries no default, because that slot
    /// decides where an identity's private key lives. The identity's records
    /// live in this instance's store, so the config names no store
    /// (`03-identity.md` §3.10.10). No free `Identity.create` exists.
    public func identityCreate(config: IdentityConfig, signers: SignerPlan) async throws -> Created { ... }

    public func identityLoad(identifier: Data) async throws -> Identity { ... }
}
```

### Node and identity types

| Concept | Swift |
|---------|-------|
| Canonical node URL, validated at construction | `NodeUrl` |
| A context's node address, read-only: `url` and optional `bridge` | `NodeAddress` |
| The accepted node list, read-only: `sequence` and `urls` | `AcceptedNodeList` |
| Read the accepted node list, `nil` where the instance holds none | `scp.identityNodeList()` |
| One identity's handle, returned by `scp.identityCreate` (as `Created.identity`) and `scp.identityLoad` | `Identity` |

### Error types

Swift errors as an enum with associated values:

```swift
public enum ScpError: Error, Sendable {
    case identity(message: String, code: String)
    case context(message: String, code: String)
    case permission(message: String, code: String)
    case crypto(message: String, code: String)
    case transport(message: String, code: String)
    case tool(message: String, code: String)
    case validation(message: String, code: String)
}

extension ScpError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .identity(let message, _): message
        case .context(let message, _): message
        // ...
        }
    }
}
```

### Value types

```swift
public struct Message: Sendable {
    public let senderIdentifier: Data
    public let content: Data
    public let timestamp: TimeInterval
    public let sequence: Int64
    public let contextId: String
    public let provenance: Provenance?
}

public struct ToolDefinition: Sendable {
    public let name: String
    public let description: String
    public let inputSchema: String    // JSON string
    public let outputSchema: String   // JSON string
    public let operatorIdentifier: String            // identifier text (03-identity.md §3.1)
    public let kind: OutletKind                        // Query or Action (§5.4.2)
    public let readsContext: [OutletReadArea]          // areas the executor reads (§5.4.1)
    public let declaredCapabilities: [String]          // §5.3.1 names, no repeats
    public let messageCatalog: [OutletMessageTemplate]
    public let implementationHash: Data                // 32-byte SHA-256 (§5.4.1)
    public let testVectors: [TestVector]?
}
```

## Documentation

Swift API reference is generated with DocC. Because DocC requires a resolved SPM package (which depends on the `ScpFFI.xcframework` binary target), documentation generation runs as a post-step of the `swift-xcframework` job in `.github/workflows/build-matrix.yml`, not in the standalone `docs.yml` workflow.

```bash
# Generate DocC (requires ScpFFI.xcframework to be present)
cd bindings/swift
swift package --allow-writing-to-directory docs generate-documentation --target SCP --output-path docs
```

The plugin runs in a sandbox that refuses writes outside the package directory unless `--allow-writing-to-directory` names the output directory. The `swift-xcframework` job of `build-matrix.yml` uploads the output, archived, as a `docs-swift` artifact, and spec 21 §21.10.7 has the documentation site collect it. No job consumes it today: the `publish-docs` job in `docs.yml` downloads only its own run's `docs-*` artifacts, so GitHub Pages carries no Swift docs.

## SPM Distribution

Published as the `SCP` Swift package in the `limn-works/scp-swift` repository, with the XCFramework as a binary target.

SwiftPM reads a package from a repository that has a `Package.swift` at its root and SemVer tags. The `scp` repository has neither, so `publish-spm`, the last job of `.github/workflows/release.yml`, runs `scripts/publish-swift-package.sh` to regenerate `scp-swift` for each release. The script fills `bindings/swift/Package.dist.swift` with the URL and SHA-256 of the XCFramework zip attached to the GitHub Release, adds the Swift sources and the Apache 2.0 license, and pushes a commit and the tag `{version}`. The job runs after the GitHub Release exists, so the URL resolves when the tag appears. The push needs the `SWIFT_MIRROR_TOKEN` secret, a token with `contents:write` on `limn-works/scp-swift`.

```swift
// Consumer usage in Package.swift
dependencies: [
    .package(url: "https://github.com/limn-works/scp-swift", from: "0.1.0"),
]
```
