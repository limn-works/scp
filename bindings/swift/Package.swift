// swift-tools-version: 6.2
import PackageDescription

/// The DocC plugin adds the `swift package generate-documentation` command and links
/// nothing into SCP. SwiftPM still fetches and compiles it on every `swift build`, so the
/// merge queue's Swift job in .github/workflows/ci.yml sets this variable to 1 and builds
/// without it. Every other build leaves the variable unset or 0 and gets the plugin.
let omitsDocCPlugin = Context.environment["SCP_SWIFT_OMIT_DOCC_PLUGIN"] == "1"

let package = Package(
    name: "SCP",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(name: "SCP", targets: ["SCP"])
    ],
    dependencies: omitsDocCPlugin ? [] : [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.3")
    ],
    targets: [
        .binaryTarget(
            name: "ScpFFI",
            path: "ScpFFI.xcframework"
        ),
        .target(
            name: "SCP",
            dependencies: ["ScpFFI"],
            path: "Sources/SCP",
            swiftSettings: [
                // Swift 6.2's default language mode enables strict concurrency
                // checking that produces errors in UniFFI-generated code (the
                // `sending` parameter pattern in uniffiTraitInterfaceCallAsync).
                // Use Swift 5 language mode to downgrade these to warnings until
                // UniFFI updates its Swift codegen for Swift 6 compatibility.
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                // The `whoami` crate (transitive dep via scp-node) calls
                // SCDynamicStoreCopyComputerName on macOS/iOS.
                .linkedFramework("SystemConfiguration")
            ]
        ),
        .testTarget(
            name: "SCPTests",
            dependencies: ["SCP"],
            path: "Tests/SCPTests",
            swiftSettings: [
                // Match the SCP target's language mode for consistency.
                .swiftLanguageMode(.v5)
            ]
        )
    ]
)
