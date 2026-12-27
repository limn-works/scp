// swift-tools-version: 6.2
// The manifest of the limn-works/scp-swift package. scripts/publish-swift-package.sh
// replaces the two placeholders below and commits the result there as Package.swift.
// Keep the platforms and the SCP target in step with Package.swift beside this file.
import PackageDescription

let package = Package(
    name: "SCP",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(name: "SCP", targets: ["SCP"])
    ],
    targets: [
        .binaryTarget(
            name: "ScpFFI",
            url: "__SCP_XCFRAMEWORK_URL__",
            checksum: "__SCP_XCFRAMEWORK_CHECKSUM__"
        ),
        .target(
            name: "SCP",
            dependencies: ["ScpFFI"],
            path: "Sources/SCP",
            swiftSettings: [
                // Match the monorepo manifest: Swift 6.2's default language mode
                // surfaces strict-concurrency errors in UniFFI-generated code.
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                // The `whoami` crate (transitive via scp-node) calls
                // SCDynamicStoreCopyComputerName on macOS/iOS.
                .linkedFramework("SystemConfiguration")
            ]
        )
    ]
)
