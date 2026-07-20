// swift-tools-version:5.9
import PackageDescription

// Root manifest so the library is installable straight from this repo:
//
//   .package(url: "https://github.com/nabasp/secure-bridge.git", from: "0.1.0")
//
// SwiftPM requires Package.swift at the repository root, so this manifest reuses
// the sources under ios/SecureBridge/ rather than duplicating them. The
// standalone ios/SecureBridge/Package.swift is kept for local iOS development and
// the example app; both must stay in sync (same tools version, platforms, layout).
let package = Package(
    name: "SecureBridge",
    platforms: [
        .iOS(.v14),
        // macOS lets `swift test` run the crypto/protocol suite on CI and dev machines.
        .macOS(.v12),
    ],
    products: [
        .library(name: "SecureBridge", targets: ["SecureBridge"])
    ],
    targets: [
        .target(
            name: "SecureBridge",
            path: "ios/SecureBridge/Sources/SecureBridge"
        ),
        .testTarget(
            name: "SecureBridgeTests",
            dependencies: ["SecureBridge"],
            path: "ios/SecureBridge/Tests/SecureBridgeTests"
        ),
    ]
)
