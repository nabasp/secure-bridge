// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SecureBridge",
    platforms: [
        .iOS(.v14),
        // macOS lets `swift test` run the crypto/protocol suite on dev machines and CI
        .macOS(.v12),
    ],
    products: [
        .library(name: "SecureBridge", targets: ["SecureBridge"])
    ],
    targets: [
        .target(
            name: "SecureBridge",
            path: "Sources/SecureBridge"
        ),
        .testTarget(
            name: "SecureBridgeTests",
            dependencies: ["SecureBridge"],
            path: "Tests/SecureBridgeTests"
        ),
    ]
)
