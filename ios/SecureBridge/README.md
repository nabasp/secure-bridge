# Secure Bridge — iOS SDK

Swift Package (iOS 14+) providing the native side of
[Secure Bridge](../../README.md). The SDK script runs in an **isolated
WKContentWorld**; `frameInfo.securityOrigin` and `isMainFrame` are validated
on every message; handlers are removed on `detach()`/deinit. Crypto is
CryptoKit (`HMAC<SHA256>`, `AES.GCM`, HKDF per RFC 5869).

## Installation (Swift Package Manager)

In Xcode: **File → Add Package Dependencies…**, enter
`https://github.com/nabasp/secure-bridge.git`, and pick the latest version.

Or in a `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/nabasp/secure-bridge.git", from: "0.1.0")
],
targets: [
    .target(
        name: "YourApp",
        dependencies: [
            .product(name: "SecureBridge", package: "secure-bridge")
        ]
    )
]
```

The package's `Package.swift` lives at the repository root (it reuses the sources
under `ios/SecureBridge/`), so no extra configuration is needed. Requires iOS 14+.

## Installation (CocoaPods)

Add to your `Podfile` and run `pod install`:

```ruby
pod 'SecureBridge', '~> 0.1.0'
```

The pod ships the same sources as the Swift package; `import SecureBridge` is
unchanged. SwiftPM remains the primary, recommended channel.

## Quick start

```swift
import SecureBridge

// BEFORE loading any content:
let bridge = try SecureBridge.attach(to: webView,
    allowedOrigins: ["https://app.company.com"])

bridge.respondTo("getUser") { _ in await currentUser() }   // async handlers
bridge.onMessage { msg in /* opaque payload from the web app */ }
bridge.send(["event": "nativeReady"])

webView.load(URLRequest(url: appURL))
// ...
bridge.detach()   // removes handlers, closes the session, zeroizes keys
```

Extra configuration uses the trailing closure:

```swift
let bridge = try SecureBridge.attach(to: webView,
    allowedOrigins: ["https://app.company.com"]) { config in
    config.mode = .encrypted        // AES-256-GCM payloads
    config.debug = true             // allows http://localhost too
}
```

The option set mirrors the Android SDK (`maxMessageBytes`,
`rateLimitPerSecond`, `timestampWindowMs`, `maxConsecutiveFailures`,
`handshakeAttemptsPerMinute`, and the `dangerously*` flags). Misconfiguration
throws `BridgeError(.configInvalid)` at attach with the offending value and
the fix; errors carry `{ code, message, docsUrl }`.

Tests: `swift test` (includes byte-exact cross-platform vector parity);
handshake UI test in [`../Example`](../Example).
