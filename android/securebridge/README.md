# Secure Bridge — Android SDK

Kotlin library (`dev.securebridge`, minSdk 24) providing the native side of
[Secure Bridge](../../README.md) over androidx.webkit's origin-bound
`addWebMessageListener` channel. `addJavascriptInterface` is never used —
and there is a test proving it.

## Installation

Published to Maven Central as `io.github.nabasp:securebridge`. Add the dependency
(and `mavenCentral()` if it isn't already in your repositories):

```kotlin
// build.gradle.kts
dependencies {
    implementation("io.github.nabasp:securebridge:0.1.0")
}
```

<details>
<summary>Or from GitHub Packages</summary>

GitHub Packages requires authentication even for public artifacts. Add the repo
with a token that has `read:packages`:

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        maven {
            url = uri("https://maven.pkg.github.com/nabasp/secure-bridge")
            credentials {
                username = providers.gradleProperty("gpr.user").orNull ?: System.getenv("GITHUB_ACTOR")
                password = providers.gradleProperty("gpr.token").orNull ?: System.getenv("GITHUB_TOKEN")
            }
        }
    }
}
```

</details>

<details>
<summary>Or from JitPack</summary>

JitPack builds the library on demand from the release tag — handy while Maven
Central finishes syncing, or for trying an unreleased tag. Note the different
group (`com.github.nabasp.secure-bridge`, not `io.github.nabasp`):

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        maven { url = uri("https://jitpack.io") }
    }
}

// build.gradle.kts
dependencies {
    implementation("com.github.nabasp.secure-bridge:securebridge:0.1.0")
}
```

</details>

## Quick start

```kotlin
// BEFORE loading any content:
val bridge = SecureBridge.attach(webView) {
    allowedOrigins = listOf("https://app.company.com")
    mode = Mode.AUTH            // or Mode.ENCRYPTED for AES-256-GCM payloads
}

bridge.respondTo("getUser") { payload -> currentUser() }   // request/response sugar
bridge.onMessage { msg -> /* opaque payload from the web app */ }
bridge.send(mapOf("event" to "nativeReady"))

webView.loadUrl("https://app.company.com")
// ...
bridge.detach()   // closes the session and zeroizes keys
```

## Configuration (the trusted side)

All security configuration lives here — the web SDK has none.

| Option | Default | Notes |
| --- | --- | --- |
| `allowedOrigins` | — (required) | exact origins; `https://*.x.com` warns |
| `mode` | `Mode.AUTH` | `ENCRYPTED` adds AES-256-GCM |
| `debug` | `false` | verbose logs; allows `http://localhost` |
| `maxMessageBytes` | 1 MB | checked before any crypto |
| `rateLimitPerSecond` | 500 | inbound DoS guard |
| `timestampWindowMs` | 60 000 | replay window |
| `maxConsecutiveFailures` | 10 | then SESSION_TERMINATED |
| `handshakeAttemptsPerMinute` | 5 | handshake-spam guard |
| `dangerouslyAllowFileOrigin` | `false` | bundled apps only |
| `dangerouslyDisableRateLimit` | `false` | don't |
| `dangerouslyEnableDebugInRelease` | `false` | don't |

Misconfiguration (wildcard/`http://`/empty origins, attach after load)
throws `BridgeException(CONFIG_INVALID)` at `attach()` with the offending
value and the fix. Unsupported WebViews throw
`UNSUPPORTED_PLATFORM_CHANNEL` — there is no fallback by design.

Tests: `./gradlew :securebridge:test` (includes byte-exact cross-platform
vector parity); instrumented handshake test in
[`../example`](../example) via `connectedDebugAndroidTest`.
