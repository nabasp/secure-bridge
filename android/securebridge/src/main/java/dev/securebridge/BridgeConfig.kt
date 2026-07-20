package dev.securebridge

/** Protocol mode. Crypto parameters are fixed by the spec — no other knobs exist. */
enum class Mode(internal val wire: Int) {
    /** HMAC authentication only (default). */
    AUTH(1),

    /** HMAC + AES-256-GCM payload encryption. */
    ENCRYPTED(2),
}

/**
 * Security configuration — lives on the native (trusted) side only. The web
 * SDK cannot weaken any of this. Validation is fail-fast at attach():
 * misconfiguration throws CONFIG_INVALID with the offending value and the fix.
 */
class BridgeConfig internal constructor() {
    /** Exact origins allowed to use the bridge, e.g. `https://app.company.com`. */
    var allowedOrigins: List<String> = emptyList()

    var mode: Mode = Mode.AUTH

    /** Enables verbose lifecycle logging and the http://localhost exception. */
    var debug: Boolean = false

    /** DANGER: allows `file://` content (fully bundled apps only). */
    var dangerouslyAllowFileOrigin: Boolean = false

    /** DANGER: disables the inbound rate limiter. */
    var dangerouslyDisableRateLimit: Boolean = false

    /** DANGER: keeps debug logging in release builds. */
    var dangerouslyEnableDebugInRelease: Boolean = false

    /** Max payload size in bytes, enforced before any crypto work. */
    var maxMessageBytes: Int = 1024 * 1024

    /** Inbound messages per second per session. */
    var rateLimitPerSecond: Int = 500

    /** Timestamp acceptance window in ms. */
    var timestampWindowMs: Long = 60_000

    /** Consecutive validation failures before the session is terminated. */
    var maxConsecutiveFailures: Int = 10

    /** Handshake attempts allowed per minute. */
    var handshakeAttemptsPerMinute: Int = 5

    internal fun validate(warn: (String) -> Unit) {
        if (allowedOrigins.isEmpty()) {
            throw BridgeException(
                ErrorCode.CONFIG_INVALID,
                "allowedOrigins is empty. List the exact origins your web app is served from, " +
                    "e.g. allowedOrigins = listOf(\"https://app.company.com\").",
            )
        }
        for (origin in allowedOrigins) {
            when {
                origin == "*" -> throw BridgeException(
                    ErrorCode.CONFIG_INVALID,
                    "Wildcard origin \"*\" grants every website access to the bridge. " +
                        "List exact origins instead.",
                )
                origin.startsWith("file://") && !dangerouslyAllowFileOrigin -> throw BridgeException(
                    ErrorCode.CONFIG_INVALID,
                    "file:// origin \"$origin\" is not allowed. For fully bundled apps set " +
                        "dangerouslyAllowFileOrigin = true (and understand the risk).",
                )
                origin.startsWith("http://") && !(debug && isLocalhost(origin)) -> throw BridgeException(
                    ErrorCode.CONFIG_INVALID,
                    "Non-TLS origin \"$origin\" is not allowed" +
                        (if (isLocalhost(origin)) " unless debug = true." else ". Use https://."),
                )
                !origin.startsWith("https://") && !origin.startsWith("http://") &&
                    !origin.startsWith("file://") -> throw BridgeException(
                    ErrorCode.CONFIG_INVALID,
                    "Origin \"$origin\" is not a valid origin. Expected scheme://host[:port] " +
                        "with no path, e.g. https://app.company.com.",
                )
                origin.startsWith("https://*.") -> warn(
                    "[SecureBridge] Subdomain wildcard origin \"$origin\": every present and " +
                        "future subdomain can reach the bridge. Prefer exact origins.",
                )
            }
        }
        if (dangerouslyAllowFileOrigin) {
            warn("[SecureBridge] dangerouslyAllowFileOrigin is set: file:// content may use the bridge.")
        }
        if (dangerouslyDisableRateLimit) {
            warn("[SecureBridge] dangerouslyDisableRateLimit is set: no inbound flood protection.")
        }
        if (dangerouslyEnableDebugInRelease) {
            warn("[SecureBridge] dangerouslyEnableDebugInRelease is set: debug logging in release builds.")
        }
        if (maxMessageBytes <= 0 || rateLimitPerSecond <= 0 || timestampWindowMs <= 0 ||
            maxConsecutiveFailures <= 0 || handshakeAttemptsPerMinute <= 0
        ) {
            throw BridgeException(
                ErrorCode.CONFIG_INVALID,
                "Limits must be positive (maxMessageBytes, rateLimitPerSecond, timestampWindowMs, " +
                    "maxConsecutiveFailures, handshakeAttemptsPerMinute).",
            )
        }
    }

    private fun isLocalhost(origin: String): Boolean {
        val rest = origin.removePrefix("http://")
        val host = rest.substringBefore(':').substringBefore('/')
        // Only true loopback hosts: these are secure contexts, so the web SDK's
        // crypto.subtle is available. The emulator alias 10.0.2.2 is NOT a secure
        // context — use `adb reverse tcp:5173 tcp:5173` and localhost instead.
        return host == "localhost" || host == "127.0.0.1"
    }
}
