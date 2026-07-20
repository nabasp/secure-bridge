import Foundation

/// Protocol mode. Crypto parameters are fixed by the spec — no other knobs exist.
public enum Mode: Int, Sendable {
    /// HMAC authentication only (default).
    case auth = 1

    /// HMAC + AES-256-GCM payload encryption.
    case encrypted = 2
}

/// Security configuration — lives on the native (trusted) side only. The web
/// SDK cannot weaken any of this. Validation is fail-fast at attach().
public struct BridgeConfig: Sendable {
    public var allowedOrigins: [String]
    public var mode: Mode = .auth

    /// Enables verbose lifecycle logging and the http://localhost exception.
    public var debug: Bool = false

    /// DANGER: allows `file://` content (fully bundled apps only).
    public var dangerouslyAllowFileOrigin: Bool = false

    /// DANGER: disables the inbound rate limiter.
    public var dangerouslyDisableRateLimit: Bool = false

    /// DANGER: keeps debug logging in release builds.
    public var dangerouslyEnableDebugInRelease: Bool = false

    public var maxMessageBytes: Int = 1024 * 1024
    public var rateLimitPerSecond: Int = 500
    public var timestampWindowMs: Int64 = 60_000
    public var maxConsecutiveFailures: Int = 10
    public var handshakeAttemptsPerMinute: Int = 5

    public init(allowedOrigins: [String]) {
        self.allowedOrigins = allowedOrigins
    }

    func validate(warn: (String) -> Void) throws {
        guard !allowedOrigins.isEmpty else {
            throw BridgeError(
                .configInvalid,
                "allowedOrigins is empty. List the exact origins your web app is served from, "
                    + "e.g. allowedOrigins: [\"https://app.company.com\"]."
            )
        }
        for origin in allowedOrigins {
            if origin == "*" {
                throw BridgeError(
                    .configInvalid,
                    "Wildcard origin \"*\" grants every website access to the bridge. "
                        + "List exact origins instead."
                )
            }
            if origin.hasPrefix("file://"), !dangerouslyAllowFileOrigin {
                throw BridgeError(
                    .configInvalid,
                    "file:// origin \"\(origin)\" is not allowed. For fully bundled apps set "
                        + "dangerouslyAllowFileOrigin = true (and understand the risk)."
                )
            }
            if origin.hasPrefix("http://"), !(debug && Self.isLocalhost(origin)) {
                throw BridgeError(
                    .configInvalid,
                    "Non-TLS origin \"\(origin)\" is not allowed"
                        + (Self.isLocalhost(origin) ? " unless debug = true." : ". Use https://.")
                )
            }
            if !origin.hasPrefix("https://"), !origin.hasPrefix("http://"), !origin.hasPrefix("file://") {
                // Custom app schemes (WKURLSchemeHandler) are the canonical way
                // to serve bundled content with a real origin — allowed, loudly.
                guard let schemeRange = origin.range(of: "://"), !origin.hasPrefix("://"),
                      origin[origin.startIndex..<schemeRange.lowerBound]
                      .allSatisfy({ $0.isLetter || $0.isNumber || $0 == "+" || $0 == "-" || $0 == "." }),
                      origin.distance(from: schemeRange.upperBound, to: origin.endIndex) > 0
                else {
                    throw BridgeError(
                        .configInvalid,
                        "Origin \"\(origin)\" is not a valid origin. Expected scheme://host[:port] "
                            + "with no path, e.g. https://app.company.com."
                    )
                }
                warn(
                    "[SecureBridge] Custom-scheme origin \"\(origin)\": make sure the only handler "
                        + "for this scheme is a WKURLSchemeHandler you control."
                )
            }
            if origin.hasPrefix("https://*.") {
                warn(
                    "[SecureBridge] Subdomain wildcard origin \"\(origin)\": every present and "
                        + "future subdomain can reach the bridge. Prefer exact origins."
                )
            }
        }
        if dangerouslyAllowFileOrigin {
            warn("[SecureBridge] dangerouslyAllowFileOrigin is set: file:// content may use the bridge.")
        }
        if dangerouslyDisableRateLimit {
            warn("[SecureBridge] dangerouslyDisableRateLimit is set: no inbound flood protection.")
        }
        if dangerouslyEnableDebugInRelease {
            warn("[SecureBridge] dangerouslyEnableDebugInRelease is set: debug logging in release builds.")
        }
        guard maxMessageBytes > 0, rateLimitPerSecond > 0, timestampWindowMs > 0,
              maxConsecutiveFailures > 0, handshakeAttemptsPerMinute > 0
        else {
            throw BridgeError(
                .configInvalid,
                "Limits must be positive (maxMessageBytes, rateLimitPerSecond, timestampWindowMs, "
                    + "maxConsecutiveFailures, handshakeAttemptsPerMinute)."
            )
        }
    }

    static func isLocalhost(_ origin: String) -> Bool {
        let rest = origin.dropFirst("http://".count)
        let host = rest.split(separator: ":").first.map(String.init)
            ?? rest.split(separator: "/").first.map(String.init) ?? String(rest)
        return host == "localhost" || host == "127.0.0.1"
    }
}
