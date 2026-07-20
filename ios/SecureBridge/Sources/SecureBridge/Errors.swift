import Foundation

/// Typed error codes. Error messages never echo attacker-controlled content,
/// and MAC failures never explain why beyond the code.
public enum ErrorCode: String, CaseIterable, Sendable {
    case invalidMac = "INVALID_MAC"
    case invalidNonce = "INVALID_NONCE"
    case invalidTimestamp = "INVALID_TIMESTAMP"
    case invalidSequence = "INVALID_SEQUENCE"
    case invalidSession = "INVALID_SESSION"
    case sessionExpired = "SESSION_EXPIRED"
    case sessionTerminated = "SESSION_TERMINATED"
    case invalidOrigin = "INVALID_ORIGIN"
    case handshakeFailed = "HANDSHAKE_FAILED"
    case downgradeDetected = "DOWNGRADE_DETECTED"
    case timeout = "TIMEOUT"
    case disconnected = "DISCONNECTED"
    case unsupportedProtocol = "UNSUPPORTED_PROTOCOL"
    case unsupportedPlatformChannel = "UNSUPPORTED_PLATFORM_CHANNEL"
    case serializationFailed = "SERIALIZATION_FAILED"
    case decryptionFailed = "DECRYPTION_FAILED"
    case payloadTooLarge = "PAYLOAD_TOO_LARGE"
    case rateLimited = "RATE_LIMITED"
    case configInvalid = "CONFIG_INVALID"

    /// `INVALID_MAC` → `https://securebridge.dev/errors/invalid-mac`
    public var docsUrl: String {
        "https://securebridge.dev/errors/" + rawValue.lowercased().replacingOccurrences(of: "_", with: "-")
    }
}

/// The one error type thrown by the SDK: `{ code, message, docsUrl }`.
public struct BridgeError: Error, CustomStringConvertible, Sendable {
    public let code: ErrorCode
    public let message: String
    public let docsUrl: String

    public init(_ code: ErrorCode, _ detail: String? = nil) {
        self.code = code
        self.docsUrl = code.docsUrl
        self.message = "[SB_\(code.rawValue)] \(detail ?? BridgeError.defaultMessage(code))\nDocs: \(code.docsUrl)"
    }

    public var description: String { message }

    private static func defaultMessage(_ code: ErrorCode) -> String {
        switch code {
        case .invalidMac: return "Message authentication failed."
        case .invalidNonce: return "Message nonce was already seen (possible replay)."
        case .invalidTimestamp: return "Message timestamp is outside the acceptance window."
        case .invalidSequence: return "Message sequence number is not strictly increasing (possible replay)."
        case .invalidSession: return "No ready session for this message."
        case .sessionExpired: return "Session expired due to inactivity."
        case .sessionTerminated: return "Session terminated after repeated validation failures."
        case .invalidOrigin: return "Message origin is not in the allowed origin list."
        case .handshakeFailed: return "Handshake did not complete."
        case .downgradeDetected: return "Handshake transcript verification failed; possible downgrade attack."
        case .timeout: return "Operation timed out."
        case .disconnected: return "Bridge is disconnected."
        case .unsupportedProtocol: return "No mutually supported protocol version."
        case .unsupportedPlatformChannel: return "Platform cannot provide an origin-bound message channel."
        case .serializationFailed: return "Message could not be serialized or parsed."
        case .decryptionFailed: return "Payload could not be decrypted."
        case .payloadTooLarge: return "Message exceeds the maximum allowed size."
        case .rateLimited: return "Message rate limit exceeded."
        case .configInvalid: return "Bridge configuration is invalid."
        }
    }
}
