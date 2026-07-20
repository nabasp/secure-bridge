package dev.securebridge

/**
 * Typed error codes. Error messages never echo attacker-controlled content,
 * and MAC failures never explain why beyond the code.
 */
enum class ErrorCode {
    INVALID_MAC,
    INVALID_NONCE,
    INVALID_TIMESTAMP,
    INVALID_SEQUENCE,
    INVALID_SESSION,
    SESSION_EXPIRED,
    SESSION_TERMINATED,
    INVALID_ORIGIN,
    HANDSHAKE_FAILED,
    DOWNGRADE_DETECTED,
    TIMEOUT,
    DISCONNECTED,
    UNSUPPORTED_PROTOCOL,
    UNSUPPORTED_PLATFORM_CHANNEL,
    SERIALIZATION_FAILED,
    DECRYPTION_FAILED,
    PAYLOAD_TOO_LARGE,
    RATE_LIMITED,
    CONFIG_INVALID;

    /** `INVALID_MAC` → `https://securebridge.dev/errors/invalid-mac` */
    val docsUrl: String
        get() = "https://securebridge.dev/errors/" + name.lowercase().replace('_', '-')
}

/** The one exception type thrown by the SDK: `{ code, message, docsUrl }`. */
class BridgeException(
    val code: ErrorCode,
    detail: String? = null,
) : Exception("[SB_${code.name}] ${detail ?: defaultMessage(code)}\nDocs: ${code.docsUrl}") {
    val docsUrl: String = code.docsUrl

    private companion object {
        fun defaultMessage(code: ErrorCode): String = when (code) {
            ErrorCode.INVALID_MAC -> "Message authentication failed."
            ErrorCode.INVALID_NONCE -> "Message nonce was already seen (possible replay)."
            ErrorCode.INVALID_TIMESTAMP -> "Message timestamp is outside the acceptance window."
            ErrorCode.INVALID_SEQUENCE -> "Message sequence number is not strictly increasing (possible replay)."
            ErrorCode.INVALID_SESSION -> "No ready session for this message."
            ErrorCode.SESSION_EXPIRED -> "Session expired due to inactivity."
            ErrorCode.SESSION_TERMINATED -> "Session terminated after repeated validation failures."
            ErrorCode.INVALID_ORIGIN -> "Message origin is not in the allowed origin list."
            ErrorCode.HANDSHAKE_FAILED -> "Handshake did not complete."
            ErrorCode.DOWNGRADE_DETECTED -> "Handshake transcript verification failed; possible downgrade attack."
            ErrorCode.TIMEOUT -> "Operation timed out."
            ErrorCode.DISCONNECTED -> "Bridge is disconnected."
            ErrorCode.UNSUPPORTED_PROTOCOL -> "No mutually supported protocol version."
            ErrorCode.UNSUPPORTED_PLATFORM_CHANNEL -> "Platform cannot provide an origin-bound message channel."
            ErrorCode.SERIALIZATION_FAILED -> "Message could not be serialized or parsed."
            ErrorCode.DECRYPTION_FAILED -> "Payload could not be decrypted."
            ErrorCode.PAYLOAD_TOO_LARGE -> "Message exceeds the maximum allowed size."
            ErrorCode.RATE_LIMITED -> "Message rate limit exceeded."
            ErrorCode.CONFIG_INVALID -> "Bridge configuration is invalid."
        }
    }
}
