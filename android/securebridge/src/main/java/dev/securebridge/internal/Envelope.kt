package dev.securebridge.internal

import dev.securebridge.BridgeException
import dev.securebridge.ErrorCode
import org.json.JSONObject

/**
 * Canonical envelope serialization — mirrors the reference implementation
 * byte for byte (see protocol-spec/SPEC.md and the shared test vectors).
 * The envelope text is built by hand in fixed key order; on receive the
 * header is re-built from parsed fields and byte-compared against the
 * received text, rejecting any non-canonical encoding. Payload bytes are
 * spliced verbatim (opaque).
 */
internal data class EnvelopeHeader(
    val version: Long,
    val sessionId: String,
    val messageId: String,
    val seq: Long,
    val timestamp: Long,
    val nonce: String,
)

internal data class DecodedEnvelope(
    val header: EnvelopeHeader,
    val mac: String,
    val payloadJson: String,
    val macInput: String,
)

internal object Envelope {
    private val ID_RE = Regex("^[A-Za-z0-9-]{1,64}$")
    private val B64_RE = Regex("^[A-Za-z0-9+/]*={0,2}$")
    private const val PAYLOAD_SEP = "\",\"payload\":"

    private fun isCanonicalId(value: String) = ID_RE.matches(value)
    private fun isBase64Field(value: String, maxLen: Int) =
        value.length <= maxLen && B64_RE.matches(value)

    private fun headerPrefix(header: EnvelopeHeader): String =
        "{\"protocol\":\"SB1\",\"version\":${header.version}" +
            ",\"sessionId\":\"${header.sessionId}\",\"messageId\":\"${header.messageId}\"" +
            ",\"seq\":${header.seq},\"timestamp\":${header.timestamp}" +
            ",\"nonce\":\"${header.nonce}\",\"mac\":\""

    /** AAD for Mode 2: header fields as a standalone canonical JSON object. */
    fun headerAad(header: EnvelopeHeader): String =
        "{\"protocol\":\"SB1\",\"version\":${header.version}" +
            ",\"sessionId\":\"${header.sessionId}\",\"messageId\":\"${header.messageId}\"" +
            ",\"seq\":${header.seq},\"timestamp\":${header.timestamp}" +
            ",\"nonce\":\"${header.nonce}\"}"

    private fun assertHeader(header: EnvelopeHeader) {
        if (header.version < 0 || header.seq < 0 || header.timestamp < 0 ||
            !isCanonicalId(header.sessionId) || !isCanonicalId(header.messageId) ||
            !isBase64Field(header.nonce, 24)
        ) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "Envelope header fields are not canonical.")
        }
    }

    fun encodeMacInput(header: EnvelopeHeader, payloadJson: String): String {
        assertHeader(header)
        return headerPrefix(header) + PAYLOAD_SEP + payloadJson + "}"
    }

    fun encode(header: EnvelopeHeader, mac: String, payloadJson: String): String {
        assertHeader(header)
        if (!isBase64Field(mac, 44)) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "MAC field is not canonical base64.")
        }
        return headerPrefix(header) + mac + PAYLOAD_SEP + payloadJson + "}"
    }

    fun decode(raw: String): DecodedEnvelope {
        val obj = try {
            JSONObject(raw)
        } catch (_: Exception) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "Envelope is not valid JSON.")
        }
        val header: EnvelopeHeader
        val mac: String
        try {
            if (obj.getString("protocol") != "SB1" || !obj.has("payload")) {
                throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "Envelope fields are missing or malformed.")
            }
            header = EnvelopeHeader(
                version = obj.getLong("version"),
                sessionId = obj.getString("sessionId"),
                messageId = obj.getString("messageId"),
                seq = obj.getLong("seq"),
                timestamp = obj.getLong("timestamp"),
                nonce = obj.getString("nonce"),
            )
            mac = obj.getString("mac")
        } catch (e: BridgeException) {
            throw e
        } catch (_: Exception) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "Envelope fields are missing or malformed.")
        }
        if (header.version < 0 || header.seq < 0 || header.timestamp < 0 ||
            !isCanonicalId(header.sessionId) || !isCanonicalId(header.messageId) ||
            !isBase64Field(header.nonce, 24) || !isBase64Field(mac, 44)
        ) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "Envelope fields are missing or malformed.")
        }

        val prefix = headerPrefix(header)
        if (!raw.startsWith(prefix)) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "Envelope encoding is not canonical.")
        }
        val macEnd = prefix.length + mac.length
        if (macEnd + PAYLOAD_SEP.length > raw.length ||
            raw.substring(prefix.length, macEnd) != mac ||
            raw.substring(macEnd, macEnd + PAYLOAD_SEP.length) != PAYLOAD_SEP ||
            !raw.endsWith("}")
        ) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED, "Envelope encoding is not canonical.")
        }
        val payloadJson = raw.substring(macEnd + PAYLOAD_SEP.length, raw.length - 1)
        return DecodedEnvelope(
            header = header,
            mac = mac,
            payloadJson = payloadJson,
            macInput = prefix + PAYLOAD_SEP + payloadJson + "}",
        )
    }
}
