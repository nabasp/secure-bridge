package dev.securebridge.internal

import dev.securebridge.BridgeException
import dev.securebridge.ErrorCode
import org.json.JSONArray
import org.json.JSONObject

/**
 * Handshake control messages + the native-role state machine.
 *
 *   web → native   CONNECT   { supportedVersions, clientRandom [, resumptionToken] }
 *   native → web   HANDSHAKE { chosenVersion, mode, serverRandom, sessionId, keyMaterial }
 *   web → native   FINISHED  { transcriptMac }   keyed with k_mac_w2n
 *   native → web   FINISHED  { transcriptMac }   keyed with k_mac_n2w
 *   native → web   READY     [{ resumptionToken }]
 *
 * The transcript MAC covers the raw bytes of CONNECT + HANDSHAKE (including
 * the full supportedVersions list); a mismatch aborts with DOWNGRADE_DETECTED.
 */
internal object HandshakeMessages {
    private val ID_RE = Regex("^[A-Za-z0-9-]{1,64}$")
    private val B64_RE = Regex("^[A-Za-z0-9+/]+={0,2}$")

    const val SUPPORTED_VERSION = 1L

    data class Connect(
        val supportedVersions: List<Long>,
        val clientRandom: String,
        val resumptionToken: String?,
    )

    fun encodeConnect(msg: Connect): String {
        val versions = msg.supportedVersions.joinToString(",")
        val resumption = msg.resumptionToken?.let { ",\"resumptionToken\":\"$it\"" } ?: ""
        return "{\"type\":\"CONNECT\",\"protocol\":\"SB1\"" +
            ",\"supportedVersions\":[$versions],\"clientRandom\":\"${msg.clientRandom}\"$resumption}"
    }

    fun encodeHandshake(
        chosenVersion: Long,
        mode: Int,
        serverRandom: String,
        sessionId: String,
        keyMaterial: String,
    ): String =
        "{\"type\":\"HANDSHAKE\",\"chosenVersion\":$chosenVersion,\"mode\":$mode" +
            ",\"serverRandom\":\"$serverRandom\",\"sessionId\":\"$sessionId\"" +
            ",\"keyMaterial\":\"$keyMaterial\"}"

    fun encodeFinished(transcriptMac: String): String =
        "{\"type\":\"FINISHED\",\"transcriptMac\":\"$transcriptMac\"}"

    fun encodeReady(resumptionToken: String?): String =
        if (resumptionToken == null) "{\"type\":\"READY\"}"
        else "{\"type\":\"READY\",\"resumptionToken\":\"$resumptionToken\"}"

    fun peekType(raw: String): String? = try {
        val obj = JSONObject(raw)
        if (obj.opt("type") is String) obj.getString("type") else null
    } catch (_: Exception) {
        null
    }

    private fun isB64(value: String, decodedBytes: Int? = null): Boolean {
        if (!B64_RE.matches(value)) return false
        if (decodedBytes != null && value.length != (decodedBytes + 2) / 3 * 4) return false
        return true
    }

    fun decodeConnect(raw: String): Connect {
        val obj = parse(raw, "CONNECT")
        val versionsJson = obj.opt("supportedVersions") as? JSONArray
            ?: throw malformed("CONNECT")
        if (versionsJson.length() == 0 || versionsJson.length() > 16) throw malformed("CONNECT")
        val versions = mutableListOf<Long>()
        for (i in 0 until versionsJson.length()) {
            val value = versionsJson.opt(i)
            if (value !is Int && value !is Long) throw malformed("CONNECT")
            val version = (value as Number).toLong()
            if (version < 1) throw malformed("CONNECT")
            versions.add(version)
        }
        val clientRandom = obj.opt("clientRandom") as? String ?: throw malformed("CONNECT")
        val token = obj.opt("resumptionToken") as? String
        if (obj.opt("protocol") != "SB1" || !isB64(clientRandom, 32) ||
            (obj.has("resumptionToken") && (token == null || !isB64(token)))
        ) {
            throw malformed("CONNECT")
        }
        val msg = Connect(versions, clientRandom, token)
        if (encodeConnect(msg) != raw) {
            throw BridgeException(ErrorCode.HANDSHAKE_FAILED, "CONNECT message encoding is not canonical.")
        }
        return msg
    }

    fun decodeFinished(raw: String): String {
        val obj = parse(raw, "FINISHED")
        val mac = obj.opt("transcriptMac") as? String ?: throw malformed("FINISHED")
        if (!isB64(mac, 32)) throw malformed("FINISHED")
        if (encodeFinished(mac) != raw) {
            throw BridgeException(ErrorCode.HANDSHAKE_FAILED, "FINISHED message encoding is not canonical.")
        }
        return mac
    }

    private fun parse(raw: String, expectedType: String): JSONObject {
        val obj = try {
            JSONObject(raw)
        } catch (_: Exception) {
            throw malformed(expectedType)
        }
        if (obj.opt("type") != expectedType) {
            throw BridgeException(ErrorCode.HANDSHAKE_FAILED, "Expected $expectedType message.")
        }
        return obj
    }

    private fun malformed(type: String) =
        BridgeException(ErrorCode.HANDSHAKE_FAILED, "Malformed $type message.")
}

/** Native-role handshake state machine. */
internal class NativeHandshake(
    private val mode: Int,
    private val onResumptionToken: ((String) -> Unit)? = null,
    private val issueResumptionToken: (() -> String)? = null,
) {
    private enum class State { CREATED, HANDSHAKE_SENT, COMPLETE, FAILED }

    internal data class Result(
        val sessionId: String,
        val version: Long,
        val mode: Int,
        val keys: SessionKeys,
        val finishedRaw: String,
        val readyRaw: String,
    )

    private var state = State.CREATED
    private var connectRaw = ""
    private var handshakeRaw = ""
    private var keys: SessionKeys? = null
    private var sessionId = ""
    private var version = HandshakeMessages.SUPPORTED_VERSION

    fun receiveConnect(raw: String): String {
        if (state != State.CREATED) fail("CONNECT received in unexpected state.")
        val msg = HandshakeMessages.decodeConnect(raw)
        if (!msg.supportedVersions.contains(HandshakeMessages.SUPPORTED_VERSION)) {
            state = State.FAILED
            throw BridgeException(ErrorCode.UNSUPPORTED_PROTOCOL)
        }
        msg.resumptionToken?.let { onResumptionToken?.invoke(it) }
        connectRaw = raw
        sessionId = uuid()
        val serverRandom = Crypto.randomBytes(32)
        val keyMaterial = Crypto.randomBytes(32)
        handshakeRaw = HandshakeMessages.encodeHandshake(
            chosenVersion = version,
            mode = mode,
            serverRandom = B64.encode(serverRandom),
            sessionId = sessionId,
            keyMaterial = B64.encode(keyMaterial),
        )
        val clientRandom = B64.decode(msg.clientRandom)
            ?: fail("CONNECT clientRandom is not valid base64.")
        keys = SessionKeys.derive(clientRandom, serverRandom, keyMaterial, mode)
        keyMaterial.fill(0)
        state = State.HANDSHAKE_SENT
        return handshakeRaw
    }

    fun receiveFinished(raw: String): Result {
        val sessionKeys = keys
        if (state != State.HANDSHAKE_SENT || sessionKeys == null) {
            fail("FINISHED received in unexpected state.")
        }
        val receivedMac = HandshakeMessages.decodeFinished(raw)
        val transcript = connectRaw.encodeToByteArray() + handshakeRaw.encodeToByteArray()
        val expected = Crypto.hmacSha256(sessionKeys.macW2N, transcript)
        val received = B64.decode(receivedMac)
        if (received == null || !Crypto.constantTimeEquals(expected, received)) {
            state = State.FAILED
            throw BridgeException(ErrorCode.DOWNGRADE_DETECTED)
        }
        val nativeMac = Crypto.hmacSha256(sessionKeys.macN2W, transcript)
        state = State.COMPLETE
        return Result(
            sessionId = sessionId,
            version = version,
            mode = mode,
            keys = sessionKeys,
            finishedRaw = HandshakeMessages.encodeFinished(B64.encode(nativeMac)),
            readyRaw = HandshakeMessages.encodeReady(issueResumptionToken?.invoke()),
        )
    }

    private fun fail(message: String): Nothing {
        state = State.FAILED
        throw BridgeException(ErrorCode.HANDSHAKE_FAILED, message)
    }

    private fun uuid(): String {
        val bytes = Crypto.randomBytes(16)
        bytes[6] = (bytes[6].toInt() and 0x0f or 0x40).toByte()
        bytes[8] = (bytes[8].toInt() and 0x3f or 0x80).toByte()
        val hex = bytes.joinToString("") { "%02x".format(it) }
        return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-" +
            "${hex.substring(16, 20)}-${hex.substring(20)}"
    }
}
