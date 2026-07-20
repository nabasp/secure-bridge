package dev.securebridge.internal

import dev.securebridge.BridgeException
import dev.securebridge.ErrorCode
import org.json.JSONObject

/**
 * Bounded sliding-window replay protection. `check` is side-effect-free so
 * the pipeline can commit only after the MAC verifies.
 */
internal class ReplayWindow(private val windowMs: Long) {
    private var highestSeq = 0L
    private val seenNonces = LinkedHashMap<String, Long>()

    enum class Verdict { OK, TIMESTAMP, SEQUENCE, NONCE }

    fun check(seq: Long, nonce: String, timestamp: Long, now: Long): Verdict = when {
        kotlin.math.abs(now - timestamp) > windowMs -> Verdict.TIMESTAMP
        seq <= highestSeq -> Verdict.SEQUENCE
        seenNonces.containsKey(nonce) -> Verdict.NONCE
        else -> Verdict.OK
    }

    fun commit(seq: Long, nonce: String, timestamp: Long, now: Long) {
        if (seq > highestSeq) highestSeq = seq
        seenNonces[nonce] = timestamp
        val cutoff = now - windowMs
        val iterator = seenNonces.entries.iterator()
        while (iterator.hasNext()) {
            if (iterator.next().value < cutoff) iterator.remove()
        }
    }

    val size: Int get() = seenNonces.size
}

/**
 * Token-bucket rate limiter (DoS guard, on by default). `capacity` is the
 * burst size; it defaults to the refill rate but never below 1 so sub-1/s
 * rates (e.g. 5 handshakes/minute) still allow their burst through.
 */
internal class RateLimiter(
    private val refillPerSecond: Double,
    nowMs: Long,
    private val capacity: Double = maxOf(1.0, refillPerSecond),
) {
    private var tokens = capacity
    private var lastRefillMs = nowMs

    init {
        require(refillPerSecond > 0) { "rate limit must be positive" }
    }

    fun tryAcquire(nowMs: Long): Boolean {
        val elapsed = (nowMs - lastRefillMs).coerceAtLeast(0)
        tokens = minOf(capacity, tokens + elapsed * refillPerSecond / 1000.0)
        lastRefillMs = nowMs
        if (tokens >= 1.0) {
            tokens -= 1.0
            return true
        }
        return false
    }
}

internal data class SessionLimits(
    val timestampWindowMs: Long = 60_000,
    val maxMessageBytes: Int = 1024 * 1024,
    val rateLimitPerSecond: Double = 500.0,
    val maxConsecutiveFailures: Int = 10,
)

/**
 * Native-side session: seal (native → web) and open (web → native) in the
 * mandated validation order. Callers must serialize access (the SDK drives
 * this from a single-threaded dispatcher).
 */
internal class SecureSession(
    private val keysRef: SessionKeys,
    val sessionId: String,
    private val version: Long,
    val mode: Int,
    private val limits: SessionLimits = SessionLimits(),
    private val now: () -> Long = System::currentTimeMillis,
) {
    private companion object {
        const val REKEY_MESSAGE_LIMIT = 4294967296L // 2^32
        const val ENVELOPE_OVERHEAD_CHARS = 4096
    }

    private var keys: SessionKeys? = keysRef
    private val replay = ReplayWindow(limits.timestampWindowMs)
    private val limiter = RateLimiter(limits.rateLimitPerSecond, now())
    private var sendSeq = 0L
    var failureCount = 0
        private set
    var isClosed = false
        private set

    val needsRekey: Boolean get() = sendSeq >= REKEY_MESSAGE_LIMIT - 1

    fun seal(payloadJson: String): String {
        val sessionKeys = requireOpen()
        if (payloadJson.encodeToByteArray().size > limits.maxMessageBytes) {
            throw BridgeException(ErrorCode.PAYLOAD_TOO_LARGE)
        }
        if (sendSeq >= REKEY_MESSAGE_LIMIT) {
            throw BridgeException(ErrorCode.SESSION_EXPIRED, "Per-direction message cap reached; rekey required.")
        }
        val seq = ++sendSeq
        var header = EnvelopeHeader(
            version = version,
            sessionId = sessionId,
            messageId = uuid(),
            seq = seq,
            timestamp = now(),
            nonce = "",
        )
        var wirePayload = payloadJson
        if (mode == 2) {
            val nonceBytes = sessionKeys.noncePrefix + u64be(seq)
            header = header.copy(nonce = B64.encode(nonceBytes))
            val key = sessionKeys.encN2W ?: throw BridgeException(ErrorCode.INVALID_SESSION)
            val sealed = Crypto.aesGcmSeal(
                key,
                nonceBytes,
                Envelope.headerAad(header).encodeToByteArray(),
                payloadJson.encodeToByteArray(),
            )
            wirePayload = "{\"ct\":\"${B64.encode(sealed.ciphertext)}\",\"tag\":\"${B64.encode(sealed.tag)}\"}"
        } else {
            header = header.copy(nonce = B64.encode(Crypto.randomBytes(12)))
        }
        val mac = Crypto.hmacSha256(
            sessionKeys.macN2W,
            Envelope.encodeMacInput(header, wirePayload).encodeToByteArray(),
        )
        return Envelope.encode(header, B64.encode(mac), wirePayload)
    }

    data class Opened(val header: EnvelopeHeader, val payloadJson: String)

    fun open(raw: String): Opened {
        requireOpen()
        // 1. Cheap size guard before parsing.
        if (raw.length > limits.maxMessageBytes + ENVELOPE_OVERHEAD_CHARS) {
            throw BridgeException(ErrorCode.PAYLOAD_TOO_LARGE)
        }
        // 2. Rate limit — a flood must not terminate the session.
        val nowMs = now()
        if (!limiter.tryAcquire(nowMs)) {
            throw BridgeException(ErrorCode.RATE_LIMITED)
        }
        try {
            return validate(raw, nowMs)
        } catch (e: BridgeException) {
            recordFailure()
            throw e
        }
    }

    private fun validate(raw: String, nowMs: Long): Opened {
        val sessionKeys = requireOpen()
        val decoded = Envelope.decode(raw)
        val header = decoded.header
        if (header.sessionId != sessionId || header.version != version) {
            throw BridgeException(ErrorCode.INVALID_SESSION)
        }
        // 3. Exact payload size, still before any crypto.
        if (decoded.payloadJson.encodeToByteArray().size > limits.maxMessageBytes) {
            throw BridgeException(ErrorCode.PAYLOAD_TOO_LARGE)
        }
        // 4. Timestamp / replay checks (no state changes until the MAC verifies).
        when (replay.check(header.seq, header.nonce, header.timestamp, nowMs)) {
            ReplayWindow.Verdict.TIMESTAMP -> throw BridgeException(ErrorCode.INVALID_TIMESTAMP)
            ReplayWindow.Verdict.SEQUENCE -> throw BridgeException(ErrorCode.INVALID_SEQUENCE)
            ReplayWindow.Verdict.NONCE -> throw BridgeException(ErrorCode.INVALID_NONCE)
            ReplayWindow.Verdict.OK -> Unit
        }
        // 5. HMAC, constant-time.
        val macBytes = B64.decode(decoded.mac)
        val expected = Crypto.hmacSha256(sessionKeys.macW2N, decoded.macInput.encodeToByteArray())
        if (macBytes == null || macBytes.size != 32 || !Crypto.constantTimeEquals(expected, macBytes)) {
            throw BridgeException(ErrorCode.INVALID_MAC)
        }
        replay.commit(header.seq, header.nonce, header.timestamp, nowMs)

        // 6. Decrypt (Mode 2 only).
        var payloadJson = decoded.payloadJson
        if (mode == 2) {
            payloadJson = decrypt(sessionKeys, header, decoded.payloadJson)
        }
        failureCount = 0
        return Opened(header, payloadJson)
    }

    private fun decrypt(sessionKeys: SessionKeys, header: EnvelopeHeader, wirePayload: String): String {
        val expectedNonce = B64.encode(sessionKeys.noncePrefix + u64be(header.seq))
        if (header.nonce != expectedNonce) throw BridgeException(ErrorCode.DECRYPTION_FAILED)
        val ct: ByteArray?
        val tag: ByteArray?
        try {
            val obj = JSONObject(wirePayload)
            ct = (obj.opt("ct") as? String)?.let(B64::decode)
            tag = (obj.opt("tag") as? String)?.let(B64::decode)
        } catch (_: Exception) {
            throw BridgeException(ErrorCode.DECRYPTION_FAILED)
        }
        if (ct == null || tag == null || tag.size != 16) {
            throw BridgeException(ErrorCode.DECRYPTION_FAILED)
        }
        val key = sessionKeys.encW2N ?: throw BridgeException(ErrorCode.INVALID_SESSION)
        val nonceBytes = B64.decode(header.nonce) ?: throw BridgeException(ErrorCode.DECRYPTION_FAILED)
        val plaintext = Crypto.aesGcmOpen(
            key,
            nonceBytes,
            Envelope.headerAad(header).encodeToByteArray(),
            ct,
            tag,
        ) ?: throw BridgeException(ErrorCode.DECRYPTION_FAILED)
        return plaintext.decodeToString()
    }

    private fun recordFailure() {
        failureCount += 1
        if (failureCount >= limits.maxConsecutiveFailures) {
            close()
            throw BridgeException(ErrorCode.SESSION_TERMINATED)
        }
    }

    private fun requireOpen(): SessionKeys =
        keys?.takeUnless { isClosed } ?: throw BridgeException(ErrorCode.INVALID_SESSION)

    /** End the session and zeroize key material. */
    fun close() {
        if (isClosed) return
        isClosed = true
        keys?.zeroize()
        keys = null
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
