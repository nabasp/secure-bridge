package dev.securebridge

import dev.securebridge.internal.B64
import dev.securebridge.internal.Crypto
import dev.securebridge.internal.Envelope
import dev.securebridge.internal.EnvelopeHeader
import dev.securebridge.internal.SecureSession
import dev.securebridge.internal.SessionKeys
import dev.securebridge.internal.SessionLimits
import dev.securebridge.internal.u64be
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Native-side session pipeline tests. A minimal "web sender" is simulated by
 * sealing envelopes with the w2n keys directly.
 */
class SessionTest {
    private var clock = 1_720_000_000_000L

    private fun keys(mode: Int) = SessionKeys.derive(
        clientRandom = ByteArray(32) { 1 },
        serverRandom = ByteArray(32) { 2 },
        keyMaterial = ByteArray(32) { 3 },
        mode = mode,
    )

    private fun session(mode: Int, limits: SessionLimits = SessionLimits()) = SecureSession(
        keysRef = keys(mode),
        sessionId = SESSION_ID,
        version = 1,
        mode = mode,
        limits = limits,
        now = { clock },
    )

    /** Seal a w2n envelope the way the web SDK would. */
    private fun webSeal(mode: Int, seq: Long, payloadJson: String, tamper: ((String) -> String)? = null): String {
        val k = keys(mode)
        var header = EnvelopeHeader(
            version = 1,
            sessionId = SESSION_ID,
            messageId = "00000000-0000-4000-8000-%012d".format(seq),
            seq = seq,
            timestamp = clock,
            nonce = "",
        )
        var wirePayload = payloadJson
        if (mode == 2) {
            val nonce = k.noncePrefix + u64be(seq)
            header = header.copy(nonce = B64.encode(nonce))
            val sealed = Crypto.aesGcmSeal(
                k.encW2N!!,
                nonce,
                Envelope.headerAad(header).encodeToByteArray(),
                payloadJson.encodeToByteArray(),
            )
            wirePayload = "{\"ct\":\"${B64.encode(sealed.ciphertext)}\",\"tag\":\"${B64.encode(sealed.tag)}\"}"
        } else {
            header = header.copy(nonce = B64.encode(Crypto.randomBytes(12)))
        }
        val mac = Crypto.hmacSha256(k.macW2N, Envelope.encodeMacInput(header, wirePayload).encodeToByteArray())
        val wire = Envelope.encode(header, B64.encode(mac), wirePayload)
        return tamper?.invoke(wire) ?: wire
    }

    private fun assertCode(code: ErrorCode, block: () -> Unit) {
        try {
            block()
            fail("expected BridgeException $code")
        } catch (e: BridgeException) {
            assertEquals(code, e.code)
        }
    }

    @Test
    fun roundTripsBothModes() {
        for (mode in listOf(1, 2)) {
            val s = session(mode)
            val opened = s.open(webSeal(mode, 1, """{"event":"ready"}"""))
            assertEquals("""{"event":"ready"}""", opened.payloadJson)
            // and native → web sealing produces a decodable envelope
            val out = s.seal("""{"pong":true}""")
            val decoded = Envelope.decode(out)
            assertEquals(SESSION_ID, decoded.header.sessionId)
            if (mode == 2) {
                assertFalse(out.contains("pong"))
                assertTrue(JSONObject(decoded.payloadJson).has("ct"))
            }
        }
    }

    @Test
    fun tamperedByteFailsMac() {
        for (mode in listOf(1, 2)) {
            val s = session(mode)
            val wire = webSeal(mode, 1, """{"amount":500}""")
            val idx = wire.length - 5
            val flipped = StringBuilder(wire).also {
                it.setCharAt(idx, if (wire[idx] == '0') '1' else '0')
            }.toString()
            try {
                s.open(flipped)
                fail("tampered envelope accepted")
            } catch (e: BridgeException) {
                assertTrue(
                    e.code == ErrorCode.INVALID_MAC ||
                        e.code == ErrorCode.SERIALIZATION_FAILED ||
                        e.code == ErrorCode.DECRYPTION_FAILED,
                )
            }
        }
    }

    @Test
    fun replayIsRejected() {
        val s = session(1)
        val wire = webSeal(1, 1, "\"hi\"")
        s.open(wire)
        assertCode(ErrorCode.INVALID_SEQUENCE) { s.open(wire) }
    }

    @Test
    fun staleTimestampRejected() {
        val s = session(1)
        val wire = webSeal(1, 1, "\"old\"")
        clock += 61_000
        assertCode(ErrorCode.INVALID_TIMESTAMP) { s.open(wire) }
    }

    @Test
    fun oversizedRejectedBeforeParsing() {
        val s = session(1, SessionLimits(maxMessageBytes = 64))
        assertCode(ErrorCode.PAYLOAD_TOO_LARGE) { s.seal("\"" + "x".repeat(100) + "\"") }
        assertCode(ErrorCode.PAYLOAD_TOO_LARGE) { s.open("{" + " ".repeat(70_000) + "}") }
    }

    @Test
    fun rateLimitDoesNotTerminate() {
        val s = session(1, SessionLimits(rateLimitPerSecond = 2.0, maxConsecutiveFailures = 3))
        s.open(webSeal(1, 1, "\"a\""))
        s.open(webSeal(1, 2, "\"b\""))
        val third = webSeal(1, 3, "\"c\"")
        repeat(3) { assertCode(ErrorCode.RATE_LIMITED) { s.open(third) } }
        assertFalse(s.isClosed)
    }

    @Test
    fun consecutiveFailuresTerminate() {
        val s = session(1, SessionLimits(maxConsecutiveFailures = 3))
        val wire = webSeal(1, 1, "\"x\"")
        s.open(wire)
        assertCode(ErrorCode.INVALID_SEQUENCE) { s.open(wire) }
        assertCode(ErrorCode.INVALID_SEQUENCE) { s.open(wire) }
        assertCode(ErrorCode.SESSION_TERMINATED) { s.open(wire) }
        assertTrue(s.isClosed)
        assertCode(ErrorCode.INVALID_SESSION) { s.open(wire) }
    }

    @Test
    fun successResetsFailureCounter() {
        val s = session(1, SessionLimits(maxConsecutiveFailures = 3))
        val w1 = webSeal(1, 1, "\"1\"")
        s.open(w1)
        assertCode(ErrorCode.INVALID_SEQUENCE) { s.open(w1) }
        assertCode(ErrorCode.INVALID_SEQUENCE) { s.open(w1) }
        assertEquals(2, s.failureCount)
        s.open(webSeal(1, 2, "\"2\""))
        assertEquals(0, s.failureCount)
    }

    @Test
    fun wrongSessionIdRejected() {
        val s = session(1)
        val wire = webSeal(1, 1, "\"x\"").replace(SESSION_ID, "ffffffff-0000-4000-8000-000000000000")
        // MAC would also fail, but session check comes first (cheapest-first order)
        assertCode(ErrorCode.INVALID_SESSION) { s.open(wire) }
    }

    @Test
    fun closedSessionZeroizesAndRefuses() {
        val s = session(2)
        s.close()
        assertCode(ErrorCode.INVALID_SESSION) { s.seal("\"x\"") }
    }

    private companion object {
        const val SESSION_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"
    }
}

class RateLimiterTest {
    @org.junit.Test
    fun subOnePerSecondRatesAllowTheirBurst() {
        // 5 attempts/minute: refill 0.083/s, burst capacity 5 — the handshake
        // limiter regression (capacity < 1 locked out ALL handshakes)
        val limiter = dev.securebridge.internal.RateLimiter(5.0 / 60.0, 0L, 5.0)
        repeat(5) { org.junit.Assert.assertTrue(limiter.tryAcquire(0L)) }
        org.junit.Assert.assertFalse(limiter.tryAcquire(0L))
        org.junit.Assert.assertTrue(limiter.tryAcquire(12_000L))
    }
}
