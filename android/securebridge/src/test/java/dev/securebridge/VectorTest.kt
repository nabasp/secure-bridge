package dev.securebridge

import dev.securebridge.internal.B64
import dev.securebridge.internal.Crypto
import dev.securebridge.internal.Envelope
import dev.securebridge.internal.EnvelopeHeader
import dev.securebridge.internal.HandshakeMessages
import dev.securebridge.internal.ReplayWindow
import dev.securebridge.internal.SessionKeys
import dev.securebridge.internal.u64be
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.File

/**
 * Cross-platform test-vector parity (Kotlin side). The same JSON files are
 * asserted byte-exact by vitest (TS) and XCTest (Swift); CI fails if any
 * platform diverges.
 */
class VectorTest {
    private fun vectors(name: String): JSONObject {
        val candidates = listOf(
            File("../../protocol-spec/test-vectors/$name"),
            File("../../../protocol-spec/test-vectors/$name"),
        )
        val file = candidates.firstOrNull(File::exists)
            ?: error("test vectors not found from ${File(".").absolutePath}")
        return JSONObject(file.readText())
    }

    private fun b64(text: String): ByteArray =
        requireNotNull(B64.decode(text)) { "vector contains invalid base64" }

    @Test
    fun hkdfDerivesAllKeys() {
        val cases = vectors("hkdf.json").getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val expected = case.getJSONObject("expected")
            val keys = SessionKeys.derive(
                clientRandom = b64(case.getString("clientRandom")),
                serverRandom = b64(case.getString("serverRandom")),
                keyMaterial = b64(case.getString("keyMaterial")),
                mode = 2,
            )
            assertEquals(expected.getString("kMacW2N"), B64.encode(keys.macW2N))
            assertEquals(expected.getString("kMacN2W"), B64.encode(keys.macN2W))
            assertEquals(expected.getString("kEncW2N"), B64.encode(keys.encW2N!!))
            assertEquals(expected.getString("kEncN2W"), B64.encode(keys.encN2W!!))
            assertEquals(expected.getString("noncePrefix"), B64.encode(keys.noncePrefix))
            // master is checked implicitly: all five outputs derive from it
        }
    }

    @Test
    fun envelopeMacMatchesCanonicalBytes() {
        val cases = vectors("envelope-mac.json").getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val headerJson = case.getJSONObject("header")
            val header = EnvelopeHeader(
                version = headerJson.getLong("version"),
                sessionId = headerJson.getString("sessionId"),
                messageId = headerJson.getString("messageId"),
                seq = headerJson.getLong("seq"),
                timestamp = headerJson.getLong("timestamp"),
                nonce = headerJson.getString("nonce"),
            )
            val payloadJson = case.getString("payloadJson")
            val macInput = Envelope.encodeMacInput(header, payloadJson)
            assertEquals(case.getString("macInput"), macInput)
            val mac = Crypto.hmacSha256(b64(case.getString("kMac")), macInput.encodeToByteArray())
            assertEquals(case.getString("expectedMac"), B64.encode(mac))
            assertEquals(case.getString("wire"), Envelope.encode(header, B64.encode(mac), payloadJson))
            // decode round-trips the exact payload bytes
            val decoded = Envelope.decode(case.getString("wire"))
            assertEquals(payloadJson, decoded.payloadJson)
            assertEquals(macInput, decoded.macInput)
        }
    }

    @Test
    fun aesGcmMatchesNonceAadCtTag() {
        val cases = vectors("aes-gcm.json").getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val headerJson = case.getJSONObject("header")
            val header = EnvelopeHeader(
                version = headerJson.getLong("version"),
                sessionId = headerJson.getString("sessionId"),
                messageId = headerJson.getString("messageId"),
                seq = headerJson.getLong("seq"),
                timestamp = headerJson.getLong("timestamp"),
                nonce = headerJson.getString("nonce"),
            )
            val nonce = b64(case.getString("noncePrefix")) + u64be(case.getLong("counter"))
            assertEquals(case.getString("nonce"), B64.encode(nonce))
            val aad = Envelope.headerAad(header)
            assertEquals(case.getString("aad"), aad)
            val sealed = Crypto.aesGcmSeal(
                key = b64(case.getString("key")),
                nonce = nonce,
                aad = aad.encodeToByteArray(),
                plaintext = case.getString("plaintext").encodeToByteArray(),
            )
            assertEquals(case.getString("expectedCiphertext"), B64.encode(sealed.ciphertext))
            assertEquals(case.getString("expectedTag"), B64.encode(sealed.tag))
            val opened = Crypto.aesGcmOpen(
                key = b64(case.getString("key")),
                nonce = nonce,
                aad = aad.encodeToByteArray(),
                ciphertext = sealed.ciphertext,
                tag = sealed.tag,
            )
            assertNotNull(opened)
            assertArrayEquals(case.getString("plaintext").encodeToByteArray(), opened)
        }
    }

    @Test
    fun handshakeTranscriptMacs() {
        val cases = vectors("handshake-transcript.json").getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val connectRaw = case.getString("connect")
            val handshakeRaw = case.getString("handshake")
            val connect = HandshakeMessages.decodeConnect(connectRaw)
            val handshakeJson = JSONObject(handshakeRaw)
            val keys = SessionKeys.derive(
                clientRandom = b64(connect.clientRandom),
                serverRandom = b64(handshakeJson.getString("serverRandom")),
                keyMaterial = b64(handshakeJson.getString("keyMaterial")),
                mode = case.getInt("mode"),
            )
            val transcript = connectRaw.encodeToByteArray() + handshakeRaw.encodeToByteArray()
            val webMac = Crypto.hmacSha256(keys.macW2N, transcript)
            val nativeMac = Crypto.hmacSha256(keys.macN2W, transcript)
            assertEquals(case.getString("expectedWebFinishedMac"), B64.encode(webMac))
            assertEquals(case.getString("expectedNativeFinishedMac"), B64.encode(nativeMac))
            assertEquals(case.getString("webFinished"), HandshakeMessages.encodeFinished(B64.encode(webMac)))
            assertEquals(
                case.getString("nativeFinished"),
                HandshakeMessages.encodeFinished(B64.encode(nativeMac)),
            )
        }
    }

    @Test
    fun replayWindowDecisions() {
        val cases = vectors("replay-window.json").getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val case = cases.getJSONObject(i)
            val window = ReplayWindow(case.getLong("windowMs"))
            val steps = case.getJSONArray("steps")
            for (j in 0 until steps.length()) {
                val step = steps.getJSONObject(j)
                val verdict = window.check(
                    step.getLong("seq"),
                    step.getString("nonce"),
                    step.getLong("timestamp"),
                    step.getLong("now"),
                )
                val expected = when (step.getString("expect")) {
                    "accept" -> ReplayWindow.Verdict.OK
                    "timestamp" -> ReplayWindow.Verdict.TIMESTAMP
                    "sequence" -> ReplayWindow.Verdict.SEQUENCE
                    "nonce" -> ReplayWindow.Verdict.NONCE
                    else -> error("unknown verdict in vector")
                }
                assertEquals("case ${case.getString("name")} step $j", expected, verdict)
                if (verdict == ReplayWindow.Verdict.OK) {
                    window.commit(
                        step.getLong("seq"),
                        step.getString("nonce"),
                        step.getLong("timestamp"),
                        step.getLong("now"),
                    )
                }
            }
        }
    }
}
