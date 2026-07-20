package dev.securebridge.internal

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * javax.crypto-backed primitives: HmacSHA256, AES/GCM/NoPadding, and HKDF
 * per RFC 5869 (vector-tested). Key material stays in ByteArrays that are
 * zeroized on session end.
 */
internal object Crypto {
    private val secureRandom = SecureRandom()

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also(secureRandom::nextBytes)

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** Constant-time comparison (MessageDigest.isEqual is time-constant). */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray = hmacSha256(salt, ikm)

    fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val out = ByteArray(length)
        var previous = ByteArray(0)
        var generated = 0
        var counter = 1
        while (generated < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(previous)
            mac.update(info)
            mac.update(counter.toByte())
            previous = mac.doFinal()
            val take = minOf(previous.size, length - generated)
            previous.copyInto(out, generated, 0, take)
            generated += take
            counter += 1
        }
        return out
    }

    data class Aead(val ciphertext: ByteArray, val tag: ByteArray)

    fun aesGcmSeal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): Aead {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        val sealed = cipher.doFinal(plaintext)
        return Aead(
            ciphertext = sealed.copyOfRange(0, sealed.size - 16),
            tag = sealed.copyOfRange(sealed.size - 16, sealed.size),
        )
    }

    /** Returns null on authentication failure — no detail beyond that. */
    fun aesGcmOpen(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
        tag: ByteArray,
    ): ByteArray? = try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        cipher.doFinal(ciphertext + tag)
    } catch (_: Exception) {
        null
    }
}

/** Directional session keys. Never exposed through any public API. */
internal class SessionKeys(
    val mode: Int,
    val macW2N: ByteArray,
    val macN2W: ByteArray,
    val encW2N: ByteArray?,
    val encN2W: ByteArray?,
    val noncePrefix: ByteArray,
) {
    fun zeroize() {
        macW2N.fill(0)
        macN2W.fill(0)
        encW2N?.fill(0)
        encN2W?.fill(0)
    }

    companion object {
        private const val LABEL_MAC_W2N = "sb1 mac web->native"
        private const val LABEL_MAC_N2W = "sb1 mac native->web"
        private const val LABEL_ENC_W2N = "sb1 enc web->native"
        private const val LABEL_ENC_N2W = "sb1 enc native->web"
        private const val LABEL_NONCE_PREFIX = "sb1 nonce prefix"

        fun derive(
            clientRandom: ByteArray,
            serverRandom: ByteArray,
            keyMaterial: ByteArray,
            mode: Int,
        ): SessionKeys {
            val master = Crypto.hkdfExtract(clientRandom + serverRandom, keyMaterial)
            fun expand(label: String, length: Int) =
                Crypto.hkdfExpand(master, label.encodeToByteArray(), length)
            val keys = SessionKeys(
                mode = mode,
                macW2N = expand(LABEL_MAC_W2N, 32),
                macN2W = expand(LABEL_MAC_N2W, 32),
                encW2N = if (mode == 2) expand(LABEL_ENC_W2N, 32) else null,
                encN2W = if (mode == 2) expand(LABEL_ENC_N2W, 32) else null,
                noncePrefix = expand(LABEL_NONCE_PREFIX, 4),
            )
            master.fill(0)
            return keys
        }
    }
}
