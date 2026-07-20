package dev.securebridge.internal

/**
 * Local base64 (RFC 4648, strict): java.util.Base64 needs API 26 and
 * android.util.Base64 is unavailable in plain-JVM unit tests. Strict
 * decoding (canonical padding bits) matches the reference implementation.
 */
internal object B64 {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private val LOOKUP = IntArray(128) { -1 }.also { table ->
        ALPHABET.forEachIndexed { index, char -> table[char.code] = index }
    }

    fun encode(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size + 2) / 3 * 4)
        var i = 0
        while (i + 2 < bytes.size) {
            val n = (bytes[i].toInt() and 0xff shl 16) or
                (bytes[i + 1].toInt() and 0xff shl 8) or
                (bytes[i + 2].toInt() and 0xff)
            out.append(ALPHABET[n shr 18 and 63])
            out.append(ALPHABET[n shr 12 and 63])
            out.append(ALPHABET[n shr 6 and 63])
            out.append(ALPHABET[n and 63])
            i += 3
        }
        when (bytes.size - i) {
            1 -> {
                val n = bytes[i].toInt() and 0xff shl 16
                out.append(ALPHABET[n shr 18 and 63]).append(ALPHABET[n shr 12 and 63]).append("==")
            }
            2 -> {
                val n = (bytes[i].toInt() and 0xff shl 16) or (bytes[i + 1].toInt() and 0xff shl 8)
                out.append(ALPHABET[n shr 18 and 63]).append(ALPHABET[n shr 12 and 63])
                out.append(ALPHABET[n shr 6 and 63]).append('=')
            }
        }
        return out.toString()
    }

    /** Strict decode; null on malformed or non-canonical input. */
    fun decode(text: String): ByteArray? {
        if (text.length % 4 != 0) return null
        val padding = when {
            text.endsWith("==") -> 2
            text.endsWith("=") -> 1
            else -> 0
        }
        val chars = text.length - padding
        val out = ByteArray(text.length / 4 * 3 - padding)
        var outPos = 0
        var buffer = 0
        var bits = 0
        for (index in 0 until chars) {
            val code = text[index].code
            val value = if (code < 128) LOOKUP[code] else -1
            if (value < 0) return null
            buffer = buffer shl 6 or value
            bits += 6
            if (bits >= 8) {
                bits -= 8
                if (outPos >= out.size) return null
                out[outPos++] = (buffer shr bits and 0xff).toByte()
            }
        }
        if (bits > 0 && buffer and ((1 shl bits) - 1) != 0) return null
        return if (outPos == out.size) out else null
    }
}

internal fun u64be(value: Long): ByteArray {
    require(value >= 0) { "u64be requires a non-negative value" }
    val out = ByteArray(8)
    for (i in 0 until 8) out[7 - i] = (value ushr (8 * i) and 0xff).toByte()
    return out
}
