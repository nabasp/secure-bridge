/**
 * Byte helpers with zero runtime dependencies, usable in any JS environment
 * (browser, Node, JSC). Base64 is implemented locally: `btoa`/`Buffer` are
 * not universally available and this must stay platform-free.
 */

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

const B64_LOOKUP: Int16Array = (() => {
  const table = new Int16Array(128).fill(-1)
  for (let i = 0; i < B64_ALPHABET.length; i++) table[B64_ALPHABET.charCodeAt(i)] = i
  return table
})()

export function toBase64(bytes: Uint8Array): string {
  let out = ''
  let i = 0
  for (; i + 2 < bytes.length; i += 3) {
    const n =
      ((bytes[i] as number) << 16) | ((bytes[i + 1] as number) << 8) | (bytes[i + 2] as number)
    out +=
      B64_ALPHABET.charAt((n >> 18) & 63) +
      B64_ALPHABET.charAt((n >> 12) & 63) +
      B64_ALPHABET.charAt((n >> 6) & 63) +
      B64_ALPHABET.charAt(n & 63)
  }
  const rest = bytes.length - i
  if (rest === 1) {
    const n = (bytes[i] as number) << 16
    out += B64_ALPHABET.charAt((n >> 18) & 63) + B64_ALPHABET.charAt((n >> 12) & 63) + '=='
  } else if (rest === 2) {
    const n = ((bytes[i] as number) << 16) | ((bytes[i + 1] as number) << 8)
    out +=
      B64_ALPHABET.charAt((n >> 18) & 63) +
      B64_ALPHABET.charAt((n >> 12) & 63) +
      B64_ALPHABET.charAt((n >> 6) & 63) +
      '='
  }
  return out
}

/** Strict base64 decode; returns null on any malformed input. */
export function fromBase64(text: string): Uint8Array | null {
  if (text.length % 4 !== 0) return null
  let padding = 0
  if (text.endsWith('==')) padding = 2
  else if (text.endsWith('=')) padding = 1
  const chars = text.length - padding
  const out = new Uint8Array((text.length / 4) * 3 - padding)
  let outPos = 0
  let buffer = 0
  let bits = 0
  for (let i = 0; i < chars; i++) {
    const code = text.charCodeAt(i)
    const value = code < 128 ? (B64_LOOKUP[code] as number) : -1
    if (value < 0) return null
    buffer = (buffer << 6) | value
    bits += 6
    if (bits >= 8) {
      bits -= 8
      if (outPos >= out.length) return null
      out[outPos++] = (buffer >> bits) & 0xff
    }
  }
  // Reject non-canonical padding bits (e.g. "AB==" vs "AA==" ambiguity is fine,
  // but trailing non-zero bits are not canonical base64).
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) return null
  return outPos === out.length ? out : null
}

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder('utf-8', { fatal: true })

export function utf8Encode(text: string): Uint8Array {
  return textEncoder.encode(text)
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes)
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0
  for (const p of parts) total += p.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

/** Big-endian 64-bit unsigned encoding of a safe integer. */
export function u64be(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError('u64be requires a non-negative safe integer')
  }
  const out = new Uint8Array(8)
  const view = new DataView(out.buffer)
  view.setBigUint64(0, BigInt(value))
  return out
}

/**
 * Constant-time byte comparison. Providers should prefer their platform's
 * native verify primitives; this is the fallback contract.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= (a[i] as number) ^ (b[i] as number)
  return diff === 0
}

export function byteLengthUtf8(text: string): number {
  return textEncoder.encode(text).length
}
