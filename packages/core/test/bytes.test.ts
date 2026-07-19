import { describe, expect, it } from 'vitest'
import { constantTimeEqual, fromBase64, toBase64, u64be, utf8Encode } from '../src/index'

describe('base64', () => {
  it('round-trips all lengths', () => {
    for (let len = 0; len <= 66; len++) {
      const bytes = new Uint8Array(len).map((_, i) => (i * 37 + len) & 0xff)
      const encoded = toBase64(bytes)
      expect(fromBase64(encoded)).toEqual(bytes)
    }
  })

  it('matches known values', () => {
    expect(toBase64(utf8Encode('hello'))).toBe('aGVsbG8=')
    expect(toBase64(new Uint8Array([0]))).toBe('AA==')
    expect(toBase64(new Uint8Array())).toBe('')
  })

  it('rejects malformed input', () => {
    expect(fromBase64('a')).toBeNull() // bad length
    expect(fromBase64('a===')).toBeNull()
    expect(fromBase64('ab!d')).toBeNull() // bad char
    expect(fromBase64('AB==')).toBeNull() // non-canonical padding bits
    expect(fromBase64('aGVsbG8')).toBeNull() // missing padding
  })
})

describe('u64be', () => {
  it('encodes big-endian', () => {
    expect(u64be(0)).toEqual(new Uint8Array(8))
    expect(u64be(1)).toEqual(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 1]))
    expect(u64be(0x0102030405)).toEqual(new Uint8Array([0, 0, 0, 1, 2, 3, 4, 5]))
  })

  it('rejects negatives and non-integers', () => {
    expect(() => u64be(-1)).toThrow(RangeError)
    expect(() => u64be(1.5)).toThrow(RangeError)
  })
})

describe('constantTimeEqual', () => {
  it('compares correctly', () => {
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true)
    expect(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false)
    expect(constantTimeEqual(new Uint8Array([1]), new Uint8Array([1, 2]))).toBe(false)
  })
})
