import { describe, expect, it } from 'vitest'
import { toBase64 } from '../src/index'
import { deriveRawKeys, hkdfExpand, hkdfExtract } from './helpers/node-provider'

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

function fromHex(text: string): Uint8Array {
  const out = new Uint8Array(text.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16)
  return out
}

describe('HKDF-SHA256 (RFC 5869)', () => {
  // RFC 5869 Appendix A, Test Case 1
  it('matches test case 1', () => {
    const ikm = fromHex('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b')
    const salt = fromHex('000102030405060708090a0b0c')
    const infoBytes = fromHex('f0f1f2f3f4f5f6f7f8f9')
    const prk = hkdfExtract(salt, ikm)
    expect(hex(prk)).toBe('077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5')
    const okm = hkdfExpand(prk, infoBytes, 42)
    expect(hex(okm)).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    )
  })

  it('directional keys are distinct', () => {
    const raw = deriveRawKeys({
      clientRandom: new Uint8Array(32).fill(1),
      serverRandom: new Uint8Array(32).fill(2),
      keyMaterial: new Uint8Array(32).fill(3),
    })
    const all = [raw.macW2N, raw.macN2W, raw.encW2N, raw.encN2W].map(toBase64)
    expect(new Set(all).size).toBe(4)
    expect(raw.noncePrefix).toHaveLength(4)
  })
})
