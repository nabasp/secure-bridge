import { describe, expect, it } from 'vitest'
import { BridgeError, bridgeError, docsUrlFor, ERROR_CODES } from '../src/index'

describe('errors', () => {
  it('has the complete 20-code set', () => {
    expect(ERROR_CODES).toHaveLength(20)
  })

  it('every code produces a kebab-case docs url', () => {
    for (const code of ERROR_CODES) {
      const url = docsUrlFor(code)
      expect(url).toMatch(/^https:\/\/securebridge\.dev\/errors\/[a-z0-9-]+$/)
      const error = bridgeError(code)
      expect(error).toBeInstanceOf(BridgeError)
      expect(error.code).toBe(code)
      expect(error.docsUrl).toBe(url)
      expect(error.message).toContain(`[SB_${code}]`)
      expect(error.message).toContain(url)
    }
  })

  it('kebab conversion is correct for multi-word codes', () => {
    expect(docsUrlFor('UNSUPPORTED_PLATFORM_CHANNEL')).toBe(
      'https://securebridge.dev/errors/unsupported-platform-channel',
    )
  })
})
