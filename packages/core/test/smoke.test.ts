import { describe, expect, it } from 'vitest'
import { PROTOCOL_ID } from '../src/index'

describe('@secure-bridge/core', () => {
  it('exports the protocol identifier', () => {
    expect(PROTOCOL_ID).toBe('SB1')
  })
})
