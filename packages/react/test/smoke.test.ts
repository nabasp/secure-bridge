import { describe, expect, it } from 'vitest'
import { SDK_NAME } from '../src/index'

describe('@secure-bridge/react', () => {
  it('builds', () => {
    expect(SDK_NAME).toBe('@secure-bridge/react')
  })
})
