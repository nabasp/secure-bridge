import { describe, expect, it } from 'vitest'
import { SDK_NAME } from '../src/index'

describe('@secure-bridge/web', () => {
  it('builds', () => {
    expect(SDK_NAME).toBe('@secure-bridge/web')
  })
})
