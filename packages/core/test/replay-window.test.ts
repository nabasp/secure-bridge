import { describe, expect, it } from 'vitest'
import { RateLimiter, ReplayWindow } from '../src/index'

describe('ReplayWindow', () => {
  it('accepts strictly increasing sequences and tolerates gaps', () => {
    const window = new ReplayWindow(60_000)
    expect(window.check(1, 'n1', 1000, 1000)).toBe('ok')
    window.commit(1, 'n1', 1000, 1000)
    expect(window.check(5, 'n5', 1100, 1100)).toBe('ok') // gap allowed
    window.commit(5, 'n5', 1100, 1100)
    expect(window.check(5, 'n6', 1200, 1200)).toBe('sequence') // repeat
    expect(window.check(3, 'n3', 1200, 1200)).toBe('sequence') // decrease
  })

  it('rejects seen nonces within the window', () => {
    const window = new ReplayWindow(60_000)
    window.commit(1, 'nonce-a', 1000, 1000)
    expect(window.check(2, 'nonce-a', 1100, 1100)).toBe('nonce')
  })

  it('rejects timestamps outside the window (past and future)', () => {
    const window = new ReplayWindow(60_000)
    expect(window.check(1, 'n', 100_000, 200_000)).toBe('timestamp')
    expect(window.check(1, 'n', 300_000, 200_000)).toBe('timestamp')
    expect(window.check(1, 'n', 150_000, 200_000)).toBe('ok')
  })

  it('evicts entries older than the window (bounded memory)', () => {
    const window = new ReplayWindow(1_000)
    for (let i = 1; i <= 100; i++) {
      window.commit(i, `n${i}`, i * 100, i * 100)
    }
    // At now=10_000, only entries with ts >= 9_000 remain
    expect(window.size).toBeLessThanOrEqual(11)
  })
})

describe('RateLimiter', () => {
  it('allows up to the limit per second and refills over time', () => {
    const limiter = new RateLimiter(5, 0)
    for (let i = 0; i < 5; i++) expect(limiter.tryAcquire(0)).toBe(true)
    expect(limiter.tryAcquire(0)).toBe(false)
    expect(limiter.tryAcquire(200)).toBe(true) // 1 token refilled
    expect(limiter.tryAcquire(200)).toBe(false)
    expect(limiter.tryAcquire(1200)).toBe(true) // fully refilled
  })
})

describe('RateLimiter sub-1/s rates (handshake limiter regression)', () => {
  it('allows the full burst for per-minute rates', () => {
    // 5 attempts/minute = 0.083/s refill with a burst capacity of 5
    const limiter = new RateLimiter(5 / 60, 0, 5)
    for (let i = 0; i < 5; i++) expect(limiter.tryAcquire(0)).toBe(true)
    expect(limiter.tryAcquire(0)).toBe(false)
    expect(limiter.tryAcquire(12_000)).toBe(true) // one token refilled after 12s
  })

  it('defaults capacity to at least 1 for tiny rates', () => {
    const limiter = new RateLimiter(0.05, 0)
    expect(limiter.tryAcquire(0)).toBe(true) // must never be permanently locked
    expect(limiter.tryAcquire(0)).toBe(false)
  })
})
