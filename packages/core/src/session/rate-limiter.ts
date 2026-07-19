/**
 * Token-bucket rate limiter (DoS guard, on by default).
 * Capacity equals the per-second limit; refill is continuous.
 */
export class RateLimiter {
  private readonly perSecond: number
  private tokens: number
  private lastRefillMs: number

  constructor(perSecond: number, nowMs: number) {
    if (!(perSecond > 0)) throw new RangeError('rate limit must be positive')
    this.perSecond = perSecond
    this.tokens = perSecond
    this.lastRefillMs = nowMs
  }

  tryAcquire(nowMs: number): boolean {
    const elapsed = Math.max(0, nowMs - this.lastRefillMs)
    this.tokens = Math.min(this.perSecond, this.tokens + (elapsed * this.perSecond) / 1000)
    this.lastRefillMs = nowMs
    if (this.tokens >= 1) {
      this.tokens -= 1
      return true
    }
    return false
  }
}
