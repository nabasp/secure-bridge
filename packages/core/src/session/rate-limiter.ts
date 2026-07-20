/**
 * Token-bucket rate limiter (DoS guard, on by default).
 *
 * `capacity` is the burst size and defaults to the per-second rate but never
 * below 1 — a sub-1/s refill rate (e.g. 5 handshakes/minute ≈ 0.083/s) must
 * still allow its burst of attempts through.
 */
export class RateLimiter {
  private readonly refillPerSecond: number
  private readonly capacity: number
  private tokens: number
  private lastRefillMs: number

  constructor(refillPerSecond: number, nowMs: number, capacity?: number) {
    if (!(refillPerSecond > 0)) throw new RangeError('rate limit must be positive')
    this.refillPerSecond = refillPerSecond
    this.capacity = capacity ?? Math.max(1, refillPerSecond)
    this.tokens = this.capacity
    this.lastRefillMs = nowMs
  }

  tryAcquire(nowMs: number): boolean {
    const elapsed = Math.max(0, nowMs - this.lastRefillMs)
    this.tokens = Math.min(this.capacity, this.tokens + (elapsed * this.refillPerSecond) / 1000)
    this.lastRefillMs = nowMs
    if (this.tokens >= 1) {
      this.tokens -= 1
      return true
    }
    return false
  }
}
