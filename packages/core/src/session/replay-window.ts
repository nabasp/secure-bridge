/**
 * Bounded sliding-window replay protection.
 *
 * - Timestamps outside the acceptance window are rejected.
 * - Sequence numbers must be strictly increasing per direction (gaps are
 *   tolerated; repeats and decreases are rejected).
 * - Nonces seen inside the window are rejected; entries older than the
 *   window are evicted, which bounds memory (an unbounded "all nonces ever"
 *   set is forbidden by the spec).
 *
 * `check` is side-effect-free so callers can enforce the cheapest-first
 * validation order and only `commit` after the MAC verifies — otherwise a
 * forger could poison the sequence tracking with unauthenticated messages.
 */

export type ReplayVerdict = 'ok' | 'timestamp' | 'sequence' | 'nonce'

export class ReplayWindow {
  private readonly windowMs: number
  private highestSeq = 0
  private readonly seenNonces = new Map<string, number>()

  constructor(windowMs: number) {
    this.windowMs = windowMs
  }

  check(seq: number, nonce: string, timestamp: number, now: number): ReplayVerdict {
    if (Math.abs(now - timestamp) > this.windowMs) return 'timestamp'
    if (seq <= this.highestSeq) return 'sequence'
    if (this.seenNonces.has(nonce)) return 'nonce'
    return 'ok'
  }

  commit(seq: number, nonce: string, timestamp: number, now: number): void {
    if (seq > this.highestSeq) this.highestSeq = seq
    this.seenNonces.set(nonce, timestamp)
    this.evict(now)
  }

  private evict(now: number): void {
    const cutoff = now - this.windowMs
    for (const [nonce, ts] of this.seenNonces) {
      if (ts < cutoff) this.seenNonces.delete(nonce)
    }
  }

  get size(): number {
    return this.seenNonces.size
  }
}
