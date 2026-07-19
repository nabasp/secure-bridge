import { describe, expect, it, vi } from 'vitest'
import {
  NativeHandshake,
  SecureSession,
  WebHandshake,
  type CryptoProvider,
  type SessionLimits,
} from '../src/index'
import { nodeProvider } from './helpers/node-provider'

async function makePair(
  mode: 1 | 2,
  opts?: {
    limits?: Partial<SessionLimits>
    now?: () => number
    provider?: CryptoProvider<Uint8Array>
  },
) {
  const provider = opts?.provider ?? nodeProvider
  const web = new WebHandshake(provider)
  const native = new NativeHandshake(provider, { mode })
  const handshake = await native.receiveConnect(web.begin())
  const webFinished = await web.receiveHandshake(handshake)
  const { finishedRaw, readyRaw, result: nativeResult } = await native.receiveFinished(webFinished)
  await web.receiveFinished(finishedRaw)
  const webResult = web.complete(readyRaw)

  const common = {
    version: 1,
    mode,
    ...(opts?.limits ? { limits: opts.limits } : {}),
    ...(opts?.now ? { now: opts.now } : {}),
  }
  const webSession = new SecureSession({
    provider,
    keys: webResult.keys,
    sessionId: webResult.sessionId,
    role: 'web',
    ...common,
  })
  const nativeSession = new SecureSession({
    provider,
    keys: nativeResult.keys,
    sessionId: nativeResult.sessionId,
    role: 'native',
    ...common,
  })
  return { webSession, nativeSession }
}

describe.each([1, 2] as const)('SecureSession mode %d', (mode) => {
  it('round-trips payloads in both directions', async () => {
    const { webSession, nativeSession } = await makePair(mode)
    const wire = await webSession.seal('{"event":"ready","n":1}')
    const opened = await nativeSession.open(wire)
    expect(opened.payloadJson).toBe('{"event":"ready","n":1}')
    expect(opened.header.seq).toBe(1)

    const reply = await nativeSession.seal('"pong"')
    const openedReply = await webSession.open(reply)
    expect(openedReply.payloadJson).toBe('"pong"')
  })

  it('rejects any tampered byte with INVALID_MAC', async () => {
    const { webSession, nativeSession } = await makePair(mode)
    const wire = await webSession.seal('{"amount":500}')
    // flip one char inside the payload region (last 10 chars before closing brace)
    const idx = wire.length - 5
    const flipped = wire.slice(0, idx) + (wire[idx] === '0' ? '1' : '0') + wire.slice(idx + 1)
    if (flipped !== wire) {
      await expect(nativeSession.open(flipped)).rejects.toMatchObject({
        // Tampering can also break canonical parsing; both are rejections pre-callback.
        code: expect.stringMatching(/^(INVALID_MAC|SERIALIZATION_FAILED|DECRYPTION_FAILED)$/),
      })
    }
    // untampered still passes afterwards
    await expect(nativeSession.open(wire)).resolves.toBeDefined()
  })

  it('rejects an exact replay with INVALID_SEQUENCE', async () => {
    const { webSession, nativeSession } = await makePair(mode)
    const wire = await webSession.seal('"hi"')
    await nativeSession.open(wire)
    await expect(nativeSession.open(wire)).rejects.toMatchObject({ code: 'INVALID_SEQUENCE' })
  })

  it('rejects reflection (echoing a message back to its sender)', async () => {
    const { webSession } = await makePair(mode)
    const wire = await webSession.seal('"hello"')
    // The web session receives its own message: wrong direction key → INVALID_MAC
    await expect(webSession.open(wire)).rejects.toMatchObject({ code: 'INVALID_MAC' })
  })

  it('rejects stale timestamps with INVALID_TIMESTAMP', async () => {
    let clock = 1_000_000
    const { webSession, nativeSession } = await makePair(mode, { now: () => clock })
    const wire = await webSession.seal('"old"')
    clock += 61_000
    await expect(nativeSession.open(wire)).rejects.toMatchObject({ code: 'INVALID_TIMESTAMP' })
  })

  it('enforces the size limit before any crypto work', async () => {
    const provider: CryptoProvider<Uint8Array> = {
      ...nodeProvider,
      hmacVerify: vi.fn(nodeProvider.hmacVerify.bind(nodeProvider)),
      aesGcmOpen: vi.fn(nodeProvider.aesGcmOpen.bind(nodeProvider)),
    }
    const { webSession, nativeSession } = await makePair(mode, {
      provider,
      limits: { maxMessageBytes: 64 },
    })
    // the handshake itself verifies transcript MACs; only count from here on
    vi.mocked(provider.hmacVerify).mockClear()
    vi.mocked(provider.aesGcmOpen).mockClear()
    await expect(webSession.seal(`"${'x'.repeat(100)}"`)).rejects.toMatchObject({
      code: 'PAYLOAD_TOO_LARGE',
    })
    // craft an oversized raw directly — receiver must reject before verify/decrypt
    const big = '{"protocol":"SB1"' + ' '.repeat(70_000) + '}'
    await expect(nativeSession.open(big)).rejects.toMatchObject({ code: 'PAYLOAD_TOO_LARGE' })
    expect(provider.hmacVerify).not.toHaveBeenCalled()
    expect(provider.aesGcmOpen).not.toHaveBeenCalled()
  })

  it('rate-limits inbound messages without terminating the session', async () => {
    const { webSession, nativeSession } = await makePair(mode, {
      limits: { rateLimitPerSecond: 2, maxConsecutiveFailures: 3 },
      now: () => 1_000_000,
    })
    const w1 = await webSession.seal('"a"')
    const w2 = await webSession.seal('"b"')
    const w3 = await webSession.seal('"c"')
    await nativeSession.open(w1)
    await nativeSession.open(w2)
    await expect(nativeSession.open(w3)).rejects.toMatchObject({ code: 'RATE_LIMITED' })
    await expect(nativeSession.open(w3)).rejects.toMatchObject({ code: 'RATE_LIMITED' })
    await expect(nativeSession.open(w3)).rejects.toMatchObject({ code: 'RATE_LIMITED' })
    expect(nativeSession.isClosed).toBe(false)
  })

  it('terminates after consecutive validation failures', async () => {
    const { webSession, nativeSession } = await makePair(mode, {
      limits: { maxConsecutiveFailures: 3 },
    })
    const wire = await webSession.seal('"x"')
    await nativeSession.open(wire)
    await expect(nativeSession.open(wire)).rejects.toMatchObject({ code: 'INVALID_SEQUENCE' })
    await expect(nativeSession.open(wire)).rejects.toMatchObject({ code: 'INVALID_SEQUENCE' })
    await expect(nativeSession.open(wire)).rejects.toMatchObject({ code: 'SESSION_TERMINATED' })
    expect(nativeSession.isClosed).toBe(true)
    await expect(nativeSession.open(wire)).rejects.toMatchObject({ code: 'INVALID_SESSION' })
  })

  it('a success resets the failure counter', async () => {
    const { webSession, nativeSession } = await makePair(mode, {
      limits: { maxConsecutiveFailures: 3 },
    })
    const w1 = await webSession.seal('"1"')
    await nativeSession.open(w1)
    await expect(nativeSession.open(w1)).rejects.toBeDefined()
    await expect(nativeSession.open(w1)).rejects.toBeDefined()
    expect(nativeSession.failureCount).toBe(2)
    const w2 = await webSession.seal('"2"')
    await nativeSession.open(w2)
    expect(nativeSession.failureCount).toBe(0)
  })

  it('refuses to operate after close (keys zeroized)', async () => {
    const { webSession } = await makePair(mode)
    webSession.close()
    await expect(webSession.seal('"x"')).rejects.toMatchObject({ code: 'INVALID_SESSION' })
  })
})

describe('SecureSession mode 2 specifics', () => {
  it('uses counter-based nonces: prefix || seq', async () => {
    const { webSession, nativeSession } = await makePair(2)
    const w1 = await webSession.seal('"a"')
    const w2 = await webSession.seal('"b"')
    const n1 = (JSON.parse(w1) as { nonce: string }).nonce
    const n2 = (JSON.parse(w2) as { nonce: string }).nonce
    expect(n1).not.toBe(n2)
    // Same 4-byte prefix (6 base64 chars cover the first 4.5 bytes)
    expect(n1.slice(0, 5)).toBe(n2.slice(0, 5))
    await nativeSession.open(w1)
    await nativeSession.open(w2)
  })

  it('payload is ciphertext on the wire', async () => {
    const { webSession } = await makePair(2)
    const wire = await webSession.seal('{"secret":"hunter2"}')
    expect(wire).not.toContain('hunter2')
    const payload = (JSON.parse(wire) as { payload: { ct: string; tag: string } }).payload
    expect(typeof payload.ct).toBe('string')
    expect(typeof payload.tag).toBe('string')
  })

  it('rejects header (AAD) tampering with a code, not details', async () => {
    const { webSession, nativeSession } = await makePair(2)
    const wire = await webSession.seal('"x"')
    const tampered = wire.replace('"seq":1', '"seq":2')
    const error = await nativeSession.open(tampered).catch((e: unknown) => e)
    expect(error).toMatchObject({
      code: expect.stringMatching(/^(INVALID_MAC|DECRYPTION_FAILED)$/),
    })
    expect((error as Error).message).not.toContain('hunter')
  })
})

describe('concurrency', () => {
  it('racing duplicate messages cannot both pass replay protection', async () => {
    const { webSession, nativeSession } = await makePair(1)
    const wire = await webSession.seal('"racy"')
    // fire both opens without awaiting in between: without per-session
    // serialization both would pass the side-effect-free replay check
    const results = await Promise.allSettled([nativeSession.open(wire), nativeSession.open(wire)])
    const fulfilled = results.filter((r) => r.status === 'fulfilled')
    const rejected = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected')
    expect(fulfilled).toHaveLength(1)
    expect(rejected).toHaveLength(1)
    expect(rejected[0]!.reason).toMatchObject({ code: 'INVALID_SEQUENCE' })
  })

  it('concurrent seals produce strictly increasing seq in send order', async () => {
    const { webSession, nativeSession } = await makePair(1)
    const wires = await Promise.all([
      webSession.seal('"a"'),
      webSession.seal('"b"'),
      webSession.seal('"c"'),
    ])
    const seqs = wires.map((w) => (JSON.parse(w) as { seq: number }).seq)
    expect(seqs).toEqual([1, 2, 3])
    for (const wire of wires) await nativeSession.open(wire)
  })
})
