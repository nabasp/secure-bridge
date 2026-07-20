import { describe, expect, it, vi } from 'vitest'
import { createBridgeWithChannel, type Bridge } from '../src/bridge'
import { createChannelPair, MockNativeHost, type MockHostOptions } from './helpers/mock-host'
import type { BridgeError, SessionState } from '@secure-bridge/core'

async function connectedBridge<T = unknown>(hostOptions: MockHostOptions = {}) {
  const pair = createChannelPair()
  const host = new MockNativeHost(pair.native, hostOptions)
  const bridge = createBridgeWithChannel<T>(() => Promise.resolve(pair.web))
  await bridge.connect()
  return { bridge, host, pair }
}

function nextMessage<T>(bridge: Bridge<T>): Promise<T> {
  return new Promise((resolve) => {
    const off = bridge.onMessage((message) => {
      off()
      resolve(message)
    })
  })
}

function nextError(bridge: Bridge<never>): Promise<BridgeError>
function nextError<T>(bridge: Bridge<T>): Promise<BridgeError>
function nextError<T>(bridge: Bridge<T>): Promise<BridgeError> {
  return new Promise((resolve) => {
    const off = bridge.onError((error) => {
      off()
      resolve(error)
    })
  })
}

const flush = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 20))

describe.each([1, 2] as const)('bridge over mock channel (mode %d)', (mode) => {
  it('connects, walks the state machine, and reports ready', async () => {
    const pair = createChannelPair()
    new MockNativeHost(pair.native, { mode })
    const bridge = createBridgeWithChannel(() => Promise.resolve(pair.web))
    const states: SessionState[] = []
    bridge.onStateChange((state) => states.push(state))
    const readyFired = vi.fn()
    const connectFired = vi.fn()
    bridge.onReady(readyFired)
    bridge.onConnect(connectFired)

    expect(bridge.state).toBe('idle')
    await bridge.connect()
    expect(bridge.state).toBe('ready')
    expect(states).toEqual(['connecting', 'handshaking', 'ready'])
    expect(readyFired).toHaveBeenCalledOnce()
    expect(connectFired).toHaveBeenCalledOnce()
  })

  it('send() delivers to the native host', async () => {
    const { bridge, host } = await connectedBridge({ mode })
    bridge.send({ event: 'hello', n: 1 })
    await flush()
    expect(host.received).toEqual([{ event: 'hello', n: 1 }])
  })

  it('request() resolves with the host response', async () => {
    const { bridge } = await connectedBridge<{ event: string; reply?: string }>({
      mode,
      onData: (data) => ({ ...(data as object), reply: 'from-native' }),
    })
    const response = await bridge.request({ event: 'getUser' })
    expect(response).toEqual({ event: 'getUser', reply: 'from-native' })
  })

  it('receives unsolicited native messages via onMessage', async () => {
    const { bridge, host } = await connectedBridge({ mode })
    const incoming = nextMessage(bridge)
    await host.sendFrame({ t: 'DATA', d: { push: true } })
    expect(await incoming).toEqual({ push: true })
  })

  it('request() times out with TIMEOUT when the host never responds', async () => {
    const { bridge } = await connectedBridge({ mode, respondToRequests: false })
    await expect(bridge.request({ q: 1 }, { timeoutMs: 50 })).rejects.toMatchObject({
      code: 'TIMEOUT',
    })
  })

  it('request() rejects with DISCONNECTED when the bridge is not ready', async () => {
    const bridge = createBridgeWithChannel(() => Promise.resolve(null))
    await expect(bridge.request({ q: 1 })).rejects.toMatchObject({ code: 'DISCONNECTED' })
  })

  it('a tampered/injected raw envelope is rejected with INVALID_MAC and never reaches onMessage', async () => {
    const { bridge, host } = await connectedBridge({ mode })
    const messages: unknown[] = []
    bridge.onMessage((message) => messages.push(message))
    const errorPromise = nextError(bridge)

    // forge an envelope that is canonically valid but not authenticated
    const forged =
      '{"protocol":"SB1","version":1,"sessionId":"00000000-0000-4000-8000-000000000000",' +
      '"messageId":"00000000-0000-4000-8000-000000000001","seq":1,"timestamp":' +
      String(Date.now()) +
      ',"nonce":"AAAAAAAAAAAAAAAA","mac":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",' +
      '"payload":{"t":"DATA","d":{"evil":true}}}'
    host.injectRaw(forged)
    const error = await errorPromise
    // sessionId mismatch is INVALID_SESSION; same-session forgeries are INVALID_MAC
    expect(['INVALID_MAC', 'INVALID_SESSION']).toContain(error.code)
    expect(messages).toEqual([])
    expect(bridge.state).toBe('ready')
  })

  it('replayed envelopes are rejected', async () => {
    const { bridge, host, pair } = await connectedBridge({ mode })
    const first = nextMessage(bridge)
    await host.sendFrame({ t: 'DATA', d: 'one' })
    await first
    const wire = pair.native.sent[pair.native.sent.length - 1] as string
    const errorPromise = nextError(bridge)
    host.injectRaw(wire) // exact replay
    const error = await errorPromise
    expect(error.code).toBe('INVALID_SEQUENCE')
  })

  it('disconnect() is clean: state closed, no reconnect, pending rejected', async () => {
    const { bridge } = await connectedBridge({ mode })
    const disconnected = vi.fn()
    bridge.onDisconnect(disconnected)
    const pendingRequest = bridge.request({ q: 'never' }).catch((e: BridgeError) => e.code)
    bridge.disconnect()
    expect(bridge.state).toBe('closed')
    expect(disconnected).toHaveBeenCalledOnce()
    expect(await pendingRequest).toBe('DISCONNECTED')
    await flush()
    expect(bridge.state).toBe('closed')
  })

  it('responds to native PING with PONG', async () => {
    const { host, pair } = await connectedBridge({ mode })
    const sentBefore = pair.web.sent.length
    await host.sendFrame({ t: 'PING' })
    await flush()
    expect(pair.web.sent.length).toBeGreaterThan(sentBefore)
    expect(host.rejected).toEqual([])
  })
})

describe('connection failures', () => {
  it('reports a teaching error when no native host is present', async () => {
    const bridge = createBridgeWithChannel(() => Promise.resolve(null))
    const error = await bridge.connect().catch((e: BridgeError) => e)
    expect((error as BridgeError).code).toBe('HANDSHAKE_FAILED')
    expect((error as BridgeError).message).toContain('attach')
    expect((error as BridgeError).message).toContain('allowedOrigins')
    expect(bridge.state).toBe('closed')
  })

  it('connect() rejects with INSECURE_CONTEXT when crypto.subtle is unavailable', async () => {
    const realCrypto = globalThis.crypto
    // Simulate a non-secure context (e.g. http://10.0.2.2): crypto exists for
    // getRandomValues but subtle is undefined.
    vi.stubGlobal('crypto', { getRandomValues: realCrypto.getRandomValues.bind(realCrypto) })
    try {
      let factoryCalls = 0
      const bridge = createBridgeWithChannel(() => {
        factoryCalls += 1
        return Promise.resolve(null)
      })
      const error = await bridge.connect().catch((e: BridgeError) => e)
      expect((error as BridgeError).code).toBe('INSECURE_CONTEXT')
      // guard fires before any channel discovery or state transition
      expect(factoryCalls).toBe(0)
      expect(bridge.state).toBe('idle')
    } finally {
      vi.stubGlobal('crypto', realCrypto)
    }
  })

  it('connect() is idempotent while in flight', async () => {
    const pair = createChannelPair()
    new MockNativeHost(pair.native)
    let factoryCalls = 0
    const bridge = createBridgeWithChannel(() => {
      factoryCalls += 1
      return Promise.resolve(pair.web)
    })
    await Promise.all([bridge.connect(), bridge.connect(), bridge.connect()])
    expect(factoryCalls).toBe(1)
    expect(bridge.state).toBe('ready')
  })
})

describe('auto-reconnect', () => {
  async function until(cond: () => boolean, ms = 4000): Promise<void> {
    const start = Date.now()
    while (!cond()) {
      if (Date.now() - start > ms) throw new Error('condition not met in time')
      await new Promise((resolve) => setTimeout(resolve, 10))
    }
  }

  it('reconnects with a fresh handshake after session termination and presents the resumption token', async () => {
    const pair = createChannelPair()
    const host = new MockNativeHost(pair.native, { issueResumptionTokens: true })
    const bridge = createBridgeWithChannel(() => Promise.resolve(pair.web))
    await bridge.connect()
    expect(host.issuedTokens).toHaveLength(1)

    // Terminate the web-side session: replay a valid native message until
    // the consecutive-failure threshold (10) trips.
    await host.sendFrame({ t: 'DATA', d: 'seed' })
    const validWire = pair.native.sent[pair.native.sent.length - 1] as string
    for (let i = 0; i < 10; i++) {
      host.injectRaw(validWire)
      await new Promise((resolve) => setTimeout(resolve, 1))
    }
    await until(() => bridge.state === 'closed')

    // Auto-reconnect kicks in (~300 ms backoff) and runs a fresh handshake.
    await until(() => bridge.state === 'ready')
    expect(host.issuedTokens).toHaveLength(2)
    expect(host.consumedTokens).toEqual([host.issuedTokens[0]])
    // the new session works
    const response = await bridge.request({ after: 'reconnect' })
    expect(response).toEqual({ after: 'reconnect' })
    bridge.disconnect()
  })
})

describe('security surface', () => {
  it('the public API exposes no security-relevant options or key material', async () => {
    const api = await import('../src/index')
    // createBridge + detectNativeHost + error helpers only — no channel
    // internals, no provider, no way to pass origins/mode/limits from web
    expect(Object.keys(api).sort()).toEqual([
      'BridgeError',
      'createBridge',
      'detectNativeHost',
      'isBridgeError',
    ])
  })
})
