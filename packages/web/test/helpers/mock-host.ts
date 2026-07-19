/**
 * In-memory channel pair + scripted native host for integration tests.
 * The host runs the real core protocol (NativeHandshake + SecureSession)
 * over the WebCrypto provider, mirroring what the Kotlin/Swift SDKs do.
 */
import {
  NativeHandshake,
  SecureSession,
  decodeFrame,
  encodeFrame,
  isBridgeError,
  peekType,
  toBase64,
  type Frame,
  type ProtocolMode,
} from '@secure-bridge/core'
import { webCryptoProvider } from '../../src/provider'
import type { PlatformChannel } from '../../src/channel'

interface Endpoint extends PlatformChannel {
  /** deliver a raw string to this endpoint's listeners */
  receive(data: string): void
  readonly sent: string[]
  closed: boolean
}

export interface ChannelPair {
  web: Endpoint
  native: Endpoint
}

/** Two linked endpoints; whatever one sends, the other receives (async microtask). */
export function createChannelPair(): ChannelPair {
  function makeEndpoint(): Endpoint {
    const listeners = new Set<(data: string) => void>()
    const endpoint: Endpoint = {
      sent: [],
      closed: false,
      send(data: string) {
        endpoint.sent.push(data)
        // synchronous delivery: fake timers stub queueMicrotask, which makes
        // queued deliveries racy in tests; the handlers are async anyway
        peer(endpoint).receive(data)
      },
      onMessage(listener) {
        listeners.add(listener)
        return () => listeners.delete(listener)
      },
      close() {
        endpoint.closed = true
        listeners.clear()
      },
      receive(data: string) {
        for (const listener of [...listeners]) listener(data)
      },
    }
    return endpoint
  }
  const web = makeEndpoint()
  const native = makeEndpoint()
  const peer = (self: Endpoint): Endpoint => (self === web ? native : web)
  return { web, native }
}

export interface MockHostOptions {
  mode?: ProtocolMode
  issueResumptionTokens?: boolean
  /** intercept application data; return a value to respond to requests */
  onData?: (data: unknown) => unknown
  /** set false to swallow requests (for timeout tests) */
  respondToRequests?: boolean
}

/** Scripted native peer. Echoes requests back (`{re}` responses) by default. */
export class MockNativeHost {
  readonly rejected: string[] = []
  readonly received: unknown[] = []
  readonly consumedTokens: string[] = []
  readonly issuedTokens: string[] = []
  private handshake: NativeHandshake<CryptoKey> | null = null
  private session: SecureSession<CryptoKey> | null = null
  private readonly channel: Endpoint
  private readonly options: MockHostOptions

  constructor(channel: Endpoint, options: MockHostOptions = {}) {
    this.channel = channel
    this.options = options
    channel.onMessage((raw) => {
      void this.handleRaw(raw)
    })
  }

  get mode(): ProtocolMode {
    return this.options.mode ?? 1
  }

  private async handleRaw(raw: string): Promise<void> {
    try {
      const type = peekType(raw)
      if (type === 'CONNECT') {
        this.session?.close()
        this.session = null
        this.handshake = new NativeHandshake(webCryptoProvider, {
          mode: this.mode,
          onResumptionToken: (token) => {
            this.consumedTokens.push(token)
            return true
          },
          ...(this.options.issueResumptionTokens === true
            ? {
                issueResumptionToken: () => {
                  const token = toBase64(webCryptoProvider.randomBytes(24))
                  this.issuedTokens.push(token)
                  return token
                },
              }
            : {}),
        })
        this.channel.send(await this.handshake.receiveConnect(raw))
        return
      }
      if (type === 'FINISHED' && this.handshake !== null) {
        const { finishedRaw, readyRaw, result } = await this.handshake.receiveFinished(raw)
        this.session = new SecureSession({
          provider: webCryptoProvider,
          keys: result.keys,
          sessionId: result.sessionId,
          version: result.version,
          mode: result.mode,
          role: 'native',
        })
        this.handshake = null
        this.channel.send(finishedRaw)
        this.channel.send(readyRaw)
        return
      }
      if (this.session !== null) {
        await this.handleEnveloped(raw)
      }
    } catch (error) {
      this.rejected.push(isBridgeError(error) ? error.code : String(error))
    }
  }

  private async handleEnveloped(raw: string): Promise<void> {
    const session = this.session
    if (session === null) return
    let frame: Frame
    try {
      const opened = await session.open(raw)
      frame = decodeFrame(opened.payloadJson)
    } catch (error) {
      this.rejected.push(isBridgeError(error) ? error.code : String(error))
      return
    }
    if (frame.t === 'DATA') {
      this.received.push(frame.d)
      const response = this.options.onData?.(frame.d) ?? frame.d
      if (frame.id !== undefined && this.options.respondToRequests !== false) {
        await this.sendFrame({ t: 'DATA', re: frame.id, d: response })
      }
    } else if (frame.t === 'PING') {
      await this.sendFrame({ t: 'PONG' })
    }
  }

  async sendFrame(frame: Frame): Promise<void> {
    const session = this.session
    if (session === null) throw new Error('mock host: no session')
    this.channel.send(await session.seal(encodeFrame(frame)))
  }

  /** Raw injection onto the channel — the tamper test. */
  injectRaw(raw: string): void {
    this.channel.send(raw)
  }

  get sessionActive(): boolean {
    return this.session !== null && !this.session.isClosed
  }
}
