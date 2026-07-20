/**
 * The web Bridge: connect/disconnect, send/request, listeners, observable
 * state machine, auto-reconnect. No security-relevant options exist here —
 * origins, mode and limits live on the native (trusted) side only.
 */
import {
  DEFAULTS,
  SecureSession,
  SessionStateMachine,
  WebHandshake,
  bridgeError,
  decodeFrame,
  encodeFrame,
  isBridgeError,
  peekType,
  type BridgeError,
  type Frame,
  type SessionState,
} from '@secure-bridge/core'
import { discoverChannel, type PlatformChannel } from './channel'
import { webCryptoProvider } from './provider'

export interface RequestOptions {
  timeoutMs?: number
}

export interface Bridge<T = unknown> {
  connect(): Promise<void>
  disconnect(): void
  send(data: T): void
  request(data: T, options?: RequestOptions): Promise<T>
  onMessage(listener: (message: T) => void): () => void
  onConnect(listener: () => void): () => void
  onDisconnect(listener: () => void): () => void
  onReady(listener: () => void): () => void
  onError(listener: (error: BridgeError) => void): () => void
  onStateChange(listener: (state: SessionState) => void): () => void
  readonly state: SessionState
  /** Read-only negotiated session info (IDs only — never key material). */
  readonly sessionInfo: SessionInfo | null
}

export interface SessionInfo {
  sessionId: string
  version: number
  mode: 1 | 2
}

export interface CreateBridgeOptions {
  /** Verbose diagnostics. Never logs keys, MACs, or payload contents. */
  debug?: boolean
}

/** @internal test seam — the public API never exposes channel selection. */
export type ChannelFactory = () => Promise<PlatformChannel | null>

interface Pending {
  resolve: (value: unknown) => void
  reject: (error: BridgeError) => void
  timer: ReturnType<typeof setTimeout>
}

const RECONNECT_BASE_MS = 300
const RECONNECT_MAX_MS = 5_000

class WebBridge<T> implements Bridge<T> {
  private readonly machine = new SessionStateMachine()
  private readonly debug: boolean
  private readonly channelFactory: ChannelFactory

  private channel: PlatformChannel | null = null
  private channelUnsubscribe: (() => void) | null = null
  private session: SecureSession<CryptoKey> | null = null
  private handshake: WebHandshake<CryptoKey> | null = null
  private handshakeSettle: { resolve: () => void; reject: (e: unknown) => void } | null = null
  private resumptionToken: string | undefined
  private readonly pending = new Map<string, Pending>()
  private explicitDisconnect = false
  private reconnectAttempt = 0
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private connectPromise: Promise<void> | null = null
  private connectEpoch = 0

  private readonly messageListeners = new Set<(message: T) => void>()
  private readonly connectListeners = new Set<() => void>()
  private readonly disconnectListeners = new Set<() => void>()
  private readonly readyListeners = new Set<() => void>()
  private readonly errorListeners = new Set<(error: BridgeError) => void>()

  constructor(options: CreateBridgeOptions | undefined, channelFactory: ChannelFactory) {
    this.debug = options?.debug ?? false
    this.channelFactory = channelFactory
  }

  get state(): SessionState {
    return this.machine.state
  }

  get sessionInfo(): SessionInfo | null {
    const session = this.session
    if (session === null || session.isClosed) return null
    return { sessionId: session.sessionId, version: session.version, mode: session.mode }
  }

  onStateChange(listener: (state: SessionState) => void): () => void {
    return this.machine.onChange(listener)
  }

  onMessage(listener: (message: T) => void): () => void {
    this.messageListeners.add(listener)
    return () => this.messageListeners.delete(listener)
  }

  onConnect(listener: () => void): () => void {
    this.connectListeners.add(listener)
    return () => this.connectListeners.delete(listener)
  }

  onDisconnect(listener: () => void): () => void {
    this.disconnectListeners.add(listener)
    return () => this.disconnectListeners.delete(listener)
  }

  onReady(listener: () => void): () => void {
    this.readyListeners.add(listener)
    return () => this.readyListeners.delete(listener)
  }

  onError(listener: (error: BridgeError) => void): () => void {
    this.errorListeners.add(listener)
    return () => this.errorListeners.delete(listener)
  }

  async connect(): Promise<void> {
    // All web crypto goes through SubtleCrypto, which only exists in a secure
    // context (HTTPS, or http://localhost / 127.0.0.1). Fail loudly here rather
    // than let a later `undefined.importKey` surface as a cryptic handshake
    // failure — e.g. an emulator loading a dev server over http://10.0.2.2.
    if (typeof globalThis.crypto?.subtle === 'undefined') {
      const error = bridgeError('INSECURE_CONTEXT')
      this.emitError(error)
      throw error
    }
    if (this.machine.state === 'ready') return
    if (this.connectPromise !== null) return this.connectPromise
    this.explicitDisconnect = false
    this.connectEpoch += 1
    const promise = this.establish(this.connectEpoch).finally(() => {
      if (this.connectPromise === promise) this.connectPromise = null
    })
    this.connectPromise = promise
    return promise
  }

  private async establish(epoch: number): Promise<void> {
    if (this.machine.state !== 'connecting') this.machine.transition('connecting')
    const channel = await this.channelFactory()
    if (epoch !== this.connectEpoch) {
      // disconnect() (or a newer connect) superseded this attempt mid-flight
      channel?.close()
      throw bridgeError('DISCONNECTED')
    }
    if (channel === null) {
      this.machine.transition('closed')
      const error = bridgeError(
        'HANDSHAKE_FAILED',
        `No native host channel appeared within ${DEFAULTS.timeoutMs} ms.\n` +
          'Common causes:\n' +
          '  1. SecureBridge.attach() was called after content load on the native side — attach first.\n' +
          '  2. The page origin is not in the native allowedOrigins list.\n' +
          '  3. The page is running in a standalone browser with no native host.',
      )
      this.emitError(error)
      throw error
    }
    this.channel = channel
    this.machine.transition('handshaking')

    try {
      await this.runHandshake(channel)
    } catch (error) {
      if (epoch === this.connectEpoch) {
        this.teardownChannel()
        if (this.machine.state !== 'closed') this.machine.transition('closed')
        if (isBridgeError(error)) this.emitError(error)
      }
      throw error
    }
    if (epoch !== this.connectEpoch) {
      this.session?.close()
      this.session = null
      throw bridgeError('DISCONNECTED')
    }

    this.machine.transition('ready')
    this.reconnectAttempt = 0
    for (const listener of [...this.connectListeners]) listener()
    for (const listener of [...this.readyListeners]) listener()
  }

  private runHandshake(channel: PlatformChannel): Promise<void> {
    const handshake = new WebHandshake(
      webCryptoProvider,
      this.resumptionToken === undefined ? undefined : { resumptionToken: this.resumptionToken },
    )
    this.handshake = handshake
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        settle(() =>
          reject(
            bridgeError(
              'HANDSHAKE_FAILED',
              `Handshake timed out after ${DEFAULTS.timeoutMs} ms.\n` +
                'Common causes:\n' +
                '  1. SecureBridge.attach() was called after content load — attach first.\n' +
                '  2. The page origin is not in the native allowedOrigins list.',
            ),
          ),
        )
      }, DEFAULTS.timeoutMs)
      let settled = false
      const settle = (fn: () => void): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        this.handshakeSettle = null
        fn()
      }
      this.handshakeSettle = {
        resolve: () => settle(resolve),
        reject: (e) => settle(() => reject(e as Error)),
      }
      this.channelUnsubscribe?.()
      this.channelUnsubscribe = channel.onMessage((raw) => {
        void this.handleRaw(raw)
      })
      channel.send(handshake.begin())
    })
  }

  private async handleRaw(raw: string): Promise<void> {
    if (this.machine.state === 'handshaking' && this.handshake !== null) {
      await this.handleHandshakeMessage(raw)
      return
    }
    if (this.machine.state === 'ready' && this.session !== null) {
      await this.handleSessionMessage(raw)
    }
  }

  private async handleHandshakeMessage(raw: string): Promise<void> {
    const handshake = this.handshake
    const channel = this.channel
    if (handshake === null || channel === null) return
    try {
      const type = peekType(raw)
      if (type === 'HANDSHAKE') {
        channel.send(await handshake.receiveHandshake(raw))
      } else if (type === 'FINISHED') {
        await handshake.receiveFinished(raw)
      } else if (type === 'READY') {
        const result = handshake.complete(raw)
        this.resumptionToken = result.resumptionToken
        this.session = new SecureSession({
          provider: webCryptoProvider,
          keys: result.keys,
          sessionId: result.sessionId,
          version: result.version,
          mode: result.mode,
          role: 'web',
        })
        this.handshake = null
        this.log(
          `session ready (id=${result.sessionId}, version=${result.version}, mode=${result.mode})`,
        )
        this.handshakeSettle?.resolve()
      } else {
        throw bridgeError('HANDSHAKE_FAILED', 'Unexpected message during handshake.')
      }
    } catch (error) {
      this.handshake = null
      this.handshakeSettle?.reject(error)
    }
  }

  private async handleSessionMessage(raw: string): Promise<void> {
    const session = this.session
    if (session === null) return
    let frame: Frame
    try {
      const opened = await session.open(raw)
      frame = decodeFrame(opened.payloadJson)
    } catch (error) {
      if (isBridgeError(error)) {
        this.log(`message rejected: ${error.code}`)
        this.emitError(error)
        if (error.code === 'SESSION_TERMINATED') this.handleLostSession()
      }
      return
    }
    switch (frame.t) {
      case 'DATA': {
        if (frame.re !== undefined) {
          const pending = this.pending.get(frame.re)
          if (pending !== undefined) {
            this.pending.delete(frame.re)
            clearTimeout(pending.timer)
            pending.resolve(frame.d)
          }
          return
        }
        for (const listener of [...this.messageListeners]) listener(frame.d as T)
        return
      }
      case 'PING':
        void this.sendFrame({ t: 'PONG' })
        return
      case 'DISCONNECT':
        this.log('remote disconnect')
        this.shutdown(false)
        return
      case 'REKEY':
        void this.rehandshake()
        return
      default:
        return
    }
  }

  send(data: T): void {
    this.sendFrame({ t: 'DATA', d: data }).catch((error: unknown) => {
      // fire-and-forget: surface failures through onError instead of throwing
      if (isBridgeError(error)) this.emitError(error)
    })
  }

  async request(data: T, options?: RequestOptions): Promise<T> {
    const session = this.session
    if (this.machine.state !== 'ready' || session === null) {
      throw bridgeError('DISCONNECTED', 'Cannot request: bridge is not ready.')
    }
    const id = this.newId()
    const timeoutMs = options?.timeoutMs ?? DEFAULTS.timeoutMs
    const result = new Promise<unknown>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(bridgeError('TIMEOUT', `Request timed out after ${timeoutMs} ms.`))
      }, timeoutMs)
      this.pending.set(id, { resolve, reject, timer })
    })
    // mark handled: rejection can arrive before the caller chains onto us
    result.catch(() => undefined)
    try {
      await this.sendFrame({ t: 'DATA', id, d: data })
    } catch (error) {
      const entry = this.pending.get(id)
      if (entry === undefined) {
        // shutdown already settled the pending promise (e.g. DISCONNECTED);
        // that rejection is the truthful outcome for the caller
        return result as Promise<T>
      }
      this.pending.delete(id)
      clearTimeout(entry.timer)
      throw error
    }
    return result as Promise<T>
  }

  private async sendFrame(frame: Frame): Promise<void> {
    const session = this.session
    const channel = this.channel
    if (this.machine.state !== 'ready' || session === null || channel === null) {
      throw bridgeError('DISCONNECTED', 'Cannot send: bridge is not ready.')
    }
    try {
      const wire = await session.seal(encodeFrame(frame))
      channel.send(wire)
    } catch (error) {
      if (isBridgeError(error)) this.emitError(error)
      throw error
    }
    if (session.needsRekey) void this.rehandshake()
  }

  disconnect(): void {
    this.explicitDisconnect = true
    this.connectEpoch += 1
    this.connectPromise = null
    if (this.reconnectTimer !== null) clearTimeout(this.reconnectTimer)
    if (this.machine.state === 'ready') {
      // best-effort courtesy notification
      void this.sendFrame({ t: 'DISCONNECT' }).catch(() => undefined)
    }
    this.shutdown(false)
  }

  /** Invisible-to-app fresh handshake over the existing channel (rekey). */
  private async rehandshake(): Promise<void> {
    const channel = this.channel
    if (channel === null || this.machine.state !== 'ready') return
    this.log('rekeying: fresh handshake')
    this.machine.transition('handshaking')
    this.session?.close()
    this.session = null
    try {
      await this.runHandshake(channel)
      this.machine.transition('ready')
    } catch (error) {
      if (isBridgeError(error)) this.emitError(error)
      this.handleLostSession()
    }
  }

  private handleLostSession(): void {
    this.shutdown(true)
  }

  private shutdown(reconnect: boolean): void {
    this.teardownChannel()
    this.session?.close()
    this.session = null
    this.handshake = null
    const wasActive = this.machine.state !== 'idle' && this.machine.state !== 'closed'
    if (this.machine.state !== 'closed') this.machine.transition('closed')
    for (const [, pending] of this.pending) {
      clearTimeout(pending.timer)
      pending.reject(bridgeError('DISCONNECTED'))
    }
    this.pending.clear()
    if (wasActive) {
      for (const listener of [...this.disconnectListeners]) listener()
    }
    if (reconnect && !this.explicitDisconnect) this.scheduleReconnect()
  }

  private scheduleReconnect(): void {
    const delay = Math.min(RECONNECT_MAX_MS, RECONNECT_BASE_MS * 2 ** this.reconnectAttempt)
    this.reconnectAttempt += 1
    this.log(`auto-reconnect in ${delay} ms (attempt ${this.reconnectAttempt})`)
    this.reconnectTimer = setTimeout(() => {
      this.connect().catch(() => {
        if (!this.explicitDisconnect) this.scheduleReconnect()
      })
    }, delay)
  }

  private teardownChannel(): void {
    this.channelUnsubscribe?.()
    this.channelUnsubscribe = null
    this.channel?.close()
    this.channel = null
  }

  private emitError(error: BridgeError): void {
    for (const listener of [...this.errorListeners]) listener(error)
  }

  private newId(): string {
    const bytes = webCryptoProvider.randomBytes(16)
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  }

  private log(message: string): void {
    if (this.debug) {
      console.debug(`[SecureBridge] ${message}`)
    }
  }
}

/** @internal exported for tests and the mock host; not part of the public API. */
export function createBridgeWithChannel<T = unknown>(
  channelFactory: ChannelFactory,
  options?: CreateBridgeOptions,
): Bridge<T> {
  return new WebBridge<T>(options, channelFactory)
}

/**
 * Create the Secure Bridge web endpoint.
 *
 * Takes no security-relevant options by design: origins, mode, and limits
 * are configured on the native side only, so a compromised page cannot
 * weaken them.
 */
export function createBridge<T = unknown>(options?: CreateBridgeOptions): Bridge<T> {
  return new WebBridge<T>(options, () => discoverChannel({ timeoutMs: DEFAULTS.timeoutMs }))
}
