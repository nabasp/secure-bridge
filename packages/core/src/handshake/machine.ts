/**
 * Handshake state machines for both roles.
 *
 * Flow:
 *   web → native   CONNECT   { supportedVersions, clientRandom [, resumptionToken] }
 *   native → web   HANDSHAKE { chosenVersion, mode, serverRandom, sessionId, keyMaterial }
 *   web → native   FINISHED  { transcriptMac }   keyed with k_mac_w2n
 *   native → web   FINISHED  { transcriptMac }   keyed with k_mac_n2w
 *   native → web   READY
 *
 * The transcript is the concatenated raw UTF-8 bytes of CONNECT + HANDSHAKE
 * exactly as sent/received. Any FINISHED mismatch aborts the session with
 * DOWNGRADE_DETECTED.
 */

import { bridgeError } from '../errors/index'
import {
  CLIENT_RANDOM_BYTES,
  KEY_MATERIAL_BYTES,
  SERVER_RANDOM_BYTES,
  SUPPORTED_VERSIONS,
  type ProtocolMode,
} from '../protocol/constants'
import { concatBytes, constantTimeEqual, fromBase64, toBase64, utf8Encode } from '../protocol/bytes'
import type { CryptoProvider, SessionKeys } from '../crypto/provider'
import {
  decodeConnect,
  decodeFinished,
  decodeHandshake,
  encodeConnect,
  encodeFinished,
  encodeHandshake,
  encodeReady,
  isReady,
  decodeReady,
} from './messages'

export interface HandshakeResult<KH> {
  sessionId: string
  version: number
  mode: ProtocolMode
  keys: SessionKeys<KH>
  /** Single-use token issued by native for reconnect continuity (web role only). */
  resumptionToken?: string
}

function uuidFrom(provider: CryptoProvider<unknown>): string {
  const bytes = provider.randomBytes(16)
  bytes[6] = ((bytes[6] as number) & 0x0f) | 0x40
  bytes[8] = ((bytes[8] as number) & 0x3f) | 0x80
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

type WebState = 'created' | 'connect-sent' | 'finished-sent' | 'complete' | 'failed'

export class WebHandshake<KH> {
  private readonly provider: CryptoProvider<KH>
  private readonly supportedVersions: number[]
  private readonly resumptionToken: string | undefined
  private state: WebState = 'created'
  private connectRaw = ''
  private handshakeRaw = ''
  private keys: SessionKeys<KH> | null = null
  private sessionId = ''
  private version = 0
  private mode: ProtocolMode = 1

  constructor(provider: CryptoProvider<KH>, opts?: { resumptionToken?: string }) {
    this.provider = provider
    this.supportedVersions = [...SUPPORTED_VERSIONS]
    this.resumptionToken = opts?.resumptionToken
  }

  /** Produce the CONNECT message. */
  begin(): string {
    if (this.state !== 'created')
      throw bridgeError('HANDSHAKE_FAILED', 'Handshake already started.')
    const clientRandom = toBase64(this.provider.randomBytes(CLIENT_RANDOM_BYTES))
    this.connectRaw = encodeConnect(
      this.resumptionToken === undefined
        ? { supportedVersions: this.supportedVersions, clientRandom }
        : {
            supportedVersions: this.supportedVersions,
            clientRandom,
            resumptionToken: this.resumptionToken,
          },
    )
    this.state = 'connect-sent'
    return this.connectRaw
  }

  /** Consume HANDSHAKE, derive keys, produce the web FINISHED message. */
  async receiveHandshake(raw: string): Promise<string> {
    if (this.state !== 'connect-sent') {
      throw this.fail('HANDSHAKE received in unexpected state.')
    }
    const msg = decodeHandshake(raw)
    if (!this.supportedVersions.includes(msg.chosenVersion)) {
      this.state = 'failed'
      throw bridgeError('UNSUPPORTED_PROTOCOL', 'Native chose a protocol version we did not offer.')
    }
    this.handshakeRaw = raw
    this.sessionId = msg.sessionId
    this.version = msg.chosenVersion
    this.mode = msg.mode

    const connect = decodeConnect(this.connectRaw)
    this.keys = await this.provider.deriveSessionKeys({
      clientRandom: fromBase64(connect.clientRandom) as Uint8Array,
      serverRandom: fromBase64(msg.serverRandom) as Uint8Array,
      keyMaterial: fromBase64(msg.keyMaterial) as Uint8Array,
      mode: msg.mode,
    })
    const mac = await this.provider.hmacSign(this.keys.macW2N, this.transcript())
    this.state = 'finished-sent'
    return encodeFinished({ transcriptMac: toBase64(mac) })
  }

  /** Verify the native FINISHED (downgrade protection). */
  async receiveFinished(raw: string): Promise<void> {
    if (this.state !== 'finished-sent' || this.keys === null) {
      throw this.fail('FINISHED received in unexpected state.')
    }
    const msg = decodeFinished(raw)
    const expected = fromBase64(msg.transcriptMac)
    const ok =
      expected !== null &&
      (await this.provider.hmacVerify(this.keys.macN2W, this.transcript(), expected))
    if (!ok) {
      this.state = 'failed'
      throw bridgeError('DOWNGRADE_DETECTED')
    }
  }

  /** Consume READY and return the negotiated session. */
  complete(readyRaw: string): HandshakeResult<KH> {
    if (this.state !== 'finished-sent' || this.keys === null || !isReady(readyRaw)) {
      throw this.fail('READY expected.')
    }
    const ready = decodeReady(readyRaw)
    this.state = 'complete'
    const result: HandshakeResult<KH> = {
      sessionId: this.sessionId,
      version: this.version,
      mode: this.mode,
      keys: this.keys,
    }
    if (ready.resumptionToken !== undefined) result.resumptionToken = ready.resumptionToken
    return result
  }

  private transcript(): Uint8Array {
    return concatBytes(utf8Encode(this.connectRaw), utf8Encode(this.handshakeRaw))
  }

  private fail(message: string): never {
    this.state = 'failed'
    throw bridgeError('HANDSHAKE_FAILED', message)
  }
}

export interface NativeHandshakeConfig {
  mode: ProtocolMode
  /** Validate + consume a resumption token; return false to reject. */
  onResumptionToken?: (token: string) => boolean
  /** Issue a fresh single-use resumption token to embed in READY. */
  issueResumptionToken?: () => string
}

type NativeState = 'created' | 'handshake-sent' | 'complete' | 'failed'

export class NativeHandshake<KH> {
  private readonly provider: CryptoProvider<KH>
  private readonly config: NativeHandshakeConfig
  private state: NativeState = 'created'
  private connectRaw = ''
  private handshakeRaw = ''
  private keys: SessionKeys<KH> | null = null
  private sessionId = ''
  private version = 0

  constructor(provider: CryptoProvider<KH>, config: NativeHandshakeConfig) {
    this.provider = provider
    this.config = config
  }

  /** Consume CONNECT, negotiate the version, produce HANDSHAKE. */
  async receiveConnect(raw: string): Promise<string> {
    if (this.state !== 'created') throw this.fail('CONNECT received in unexpected state.')
    const msg = decodeConnect(raw)
    const common = SUPPORTED_VERSIONS.filter((v) => msg.supportedVersions.includes(v))
    if (common.length === 0) {
      this.state = 'failed'
      throw bridgeError('UNSUPPORTED_PROTOCOL')
    }
    if (msg.resumptionToken !== undefined && this.config.onResumptionToken !== undefined) {
      // A rejected token is not fatal: it still yields a fresh handshake,
      // it just cannot restore logical continuity.
      this.config.onResumptionToken(msg.resumptionToken)
    }
    this.connectRaw = raw
    this.version = Math.max(...common)
    this.sessionId = uuidFrom(this.provider)
    const serverRandom = this.provider.randomBytes(SERVER_RANDOM_BYTES)
    const keyMaterial = this.provider.randomBytes(KEY_MATERIAL_BYTES)
    this.handshakeRaw = encodeHandshake({
      chosenVersion: this.version,
      mode: this.config.mode,
      serverRandom: toBase64(serverRandom),
      sessionId: this.sessionId,
      keyMaterial: toBase64(keyMaterial),
    })
    this.keys = await this.provider.deriveSessionKeys({
      clientRandom: fromBase64(msg.clientRandom) as Uint8Array,
      serverRandom,
      keyMaterial,
      mode: this.config.mode,
    })
    this.state = 'handshake-sent'
    return this.handshakeRaw
  }

  /**
   * Verify the web FINISHED; produce the native FINISHED + READY messages
   * and the completed session.
   */
  async receiveFinished(
    raw: string,
  ): Promise<{ finishedRaw: string; readyRaw: string; result: HandshakeResult<KH> }> {
    if (this.state !== 'handshake-sent' || this.keys === null) {
      throw this.fail('FINISHED received in unexpected state.')
    }
    const msg = decodeFinished(raw)
    const transcript = concatBytes(utf8Encode(this.connectRaw), utf8Encode(this.handshakeRaw))
    const received = fromBase64(msg.transcriptMac)
    const ok =
      received !== null && (await this.provider.hmacVerify(this.keys.macW2N, transcript, received))
    if (!ok) {
      this.state = 'failed'
      throw bridgeError('DOWNGRADE_DETECTED')
    }
    const mac = await this.provider.hmacSign(this.keys.macN2W, transcript)
    this.state = 'complete'
    return {
      finishedRaw: encodeFinished({ transcriptMac: toBase64(mac) }),
      readyRaw: encodeReady(
        this.config.issueResumptionToken === undefined
          ? undefined
          : { resumptionToken: this.config.issueResumptionToken() },
      ),
      result: {
        sessionId: this.sessionId,
        version: this.version,
        mode: this.config.mode,
        keys: this.keys,
      },
    }
  }

  private fail(message: string): never {
    this.state = 'failed'
    throw bridgeError('HANDSHAKE_FAILED', message)
  }
}

// constantTimeEqual is re-exported for providers that need a fallback compare.
export { constantTimeEqual }
