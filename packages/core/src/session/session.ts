/**
 * SecureSession — the per-session send/receive pipeline.
 *
 * Send:    size check → envelope (seq, timestamp, nonce) → encrypt (Mode 2,
 *          header as AAD) → HMAC → canonical wire text.
 * Receive: session READY → size (pre-crypto) → rate limit → decode →
 *          timestamp window → seq/nonce replay check → HMAC (constant-time)
 *          → decrypt (Mode 2). Replay state is only committed after the MAC
 *          verifies. Consecutive validation failures terminate the session.
 */

import { bridgeError, type BridgeError } from '../errors/index'
import {
  DEFAULTS,
  GCM_TAG_BYTES,
  NONCE_BYTES,
  PROTOCOL_ID,
  REKEY_MESSAGE_LIMIT,
  type Direction,
  type ProtocolMode,
} from '../protocol/constants'
import {
  byteLengthUtf8,
  concatBytes,
  fromBase64,
  toBase64,
  u64be,
  utf8Decode,
  utf8Encode,
} from '../protocol/bytes'
import {
  decodeEnvelope,
  encodeEnvelope,
  encodeMacInput,
  headerAad,
  type EnvelopeHeader,
} from '../serializer/canonical'
import { encKeyFor, macKeyFor, type CryptoProvider, type SessionKeys } from '../crypto/provider'
import { RateLimiter } from './rate-limiter'
import { ReplayWindow } from './replay-window'

export interface SessionLimits {
  timestampWindowMs: number
  maxMessageBytes: number
  rateLimitPerSecond: number
  maxConsecutiveFailures: number
}

export interface SecureSessionInit<KH> {
  provider: CryptoProvider<KH>
  keys: SessionKeys<KH>
  sessionId: string
  version: number
  mode: ProtocolMode
  /** Which peer this session instance belongs to. */
  role: 'web' | 'native'
  limits?: Partial<SessionLimits>
  /** Injectable clock for tests. */
  now?: () => number
  /** Injectable message-id source for tests. */
  newMessageId?: () => string
}

export interface OpenedMessage {
  header: EnvelopeHeader
  /** Decrypted (Mode 2) or verbatim (Mode 1) payload JSON text. */
  payloadJson: string
}

/** Envelope overhead allowance above the payload limit for the cheap pre-parse length check. */
const ENVELOPE_OVERHEAD_CHARS = 4096

export class SecureSession<KH> {
  readonly sessionId: string
  readonly version: number
  readonly mode: ProtocolMode
  readonly sendDirection: Direction
  readonly receiveDirection: Direction

  private readonly provider: CryptoProvider<KH>
  private keys: SessionKeys<KH> | null
  private readonly limits: SessionLimits
  private readonly now: () => number
  private readonly newMessageId: () => string
  private readonly replay: ReplayWindow
  private readonly limiter: RateLimiter

  private sendSeq = 0
  private consecutiveFailures = 0
  private terminated = false
  private sealQueue: Promise<void> = Promise.resolve()
  private openQueue: Promise<void> = Promise.resolve()

  constructor(init: SecureSessionInit<KH>) {
    this.provider = init.provider
    this.keys = init.keys
    this.sessionId = init.sessionId
    this.version = init.version
    this.mode = init.mode
    this.sendDirection = init.role === 'web' ? 'w2n' : 'n2w'
    this.receiveDirection = init.role === 'web' ? 'n2w' : 'w2n'
    this.limits = {
      timestampWindowMs: init.limits?.timestampWindowMs ?? DEFAULTS.timestampWindowMs,
      maxMessageBytes: init.limits?.maxMessageBytes ?? DEFAULTS.maxMessageBytes,
      rateLimitPerSecond: init.limits?.rateLimitPerSecond ?? DEFAULTS.rateLimitPerSecond,
      maxConsecutiveFailures:
        init.limits?.maxConsecutiveFailures ?? DEFAULTS.maxConsecutiveFailures,
    }
    this.now = init.now ?? (() => Date.now())
    this.newMessageId =
      init.newMessageId ??
      ((): string => {
        const bytes = this.provider.randomBytes(16)
        bytes[6] = ((bytes[6] as number) & 0x0f) | 0x40
        bytes[8] = ((bytes[8] as number) & 0x3f) | 0x80
        const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
        return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
      })
    this.replay = new ReplayWindow(this.limits.timestampWindowMs)
    this.limiter = new RateLimiter(this.limits.rateLimitPerSecond, this.now())
  }

  get isClosed(): boolean {
    return this.terminated
  }

  /** True once the per-direction message cap requires an automatic rekey. */
  get needsRekey(): boolean {
    return this.sendSeq >= REKEY_MESSAGE_LIMIT - 1
  }

  /**
   * Seal an already-serialized payload into a canonical wire envelope.
   * Serialized per session so concurrent sends leave in seq order.
   */
  seal(payloadJson: string): Promise<string> {
    const task = this.sealQueue.then(() => this.sealNow(payloadJson))
    this.sealQueue = task.then(
      () => undefined,
      () => undefined,
    )
    return task
  }

  private async sealNow(payloadJson: string): Promise<string> {
    const keys = this.requireOpen()
    if (byteLengthUtf8(payloadJson) > this.limits.maxMessageBytes) {
      throw bridgeError('PAYLOAD_TOO_LARGE')
    }
    if (this.sendSeq >= REKEY_MESSAGE_LIMIT) {
      throw bridgeError('SESSION_EXPIRED', 'Per-direction message cap reached; rekey required.')
    }
    const seq = ++this.sendSeq
    const header: EnvelopeHeader = {
      protocol: PROTOCOL_ID,
      version: this.version,
      sessionId: this.sessionId,
      messageId: this.newMessageId(),
      seq,
      timestamp: this.now(),
      nonce: '',
    }

    let wirePayload = payloadJson
    if (this.mode === 2) {
      const nonceBytes = concatBytes(keys.noncePrefix, u64be(seq))
      header.nonce = toBase64(nonceBytes)
      const encKey = encKeyFor(keys, this.sendDirection)
      if (encKey === undefined) throw bridgeError('INVALID_SESSION', 'Missing encryption key.')
      const sealed = await this.provider.aesGcmSeal(
        encKey,
        nonceBytes,
        utf8Encode(headerAad(header)),
        utf8Encode(payloadJson),
      )
      wirePayload = `{"ct":"${toBase64(sealed.ciphertext)}","tag":"${toBase64(sealed.tag)}"}`
    } else {
      header.nonce = toBase64(this.provider.randomBytes(NONCE_BYTES))
    }

    const macInput = encodeMacInput(header, wirePayload)
    const mac = await this.provider.hmacSign(
      macKeyFor(keys, this.sendDirection),
      utf8Encode(macInput),
    )
    return encodeEnvelope(header, toBase64(mac), wirePayload)
  }

  /**
   * Validate and open a received wire envelope. Throws BridgeError on any
   * rejection.
   *
   * Processing is strictly serialized per session: the replay check is
   * side-effect-free until the MAC verifies, so two copies of the same
   * message validated concurrently could otherwise both pass the check
   * before either commits — a race that would defeat replay protection.
   */
  open(raw: string): Promise<OpenedMessage> {
    const task = this.openQueue.then(() => this.openNow(raw))
    this.openQueue = task.then(
      () => undefined,
      () => undefined,
    )
    return task
  }

  private async openNow(raw: string): Promise<OpenedMessage> {
    const keys = this.requireOpen()

    // 1. Cheap size guard before parsing (UTF-16 length lower-bounds UTF-8 bytes).
    if (raw.length > this.limits.maxMessageBytes + ENVELOPE_OVERHEAD_CHARS) {
      throw bridgeError('PAYLOAD_TOO_LARGE')
    }
    // 2. Rate limit (not a validation failure: floods must not terminate the session).
    const now = this.now()
    if (!this.limiter.tryAcquire(now)) {
      throw bridgeError('RATE_LIMITED')
    }

    try {
      const decoded = decodeEnvelope(raw)
      const { header } = decoded
      if (header.sessionId !== this.sessionId || header.version !== this.version) {
        throw bridgeError('INVALID_SESSION')
      }
      // 3. Exact payload size, still before any crypto.
      if (byteLengthUtf8(decoded.payloadJson) > this.limits.maxMessageBytes) {
        throw bridgeError('PAYLOAD_TOO_LARGE')
      }
      // 4. Timestamp / replay checks (side-effect free until the MAC verifies).
      const verdict = this.replay.check(header.seq, header.nonce, header.timestamp, now)
      if (verdict === 'timestamp') throw bridgeError('INVALID_TIMESTAMP')
      if (verdict === 'sequence') throw bridgeError('INVALID_SEQUENCE')
      if (verdict === 'nonce') throw bridgeError('INVALID_NONCE')
      // 5. HMAC, constant-time via the provider.
      const macBytes = fromBase64(decoded.mac)
      const macOk =
        macBytes !== null &&
        macBytes.length === 32 &&
        (await this.provider.hmacVerify(
          macKeyFor(keys, this.receiveDirection),
          utf8Encode(decoded.macInput),
          macBytes,
        ))
      if (!macOk) throw bridgeError('INVALID_MAC')
      this.replay.commit(header.seq, header.nonce, header.timestamp, now)

      // 6. Decrypt (Mode 2 only).
      let payloadJson = decoded.payloadJson
      if (this.mode === 2) {
        payloadJson = await this.decrypt(keys, header, decoded.payloadJson)
      }

      this.consecutiveFailures = 0
      return { header, payloadJson }
    } catch (error) {
      this.recordFailure(error as BridgeError)
      throw error
    }
  }

  private async decrypt(
    keys: SessionKeys<KH>,
    header: EnvelopeHeader,
    wirePayload: string,
  ): Promise<string> {
    const expectedNonce = toBase64(concatBytes(keys.noncePrefix, u64be(header.seq)))
    if (header.nonce !== expectedNonce) throw bridgeError('DECRYPTION_FAILED')

    let ct: Uint8Array | null = null
    let tag: Uint8Array | null = null
    try {
      const parsed: unknown = JSON.parse(wirePayload)
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>
        if (typeof obj['ct'] === 'string' && typeof obj['tag'] === 'string') {
          ct = fromBase64(obj['ct'])
          tag = fromBase64(obj['tag'])
        }
      }
    } catch {
      /* handled below */
    }
    if (ct === null || tag === null || tag.length !== GCM_TAG_BYTES) {
      throw bridgeError('DECRYPTION_FAILED')
    }
    const encKey = encKeyFor(keys, this.receiveDirection)
    if (encKey === undefined) throw bridgeError('INVALID_SESSION', 'Missing encryption key.')
    const nonceBytes = fromBase64(header.nonce) as Uint8Array
    const plaintext = await this.provider.aesGcmOpen(
      encKey,
      nonceBytes,
      utf8Encode(headerAad(header)),
      ct,
      tag,
    )
    if (plaintext === null) throw bridgeError('DECRYPTION_FAILED')
    return utf8Decode(plaintext)
  }

  private recordFailure(error: BridgeError): void {
    // Rate limiting is a DoS guard, not an authentication failure; a flood
    // must not be able to terminate an otherwise healthy session.
    if (error.code === 'RATE_LIMITED') return
    this.consecutiveFailures += 1
    if (this.consecutiveFailures >= this.limits.maxConsecutiveFailures) {
      this.close()
      throw bridgeError('SESSION_TERMINATED')
    }
  }

  get failureCount(): number {
    return this.consecutiveFailures
  }

  private requireOpen(): SessionKeys<KH> {
    if (this.terminated || this.keys === null) throw bridgeError('INVALID_SESSION')
    return this.keys
  }

  /** End the session and destroy key handles (best effort). */
  close(): void {
    if (this.terminated) return
    this.terminated = true
    if (this.keys !== null) {
      this.provider.zeroize?.(this.keys)
      this.keys = null
    }
  }
}
