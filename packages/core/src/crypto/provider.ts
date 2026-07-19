import type { Direction, ProtocolMode } from '../protocol/constants'

/**
 * Crypto provider contract. The core never touches raw key bytes: keys are
 * opaque handles (`KH`), so a WebCrypto provider can use non-extractable
 * `CryptoKey`s and no public API can ever return key material.
 */
export interface SessionKeys<KH = unknown> {
  readonly mode: ProtocolMode
  /** HMAC-SHA256 key, web → native direction. */
  readonly macW2N: KH
  /** HMAC-SHA256 key, native → web direction. */
  readonly macN2W: KH
  /** AES-256-GCM key, web → native (Mode 2 only). */
  readonly encW2N?: KH
  /** AES-256-GCM key, native → web (Mode 2 only). */
  readonly encN2W?: KH
  /**
   * 4-byte session nonce prefix (HKDF-derived, shared by both sides).
   * Not secret: it appears in every Mode 2 nonce on the wire.
   */
  readonly noncePrefix: Uint8Array
}

export interface KeyDerivationInput {
  clientRandom: Uint8Array
  serverRandom: Uint8Array
  keyMaterial: Uint8Array
  mode: ProtocolMode
}

export interface AeadResult {
  ciphertext: Uint8Array
  tag: Uint8Array
}

export interface CryptoProvider<KH = unknown> {
  randomBytes(length: number): Uint8Array
  /**
   * HKDF-SHA256 key schedule:
   *   master = HKDF-Extract(salt = clientRandom || serverRandom, ikm = keyMaterial)
   *   k_*    = HKDF-Expand(master, HKDF_INFO.*, 32)
   * Implementations should keep derived keys non-extractable where the
   * platform allows and must never expose raw key bytes.
   */
  deriveSessionKeys(input: KeyDerivationInput): Promise<SessionKeys<KH>>
  hmacSign(key: KH, data: Uint8Array): Promise<Uint8Array>
  /** MUST be constant-time (e.g. SubtleCrypto.verify). */
  hmacVerify(key: KH, data: Uint8Array, mac: Uint8Array): Promise<boolean>
  aesGcmSeal(
    key: KH,
    nonce: Uint8Array,
    aad: Uint8Array,
    plaintext: Uint8Array,
  ): Promise<AeadResult>
  /** Returns null on authentication failure — no detail beyond that. */
  aesGcmOpen(
    key: KH,
    nonce: Uint8Array,
    aad: Uint8Array,
    ciphertext: Uint8Array,
    tag: Uint8Array,
  ): Promise<Uint8Array | null>
  /** Best-effort key destruction where the platform permits. */
  zeroize?(keys: SessionKeys<KH>): void
}

export function macKeyFor<KH>(keys: SessionKeys<KH>, direction: Direction): KH {
  return direction === 'w2n' ? keys.macW2N : keys.macN2W
}

export function encKeyFor<KH>(keys: SessionKeys<KH>, direction: Direction): KH | undefined {
  return direction === 'w2n' ? keys.encW2N : keys.encN2W
}
