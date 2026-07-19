export const PROTOCOL_ID = 'SB1' as const
export const PROTOCOL_VERSION = 1 as const
export const SUPPORTED_VERSIONS: readonly number[] = [PROTOCOL_VERSION]

/** Reserved internal message types. Never exposed to application code. */
export const RESERVED_TYPES = [
  'CONNECT',
  'HANDSHAKE',
  'FINISHED',
  'READY',
  'PING',
  'PONG',
  'ACK',
  'ERROR',
  'DATA',
  'REKEY',
  'DISCONNECT',
] as const

export type ReservedType = (typeof RESERVED_TYPES)[number]

export const Mode = {
  /** Mode 1 — HMAC authentication only (default). */
  AUTH: 1,
  /** Mode 2 — HMAC + AES-256-GCM payload encryption. */
  ENCRYPTED: 2,
} as const

export type ProtocolMode = (typeof Mode)[keyof typeof Mode]

export const CLIENT_RANDOM_BYTES = 32
export const SERVER_RANDOM_BYTES = 32
export const KEY_MATERIAL_BYTES = 32
export const MAC_BYTES = 32
export const NONCE_BYTES = 12
export const NONCE_PREFIX_BYTES = 4
export const GCM_TAG_BYTES = 16

/** HKDF-Expand info labels (ASCII). */
export const HKDF_INFO = {
  macW2N: 'sb1 mac web->native',
  macN2W: 'sb1 mac native->web',
  encW2N: 'sb1 enc web->native',
  encN2W: 'sb1 enc native->web',
  noncePrefix: 'sb1 nonce prefix',
} as const

/** Per-direction message cap; reaching it forces an automatic rekey. */
export const REKEY_MESSAGE_LIMIT = 2 ** 32

export const DEFAULTS = {
  /** Timestamp acceptance window (± around receiver clock). */
  timestampWindowMs: 60_000,
  /** Maximum payload size in bytes, checked before any crypto work. */
  maxMessageBytes: 1024 * 1024,
  /** Inbound messages per second per session. */
  rateLimitPerSecond: 500,
  /** Consecutive validation failures before the session is terminated. */
  maxConsecutiveFailures: 10,
  /** Handshake attempts allowed per minute. */
  handshakeAttemptsPerMinute: 5,
  /** Request/handshake timeout. */
  timeoutMs: 5_000,
  /** Session inactivity timeout. */
  sessionInactivityMs: 30 * 60_000,
} as const

export type Direction = 'w2n' | 'n2w'

export function oppositeDirection(direction: Direction): Direction {
  return direction === 'w2n' ? 'n2w' : 'w2n'
}
