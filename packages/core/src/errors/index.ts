/**
 * Typed error codes and the shared BridgeError shape.
 *
 * Error messages must never echo attacker-controlled content, and MAC
 * failures never explain why beyond the code (no crypto-oracle behavior).
 */

export const ERROR_CODES = [
  'INVALID_MAC',
  'INVALID_NONCE',
  'INVALID_TIMESTAMP',
  'INVALID_SEQUENCE',
  'INVALID_SESSION',
  'SESSION_EXPIRED',
  'SESSION_TERMINATED',
  'INVALID_ORIGIN',
  'HANDSHAKE_FAILED',
  'DOWNGRADE_DETECTED',
  'TIMEOUT',
  'DISCONNECTED',
  'UNSUPPORTED_PROTOCOL',
  'UNSUPPORTED_PLATFORM_CHANNEL',
  'SERIALIZATION_FAILED',
  'DECRYPTION_FAILED',
  'PAYLOAD_TOO_LARGE',
  'RATE_LIMITED',
  'CONFIG_INVALID',
  'INSECURE_CONTEXT',
] as const

export type BridgeErrorCode = (typeof ERROR_CODES)[number]

const DOCS_BASE = 'https://securebridge.dev/errors/'

/** `INVALID_MAC` → `https://securebridge.dev/errors/invalid-mac` */
export function docsUrlFor(code: BridgeErrorCode): string {
  return DOCS_BASE + code.toLowerCase().replaceAll('_', '-')
}

export class BridgeError extends Error {
  readonly code: BridgeErrorCode
  readonly docsUrl: string

  constructor(code: BridgeErrorCode, message: string) {
    super(`[SB_${code}] ${message}\nDocs: ${docsUrlFor(code)}`)
    this.name = 'BridgeError'
    this.code = code
    this.docsUrl = docsUrlFor(code)
  }
}

export function isBridgeError(value: unknown): value is BridgeError {
  return value instanceof BridgeError
}

/** Default one-line messages. Deliberately generic for crypto failures. */
export const DEFAULT_MESSAGES: Readonly<Record<BridgeErrorCode, string>> = {
  INVALID_MAC: 'Message authentication failed.',
  INVALID_NONCE: 'Message nonce was already seen (possible replay).',
  INVALID_TIMESTAMP: 'Message timestamp is outside the acceptance window.',
  INVALID_SEQUENCE: 'Message sequence number is not strictly increasing (possible replay).',
  INVALID_SESSION: 'No ready session for this message.',
  SESSION_EXPIRED: 'Session expired due to inactivity.',
  SESSION_TERMINATED: 'Session terminated after repeated validation failures.',
  INVALID_ORIGIN: 'Message origin is not in the allowed origin list.',
  HANDSHAKE_FAILED: 'Handshake did not complete.',
  DOWNGRADE_DETECTED: 'Handshake transcript verification failed; possible downgrade attack.',
  TIMEOUT: 'Operation timed out.',
  DISCONNECTED: 'Bridge is disconnected.',
  UNSUPPORTED_PROTOCOL: 'No mutually supported protocol version.',
  UNSUPPORTED_PLATFORM_CHANNEL: 'Platform cannot provide an origin-bound message channel.',
  SERIALIZATION_FAILED: 'Message could not be serialized or parsed.',
  DECRYPTION_FAILED: 'Payload could not be decrypted.',
  PAYLOAD_TOO_LARGE: 'Message exceeds the maximum allowed size.',
  RATE_LIMITED: 'Message rate limit exceeded.',
  CONFIG_INVALID: 'Bridge configuration is invalid.',
  INSECURE_CONTEXT:
    'The web SDK requires a secure context (HTTPS, or http://localhost). ' +
    'crypto.subtle is unavailable on this origin.',
}

export function bridgeError(code: BridgeErrorCode, message?: string): BridgeError {
  return new BridgeError(code, message ?? DEFAULT_MESSAGES[code])
}
