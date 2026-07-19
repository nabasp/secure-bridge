/**
 * Internal frames carried inside envelope payloads once a session is READY.
 * These use the reserved message types and are never exposed to application
 * code; application data always travels as a DATA frame with an opaque `d`.
 *
 * DATA frames optionally carry `id` (this message can be responded to) and
 * `re` (this message responds to `re`) for the SDK request/response sugar —
 * correlation only, no call model.
 */

import { bridgeError, type BridgeErrorCode, ERROR_CODES } from '../errors/index'

export type Frame =
  | { t: 'DATA'; id?: string; re?: string; d: unknown }
  | { t: 'PING' }
  | { t: 'PONG' }
  | { t: 'ACK'; id: string }
  | { t: 'ERROR'; code: BridgeErrorCode }
  | { t: 'REKEY' }
  | { t: 'DISCONNECT' }

export function encodeFrame(frame: Frame): string {
  return JSON.stringify(frame)
}

const ID_RE = /^[A-Za-z0-9-]{1,64}$/

export function decodeFrame(text: string): Frame {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw bridgeError('SERIALIZATION_FAILED')
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw bridgeError('SERIALIZATION_FAILED')
  }
  const obj = parsed as Record<string, unknown>
  switch (obj['t']) {
    case 'DATA': {
      if (!('d' in obj)) throw bridgeError('SERIALIZATION_FAILED')
      const id = obj['id']
      const re = obj['re']
      if (id !== undefined && (typeof id !== 'string' || !ID_RE.test(id))) {
        throw bridgeError('SERIALIZATION_FAILED')
      }
      if (re !== undefined && (typeof re !== 'string' || !ID_RE.test(re))) {
        throw bridgeError('SERIALIZATION_FAILED')
      }
      const frame: Frame = { t: 'DATA', d: obj['d'] }
      if (typeof id === 'string') frame.id = id
      if (typeof re === 'string') frame.re = re
      return frame
    }
    case 'PING':
      return { t: 'PING' }
    case 'PONG':
      return { t: 'PONG' }
    case 'ACK': {
      const id = obj['id']
      if (typeof id !== 'string' || !ID_RE.test(id)) throw bridgeError('SERIALIZATION_FAILED')
      return { t: 'ACK', id }
    }
    case 'ERROR': {
      const code = obj['code']
      if (typeof code !== 'string' || !(ERROR_CODES as readonly string[]).includes(code)) {
        throw bridgeError('SERIALIZATION_FAILED')
      }
      return { t: 'ERROR', code: code as BridgeErrorCode }
    }
    case 'REKEY':
      return { t: 'REKEY' }
    case 'DISCONNECT':
      return { t: 'DISCONNECT' }
    default:
      throw bridgeError('SERIALIZATION_FAILED')
  }
}
