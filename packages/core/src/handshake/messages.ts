/**
 * Handshake control messages (pre-session, not enveloped).
 *
 * Like the envelope, these have a fixed canonical encoding built by hand in
 * key order, and received messages are byte-checked against the canonical
 * re-encoding of their own fields. The handshake transcript (raw bytes of
 * CONNECT + HANDSHAKE, including the full supportedVersions list) is MAC'd
 * in FINISHED, which is what makes stripping/altering any field detectable.
 */

import { bridgeError } from '../errors/index'
import { PROTOCOL_ID, type ProtocolMode } from '../protocol/constants'

const ID_RE = /^[A-Za-z0-9-]{1,64}$/
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/

export interface ConnectMessage {
  supportedVersions: number[]
  /** base64, 32 bytes */
  clientRandom: string
  /** base64 resumption token (optional, single-use, short TTL) */
  resumptionToken?: string
}

export interface HandshakeMessage {
  chosenVersion: number
  mode: ProtocolMode
  /** base64, 32 bytes */
  serverRandom: string
  sessionId: string
  /** base64, 32 bytes */
  keyMaterial: string
}

export interface FinishedMessage {
  /** base64, 32 bytes */
  transcriptMac: string
}

export function encodeConnect(msg: ConnectMessage): string {
  const versions = msg.supportedVersions.join(',')
  const resumption =
    msg.resumptionToken === undefined ? '' : `,"resumptionToken":"${msg.resumptionToken}"`
  return (
    `{"type":"CONNECT","protocol":"${PROTOCOL_ID}"` +
    `,"supportedVersions":[${versions}],"clientRandom":"${msg.clientRandom}"${resumption}}`
  )
}

export function encodeHandshake(msg: HandshakeMessage): string {
  return (
    `{"type":"HANDSHAKE","chosenVersion":${msg.chosenVersion},"mode":${msg.mode}` +
    `,"serverRandom":"${msg.serverRandom}","sessionId":"${msg.sessionId}"` +
    `,"keyMaterial":"${msg.keyMaterial}"}`
  )
}

export function encodeFinished(msg: FinishedMessage): string {
  return `{"type":"FINISHED","transcriptMac":"${msg.transcriptMac}"}`
}

export interface ReadyMessage {
  /**
   * Optional single-use resumption token for logical continuity on
   * reconnect. Like keyMaterial in HANDSHAKE, its confidentiality rests on
   * the platform channel's origin binding at bootstrap; presenting it always
   * triggers a fresh handshake with fresh keys.
   */
  resumptionToken?: string
}

export function encodeReady(msg?: ReadyMessage): string {
  return msg?.resumptionToken === undefined
    ? '{"type":"READY"}'
    : `{"type":"READY","resumptionToken":"${msg.resumptionToken}"}`
}

function parseObject(raw: string, expectedType: string): Record<string, unknown> {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw bridgeError('HANDSHAKE_FAILED', `Malformed ${expectedType} message.`)
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw bridgeError('HANDSHAKE_FAILED', `Malformed ${expectedType} message.`)
  }
  const obj = parsed as Record<string, unknown>
  if (obj['type'] !== expectedType) {
    throw bridgeError('HANDSHAKE_FAILED', `Expected ${expectedType} message.`)
  }
  return obj
}

function isB64(value: unknown, decodedBytes?: number): value is string {
  if (typeof value !== 'string' || !B64_RE.test(value)) return false
  if (decodedBytes !== undefined) {
    const expectedLen = Math.ceil(decodedBytes / 3) * 4
    if (value.length !== expectedLen) return false
  }
  return true
}

export function decodeConnect(raw: string): ConnectMessage {
  const obj = parseObject(raw, 'CONNECT')
  const versions = obj['supportedVersions']
  if (
    obj['protocol'] !== PROTOCOL_ID ||
    !Array.isArray(versions) ||
    versions.length === 0 ||
    versions.length > 16 ||
    !versions.every((v) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 1) ||
    !isB64(obj['clientRandom'], 32) ||
    (obj['resumptionToken'] !== undefined && !isB64(obj['resumptionToken']))
  ) {
    throw bridgeError('HANDSHAKE_FAILED', 'Malformed CONNECT message.')
  }
  const msg: ConnectMessage = {
    supportedVersions: versions as number[],
    clientRandom: obj['clientRandom'] as string,
  }
  if (obj['resumptionToken'] !== undefined) msg.resumptionToken = obj['resumptionToken'] as string
  if (encodeConnect(msg) !== raw) {
    throw bridgeError('HANDSHAKE_FAILED', 'CONNECT message encoding is not canonical.')
  }
  return msg
}

export function decodeHandshake(raw: string): HandshakeMessage {
  const obj = parseObject(raw, 'HANDSHAKE')
  const mode = obj['mode']
  if (
    typeof obj['chosenVersion'] !== 'number' ||
    !Number.isSafeInteger(obj['chosenVersion']) ||
    (mode !== 1 && mode !== 2) ||
    !isB64(obj['serverRandom'], 32) ||
    typeof obj['sessionId'] !== 'string' ||
    !ID_RE.test(obj['sessionId']) ||
    !isB64(obj['keyMaterial'], 32)
  ) {
    throw bridgeError('HANDSHAKE_FAILED', 'Malformed HANDSHAKE message.')
  }
  const msg: HandshakeMessage = {
    chosenVersion: obj['chosenVersion'],
    mode,
    serverRandom: obj['serverRandom'] as string,
    sessionId: obj['sessionId'],
    keyMaterial: obj['keyMaterial'] as string,
  }
  if (encodeHandshake(msg) !== raw) {
    throw bridgeError('HANDSHAKE_FAILED', 'HANDSHAKE message encoding is not canonical.')
  }
  return msg
}

export function decodeFinished(raw: string): FinishedMessage {
  const obj = parseObject(raw, 'FINISHED')
  if (!isB64(obj['transcriptMac'], 32)) {
    throw bridgeError('HANDSHAKE_FAILED', 'Malformed FINISHED message.')
  }
  const msg: FinishedMessage = { transcriptMac: obj['transcriptMac'] as string }
  if (encodeFinished(msg) !== raw) {
    throw bridgeError('HANDSHAKE_FAILED', 'FINISHED message encoding is not canonical.')
  }
  return msg
}

export function isReady(raw: string): boolean {
  try {
    decodeReady(raw)
    return true
  } catch {
    return false
  }
}

export function decodeReady(raw: string): ReadyMessage {
  const obj = parseObject(raw, 'READY')
  const token = obj['resumptionToken']
  if (token !== undefined && !isB64(token)) {
    throw bridgeError('HANDSHAKE_FAILED', 'Malformed READY message.')
  }
  const msg: ReadyMessage = {}
  if (typeof token === 'string') msg.resumptionToken = token
  if (encodeReady(msg) !== raw) {
    throw bridgeError('HANDSHAKE_FAILED', 'READY message encoding is not canonical.')
  }
  return msg
}

/** Peek at the `type` field of an incoming pre-session message. */
export function peekType(raw: string): string | null {
  try {
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      const t = (parsed as Record<string, unknown>)['type']
      return typeof t === 'string' ? t : null
    }
  } catch {
    /* fall through */
  }
  return null
}
