/**
 * Canonical envelope serialization (normative).
 *
 * The wire format is a single JSON object with keys in this exact order:
 *
 *   {"protocol":"SB1","version":1,"sessionId":"…","messageId":"…","seq":N,
 *    "timestamp":T,"nonce":"…","mac":"…","payload":<opaque>}
 *
 * UTF-8, no whitespace. The MAC input is the same text with the `mac` value
 * set to the empty string. Determinism is achieved by construction: the
 * envelope text is built by hand in key order (never via object
 * serialization), and on receive the header is *re-built from parsed fields
 * and byte-compared against the received text*, which rejects any
 * non-canonical encoding (reordered keys, whitespace, exponent numbers,
 * escaped characters in header strings, duplicate keys).
 *
 * The payload is never re-serialized: the exact received payload bytes are
 * spliced back into the MAC input, so payload key order is irrelevant to
 * the protocol (it is opaque).
 */

import { bridgeError } from '../errors/index'
import { PROTOCOL_ID } from '../protocol/constants'

export interface EnvelopeHeader {
  protocol: typeof PROTOCOL_ID
  version: number
  sessionId: string
  messageId: string
  seq: number
  timestamp: number
  /** base64, 12 bytes decoded */
  nonce: string
}

export interface DecodedEnvelope {
  header: EnvelopeHeader
  /** base64, 32 bytes decoded */
  mac: string
  /** Exact payload bytes as received (JSON text). Opaque. */
  payloadJson: string
  /** Canonical text with mac="" — the HMAC input. */
  macInput: string
}

/** ids are constrained so header strings can never contain JSON metacharacters */
const ID_RE = /^[A-Za-z0-9-]{1,64}$/
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/

function isCanonicalId(value: unknown): value is string {
  return typeof value === 'string' && ID_RE.test(value)
}

function isBase64Field(value: unknown, maxLen: number): value is string {
  return typeof value === 'string' && value.length <= maxLen && B64_RE.test(value)
}

function isCanonicalUint(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

/**
 * Header prefix through `"mac":"` — shared by encode and the canonical check
 * on decode.
 */
function headerPrefix(header: EnvelopeHeader): string {
  return (
    `{"protocol":"${header.protocol}","version":${header.version}` +
    `,"sessionId":"${header.sessionId}","messageId":"${header.messageId}"` +
    `,"seq":${header.seq},"timestamp":${header.timestamp}` +
    `,"nonce":"${header.nonce}","mac":"`
  )
}

const PAYLOAD_SEP = '","payload":'

/**
 * AAD for Mode 2: the header fields as a standalone JSON object
 * (no mac, no payload), canonical key order, no whitespace.
 */
export function headerAad(header: EnvelopeHeader): string {
  return (
    `{"protocol":"${header.protocol}","version":${header.version}` +
    `,"sessionId":"${header.sessionId}","messageId":"${header.messageId}"` +
    `,"seq":${header.seq},"timestamp":${header.timestamp}` +
    `,"nonce":"${header.nonce}"}`
  )
}

function assertHeader(header: EnvelopeHeader): void {
  if (
    header.protocol !== PROTOCOL_ID ||
    !isCanonicalUint(header.version) ||
    !isCanonicalId(header.sessionId) ||
    !isCanonicalId(header.messageId) ||
    !isCanonicalUint(header.seq) ||
    !isCanonicalUint(header.timestamp) ||
    !isBase64Field(header.nonce, 24)
  ) {
    throw bridgeError('SERIALIZATION_FAILED', 'Envelope header fields are not canonical.')
  }
}

/** Canonical MAC input: full envelope text with mac="". */
export function encodeMacInput(header: EnvelopeHeader, payloadJson: string): string {
  assertHeader(header)
  return headerPrefix(header) + PAYLOAD_SEP + payloadJson + '}'
}

/** Final wire text with the computed MAC spliced in. */
export function encodeEnvelope(header: EnvelopeHeader, mac: string, payloadJson: string): string {
  assertHeader(header)
  if (!isBase64Field(mac, 44)) {
    throw bridgeError('SERIALIZATION_FAILED', 'MAC field is not canonical base64.')
  }
  return headerPrefix(header) + mac + PAYLOAD_SEP + payloadJson + '}'
}

/**
 * Parse and strictly validate a received envelope. Rejects any input whose
 * bytes are not the canonical encoding of its own fields.
 */
export function decodeEnvelope(raw: string): DecodedEnvelope {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw bridgeError('SERIALIZATION_FAILED', 'Envelope is not valid JSON.')
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw bridgeError('SERIALIZATION_FAILED', 'Envelope is not a JSON object.')
  }
  const obj = parsed as Record<string, unknown>
  if (
    obj['protocol'] !== PROTOCOL_ID ||
    !isCanonicalUint(obj['version']) ||
    !isCanonicalId(obj['sessionId']) ||
    !isCanonicalId(obj['messageId']) ||
    !isCanonicalUint(obj['seq']) ||
    !isCanonicalUint(obj['timestamp']) ||
    !isBase64Field(obj['nonce'], 24) ||
    !isBase64Field(obj['mac'], 44) ||
    !('payload' in obj)
  ) {
    throw bridgeError('SERIALIZATION_FAILED', 'Envelope fields are missing or malformed.')
  }
  const header: EnvelopeHeader = {
    protocol: PROTOCOL_ID,
    version: obj['version'],
    sessionId: obj['sessionId'],
    messageId: obj['messageId'],
    seq: obj['seq'],
    timestamp: obj['timestamp'],
    nonce: obj['nonce'],
  }
  const mac = obj['mac']

  const prefix = headerPrefix(header)
  if (!raw.startsWith(prefix)) {
    throw bridgeError('SERIALIZATION_FAILED', 'Envelope encoding is not canonical.')
  }
  const macEnd = prefix.length + mac.length
  if (
    raw.slice(prefix.length, macEnd) !== mac ||
    raw.slice(macEnd, macEnd + PAYLOAD_SEP.length) !== PAYLOAD_SEP ||
    !raw.endsWith('}')
  ) {
    throw bridgeError('SERIALIZATION_FAILED', 'Envelope encoding is not canonical.')
  }
  const payloadJson = raw.slice(macEnd + PAYLOAD_SEP.length, -1)
  return {
    header,
    mac,
    payloadJson,
    macInput: prefix + PAYLOAD_SEP + payloadJson + '}',
  }
}
