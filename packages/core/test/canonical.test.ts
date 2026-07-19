import { describe, expect, it } from 'vitest'
import {
  decodeEnvelope,
  encodeEnvelope,
  encodeMacInput,
  headerAad,
  isBridgeError,
  type EnvelopeHeader,
} from '../src/index'

const header: EnvelopeHeader = {
  protocol: 'SB1',
  version: 1,
  sessionId: '0f8fad5b-d9cb-469f-a165-70867728950e',
  messageId: '7c9e6679-7425-40de-944b-e07fc1f90ae7',
  seq: 42,
  timestamp: 1720000000000,
  nonce: 'AAECAwQFBgcICQoL',
}
const mac = 'q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq8M='
const payload = '{"event":"payment","amount":500}'

describe('canonical envelope', () => {
  it('encodes with exact key order and no whitespace', () => {
    const wire = encodeEnvelope(header, mac, payload)
    expect(wire).toBe(
      `{"protocol":"SB1","version":1,"sessionId":"${header.sessionId}",` +
        `"messageId":"${header.messageId}","seq":42,"timestamp":1720000000000,` +
        `"nonce":"${header.nonce}","mac":"${mac}","payload":${payload}}`,
    )
  })

  it('mac input is the same text with mac empty', () => {
    const wire = encodeEnvelope(header, mac, payload)
    const macInput = encodeMacInput(header, payload)
    expect(macInput).toBe(wire.replace(`"mac":"${mac}"`, '"mac":""'))
  })

  it('round-trips through decode with exact payload bytes', () => {
    const oddPayload = '{"b":1,"a":2}' // non-sorted keys must survive verbatim
    const wire = encodeEnvelope(header, mac, oddPayload)
    const decoded = decodeEnvelope(wire)
    expect(decoded.header).toEqual(header)
    expect(decoded.mac).toBe(mac)
    expect(decoded.payloadJson).toBe(oddPayload)
    expect(decoded.macInput).toBe(encodeMacInput(header, oddPayload))
  })

  it.each([
    ['whitespace', `{"protocol": "SB1","version":1}`],
    ['reordered keys', `{"version":1,"protocol":"SB1"}`],
    ['not json', 'garbage'],
    ['array', '[1,2]'],
    ['missing fields', '{"protocol":"SB1","version":1}'],
  ])('rejects non-canonical input: %s', (_name, raw) => {
    expect(() => decodeEnvelope(raw)).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
  })

  it('rejects reordered but json-equivalent envelopes', () => {
    const wire = encodeEnvelope(header, mac, payload)
    const obj = JSON.parse(wire) as Record<string, unknown>
    // JSON-equivalent object with different key order
    const reordered = JSON.stringify({ version: obj['version'], ...obj })
    expect(() => decodeEnvelope(reordered)).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
  })

  it('rejects exponent-formatted numbers', () => {
    const wire = encodeEnvelope(header, mac, payload).replace('"seq":42', '"seq":4.2e1')
    expect(() => decodeEnvelope(wire)).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
  })

  it('rejects header fields with invalid charsets', () => {
    expect(() => encodeMacInput({ ...header, sessionId: 'evil"inject' }, payload)).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
    expect(() => encodeMacInput({ ...header, nonce: 'not base64 at all!!' }, payload)).toThrowError(
      expect.objectContaining({ code: 'SERIALIZATION_FAILED' }),
    )
  })

  it('a payload containing "mac" cannot confuse the mac extraction', () => {
    const sneaky = '{"mac":"attacker","payload":"x"}'
    const wire = encodeEnvelope(header, mac, sneaky)
    const decoded = decodeEnvelope(wire)
    expect(decoded.mac).toBe(mac)
    expect(decoded.payloadJson).toBe(sneaky)
  })

  it('errors carry docs urls', () => {
    try {
      decodeEnvelope('nope')
      expect.unreachable()
    } catch (error) {
      expect(isBridgeError(error)).toBe(true)
      if (isBridgeError(error)) {
        expect(error.docsUrl).toBe('https://securebridge.dev/errors/serialization-failed')
      }
    }
  })
})

describe('headerAad', () => {
  it('is the header object without mac and payload', () => {
    expect(headerAad(header)).toBe(
      `{"protocol":"SB1","version":1,"sessionId":"${header.sessionId}",` +
        `"messageId":"${header.messageId}","seq":42,"timestamp":1720000000000,` +
        `"nonce":"${header.nonce}"}`,
    )
  })
})
