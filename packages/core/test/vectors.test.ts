/**
 * Cross-platform test-vector parity suite (TypeScript side).
 * Kotlin (JUnit) and Swift (XCTest) run the same assertions over the same
 * JSON files; CI fails if any platform diverges.
 */
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHmac } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import {
  ReplayWindow,
  concatBytes,
  decodeConnect,
  decodeHandshake,
  encodeEnvelope,
  encodeMacInput,
  fromBase64,
  headerAad,
  toBase64,
  u64be,
  utf8Encode,
  type EnvelopeHeader,
} from '../src/index'
import { deriveRawKeys, nodeProvider } from './helpers/node-provider'

const vectorsDir = join(
  dirname(fileURLToPath(import.meta.url)),
  '../../../protocol-spec/test-vectors',
)

function loadVectors<T>(name: string): T {
  return JSON.parse(readFileSync(join(vectorsDir, name), 'utf-8')) as T
}

function b64(text: string): Uint8Array {
  const bytes = fromBase64(text)
  if (bytes === null) throw new Error('vector contains invalid base64')
  return bytes
}

describe('hkdf.json', () => {
  interface HkdfVectors {
    cases: {
      name: string
      clientRandom: string
      serverRandom: string
      keyMaterial: string
      expected: {
        master: string
        kMacW2N: string
        kMacN2W: string
        kEncW2N: string
        kEncN2W: string
        noncePrefix: string
      }
    }[]
  }
  const vectors = loadVectors<HkdfVectors>('hkdf.json')

  it.each(vectors.cases)('derives all keys for $name', (testCase) => {
    const raw = deriveRawKeys({
      clientRandom: b64(testCase.clientRandom),
      serverRandom: b64(testCase.serverRandom),
      keyMaterial: b64(testCase.keyMaterial),
    })
    expect(toBase64(raw.master)).toBe(testCase.expected.master)
    expect(toBase64(raw.macW2N)).toBe(testCase.expected.kMacW2N)
    expect(toBase64(raw.macN2W)).toBe(testCase.expected.kMacN2W)
    expect(toBase64(raw.encW2N)).toBe(testCase.expected.kEncW2N)
    expect(toBase64(raw.encN2W)).toBe(testCase.expected.kEncN2W)
    expect(toBase64(raw.noncePrefix)).toBe(testCase.expected.noncePrefix)
  })
})

describe('envelope-mac.json', () => {
  interface EnvelopeVectors {
    cases: {
      name: string
      kMac: string
      header: EnvelopeHeader
      payloadJson: string
      macInput: string
      expectedMac: string
      wire: string
    }[]
  }
  const vectors = loadVectors<EnvelopeVectors>('envelope-mac.json')

  it.each(vectors.cases)('reproduces canonical bytes and MAC for $name', (testCase) => {
    const macInput = encodeMacInput(testCase.header, testCase.payloadJson)
    expect(macInput).toBe(testCase.macInput)
    const mac = new Uint8Array(
      createHmac('sha256', b64(testCase.kMac)).update(utf8Encode(macInput)).digest(),
    )
    expect(toBase64(mac)).toBe(testCase.expectedMac)
    expect(encodeEnvelope(testCase.header, toBase64(mac), testCase.payloadJson)).toBe(testCase.wire)
  })
})

describe('aes-gcm.json', () => {
  interface GcmVectors {
    cases: {
      name: string
      key: string
      noncePrefix: string
      counter: number
      nonce: string
      header: EnvelopeHeader
      aad: string
      plaintext: string
      expectedCiphertext: string
      expectedTag: string
    }[]
  }
  const vectors = loadVectors<GcmVectors>('aes-gcm.json')

  it.each(vectors.cases)('reproduces nonce, AAD, ct and tag for $name', async (testCase) => {
    const nonce = concatBytes(b64(testCase.noncePrefix), u64be(testCase.counter))
    expect(toBase64(nonce)).toBe(testCase.nonce)
    expect(headerAad(testCase.header)).toBe(testCase.aad)
    const sealed = await nodeProvider.aesGcmSeal(
      b64(testCase.key),
      nonce,
      utf8Encode(testCase.aad),
      utf8Encode(testCase.plaintext),
    )
    expect(toBase64(sealed.ciphertext)).toBe(testCase.expectedCiphertext)
    expect(toBase64(sealed.tag)).toBe(testCase.expectedTag)
    // and the inverse direction
    const opened = await nodeProvider.aesGcmOpen(
      b64(testCase.key),
      nonce,
      utf8Encode(testCase.aad),
      b64(testCase.expectedCiphertext),
      b64(testCase.expectedTag),
    )
    expect(opened).not.toBeNull()
    expect(new TextDecoder().decode(opened as Uint8Array)).toBe(testCase.plaintext)
  })
})

describe('handshake-transcript.json', () => {
  interface TranscriptVectors {
    cases: {
      name: string
      mode: number
      connect: string
      handshake: string
      expectedWebFinishedMac: string
      expectedNativeFinishedMac: string
      webFinished: string
      nativeFinished: string
    }[]
  }
  const vectors = loadVectors<TranscriptVectors>('handshake-transcript.json')

  it.each(vectors.cases)('reproduces transcript MACs for $name', (testCase) => {
    const connect = decodeConnect(testCase.connect)
    const handshake = decodeHandshake(testCase.handshake)
    const raw = deriveRawKeys({
      clientRandom: b64(connect.clientRandom),
      serverRandom: b64(handshake.serverRandom),
      keyMaterial: b64(handshake.keyMaterial),
    })
    const transcript = concatBytes(utf8Encode(testCase.connect), utf8Encode(testCase.handshake))
    const webMac = new Uint8Array(createHmac('sha256', raw.macW2N).update(transcript).digest())
    const nativeMac = new Uint8Array(createHmac('sha256', raw.macN2W).update(transcript).digest())
    expect(toBase64(webMac)).toBe(testCase.expectedWebFinishedMac)
    expect(toBase64(nativeMac)).toBe(testCase.expectedNativeFinishedMac)
    expect(`{"type":"FINISHED","transcriptMac":"${toBase64(webMac)}"}`).toBe(testCase.webFinished)
    expect(`{"type":"FINISHED","transcriptMac":"${toBase64(nativeMac)}"}`).toBe(
      testCase.nativeFinished,
    )
  })
})

describe('replay-window.json', () => {
  interface ReplayVectors {
    cases: {
      name: string
      windowMs: number
      steps: { seq: number; nonce: string; timestamp: number; now: number; expect: string }[]
    }[]
  }
  const vectors = loadVectors<ReplayVectors>('replay-window.json')

  it.each(vectors.cases)('matches decisions for $name', (testCase) => {
    const window = new ReplayWindow(testCase.windowMs)
    for (const [index, step] of testCase.steps.entries()) {
      const verdict = window.check(step.seq, step.nonce, step.timestamp, step.now)
      const expected = step.expect === 'accept' ? 'ok' : step.expect
      expect(verdict, `step ${index}`).toBe(expected)
      if (verdict === 'ok') window.commit(step.seq, step.nonce, step.timestamp, step.now)
    }
  })
})
