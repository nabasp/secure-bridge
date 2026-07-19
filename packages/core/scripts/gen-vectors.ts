/**
 * Test-vector generator. Run once from the reference TS implementation:
 *
 *   pnpm --filter @secure-bridge/core gen-vectors
 *
 * Output: protocol-spec/test-vectors/*.json — asserted byte-exact by the
 * TS (vitest), Kotlin (JUnit) and Swift (XCTest) suites. All inputs are
 * deterministic (HMAC-based DRBG), so regeneration is reproducible.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { createHmac } from 'node:crypto'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  ReplayWindow,
  encodeConnect,
  encodeFinished,
  encodeHandshake,
  encodeMacInput,
  encodeEnvelope,
  headerAad,
  concatBytes,
  toBase64,
  u64be,
  utf8Encode,
  type EnvelopeHeader,
} from '../src/index'
import { deriveRawKeys, detBytes, nodeProvider } from '../test/helpers/node-provider'

const outDir = join(dirname(fileURLToPath(import.meta.url)), '../../../protocol-spec/test-vectors')
mkdirSync(outDir, { recursive: true })

function writeVectors(name: string, data: unknown): void {
  writeFileSync(join(outDir, name), JSON.stringify(data, null, 2) + '\n')
  console.log(`wrote ${name}`)
}

function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return new Uint8Array(createHmac('sha256', key).update(data).digest())
}

// ---------------------------------------------------------------- hkdf.json

const hkdfCases = ['alpha', 'bravo', 'charlie'].map((name) => {
  const clientRandom = detBytes(`hkdf/${name}/client`, 32)
  const serverRandom = detBytes(`hkdf/${name}/server`, 32)
  const keyMaterial = detBytes(`hkdf/${name}/ikm`, 32)
  const raw = deriveRawKeys({ clientRandom, serverRandom, keyMaterial })
  return {
    name,
    clientRandom: toBase64(clientRandom),
    serverRandom: toBase64(serverRandom),
    keyMaterial: toBase64(keyMaterial),
    expected: {
      master: toBase64(raw.master),
      kMacW2N: toBase64(raw.macW2N),
      kMacN2W: toBase64(raw.macN2W),
      kEncW2N: toBase64(raw.encW2N),
      kEncN2W: toBase64(raw.encN2W),
      noncePrefix: toBase64(raw.noncePrefix),
    },
  }
})

writeVectors('hkdf.json', {
  description:
    'HKDF-SHA256 key schedule: master = Extract(salt=clientRandom||serverRandom, ikm=keyMaterial); keys = Expand(master, label, 32); noncePrefix = Expand(master, "sb1 nonce prefix", 4)',
  labels: {
    kMacW2N: 'sb1 mac web->native',
    kMacN2W: 'sb1 mac native->web',
    kEncW2N: 'sb1 enc web->native',
    kEncN2W: 'sb1 enc native->web',
    noncePrefix: 'sb1 nonce prefix',
  },
  cases: hkdfCases,
})

// -------------------------------------------------------- envelope-mac.json

interface EnvelopeCaseInput {
  name: string
  direction: 'w2n' | 'n2w'
  header: EnvelopeHeader
  payloadJson: string
}

const envelopeInputs: EnvelopeCaseInput[] = [
  {
    name: 'simple-object-w2n',
    direction: 'w2n',
    header: {
      protocol: 'SB1',
      version: 1,
      sessionId: '0f8fad5b-d9cb-469f-a165-70867728950e',
      messageId: '7c9e6679-7425-40de-944b-e07fc1f90ae7',
      seq: 1,
      timestamp: 1720000000000,
      nonce: toBase64(detBytes('env/1/nonce', 12)),
    },
    payloadJson: '{"event":"ready"}',
  },
  {
    name: 'nested-payload-n2w',
    direction: 'n2w',
    header: {
      protocol: 'SB1',
      version: 1,
      sessionId: '0f8fad5b-d9cb-469f-a165-70867728950e',
      messageId: '9b2b6f5c-6f0a-4a1e-8b2f-000000000002',
      seq: 42,
      timestamp: 1720000060500,
      nonce: toBase64(detBytes('env/2/nonce', 12)),
    },
    payloadJson: '{"user":{"id":7,"name":"Ada"},"roles":["admin","dev"],"active":true}',
  },
  {
    name: 'unicode-payload-w2n',
    direction: 'w2n',
    header: {
      protocol: 'SB1',
      version: 1,
      sessionId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeffff',
      messageId: '11111111-2222-4333-8444-555555555555',
      seq: 1000000,
      timestamp: 1720000123456,
      nonce: toBase64(detBytes('env/3/nonce', 12)),
    },
    payloadJson: '{"text":"héllo wörld \\u00e9 ☃","n":-3.5,"nil":null}',
  },
  {
    name: 'payload-containing-mac-key-n2w',
    direction: 'n2w',
    header: {
      protocol: 'SB1',
      version: 1,
      sessionId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeffff',
      messageId: '11111111-2222-4333-8444-666666666666',
      seq: 2,
      timestamp: 1720000000001,
      nonce: toBase64(detBytes('env/4/nonce', 12)),
    },
    payloadJson: '{"mac":"decoy","payload":"decoy"}',
  },
]

const envKeys = deriveRawKeys({
  clientRandom: detBytes('env/keys/client', 32),
  serverRandom: detBytes('env/keys/server', 32),
  keyMaterial: detBytes('env/keys/ikm', 32),
})

const envelopeCases = envelopeInputs.map((input) => {
  const key = input.direction === 'w2n' ? envKeys.macW2N : envKeys.macN2W
  const macInput = encodeMacInput(input.header, input.payloadJson)
  const mac = hmacSha256(key, utf8Encode(macInput))
  return {
    name: input.name,
    direction: input.direction,
    kMac: toBase64(key),
    header: input.header,
    payloadJson: input.payloadJson,
    macInput,
    expectedMac: toBase64(mac),
    wire: encodeEnvelope(input.header, toBase64(mac), input.payloadJson),
  }
})

writeVectors('envelope-mac.json', {
  description:
    'HMAC-SHA256 over the canonical envelope with mac="". macInput and wire are the exact canonical bytes (UTF-8).',
  cases: envelopeCases,
})

// ------------------------------------------------------------ aes-gcm.json

const gcmKeys = deriveRawKeys({
  clientRandom: detBytes('gcm/keys/client', 32),
  serverRandom: detBytes('gcm/keys/server', 32),
  keyMaterial: detBytes('gcm/keys/ikm', 32),
})

interface GcmCaseInput {
  name: string
  direction: 'w2n' | 'n2w'
  seq: number
  header: Omit<EnvelopeHeader, 'nonce' | 'seq'>
  plaintext: string
}

const gcmInputs: GcmCaseInput[] = [
  {
    name: 'first-message-w2n',
    direction: 'w2n',
    seq: 1,
    header: {
      protocol: 'SB1',
      version: 1,
      sessionId: '2f1e8d3c-4b5a-4968-8776-655443322110',
      messageId: 'c0ffee00-1111-4222-8333-444455556666',
      timestamp: 1720000000000,
    },
    plaintext: '{"event":"payment","amount":500,"currency":"USD"}',
  },
  {
    name: 'reply-n2w',
    direction: 'n2w',
    seq: 7,
    header: {
      protocol: 'SB1',
      version: 1,
      sessionId: '2f1e8d3c-4b5a-4968-8776-655443322110',
      messageId: 'c0ffee00-1111-4222-8333-444455557777',
      timestamp: 1720000000450,
    },
    plaintext: '{"status":"approved"}',
  },
  {
    name: 'large-counter-w2n',
    direction: 'w2n',
    seq: 4294967295,
    header: {
      protocol: 'SB1',
      version: 1,
      sessionId: '2f1e8d3c-4b5a-4968-8776-655443322110',
      messageId: 'c0ffee00-1111-4222-8333-444455558888',
      timestamp: 1720009999999,
    },
    plaintext: '"final message before rekey"',
  },
]

const gcmCases = await Promise.all(
  gcmInputs.map(async (input) => {
    const key = input.direction === 'w2n' ? gcmKeys.encW2N : gcmKeys.encN2W
    const nonceBytes = concatBytes(gcmKeys.noncePrefix, u64be(input.seq))
    const header: EnvelopeHeader = { ...input.header, seq: input.seq, nonce: toBase64(nonceBytes) }
    const aad = headerAad(header)
    const sealed = await nodeProvider.aesGcmSeal(
      key,
      nonceBytes,
      utf8Encode(aad),
      utf8Encode(input.plaintext),
    )
    return {
      name: input.name,
      direction: input.direction,
      key: toBase64(key),
      noncePrefix: toBase64(gcmKeys.noncePrefix),
      counter: input.seq,
      nonce: toBase64(nonceBytes),
      header,
      aad,
      plaintext: input.plaintext,
      expectedCiphertext: toBase64(sealed.ciphertext),
      expectedTag: toBase64(sealed.tag),
    }
  }),
)

writeVectors('aes-gcm.json', {
  description:
    'AES-256-GCM: nonce = 4-byte session prefix || 8-byte big-endian counter (= seq); AAD = canonical header JSON (no mac/payload), UTF-8.',
  cases: gcmCases,
})

// ------------------------------------------------ handshake-transcript.json

const hsCases = ['mode1', 'mode2'].map((name, index) => {
  const mode = (index + 1) as 1 | 2
  const clientRandom = detBytes(`hs/${name}/client`, 32)
  const serverRandom = detBytes(`hs/${name}/server`, 32)
  const keyMaterial = detBytes(`hs/${name}/ikm`, 32)
  const sessionId = `d${index}000000-1111-4222-8333-44445555666${index}`
  const connectRaw = encodeConnect({
    supportedVersions: [1],
    clientRandom: toBase64(clientRandom),
  })
  const handshakeRaw = encodeHandshake({
    chosenVersion: 1,
    mode,
    serverRandom: toBase64(serverRandom),
    sessionId,
    keyMaterial: toBase64(keyMaterial),
  })
  const raw = deriveRawKeys({ clientRandom, serverRandom, keyMaterial })
  const transcript = concatBytes(utf8Encode(connectRaw), utf8Encode(handshakeRaw))
  const webMac = hmacSha256(raw.macW2N, transcript)
  const nativeMac = hmacSha256(raw.macN2W, transcript)
  return {
    name,
    mode,
    connect: connectRaw,
    handshake: handshakeRaw,
    expectedWebFinishedMac: toBase64(webMac),
    expectedNativeFinishedMac: toBase64(nativeMac),
    webFinished: encodeFinished({ transcriptMac: toBase64(webMac) }),
    nativeFinished: encodeFinished({ transcriptMac: toBase64(nativeMac) }),
  }
})

writeVectors('handshake-transcript.json', {
  description:
    'FINISHED transcript MACs: HMAC-SHA256 over utf8(connect)||utf8(handshake). Web FINISHED keyed with k_mac_w2n, native FINISHED with k_mac_n2w; keys derived from the randoms embedded in the messages.',
  cases: hsCases,
})

// -------------------------------------------------------- replay-window.json

interface ReplayStep {
  seq: number
  nonce: string
  timestamp: number
  now: number
  expect?: string
}

const replayCaseDefs: { name: string; windowMs: number; steps: ReplayStep[] }[] = [
  {
    name: 'happy-path-with-gap',
    windowMs: 60000,
    steps: [
      { seq: 1, nonce: 'n-01', timestamp: 100000, now: 100000 },
      { seq: 2, nonce: 'n-02', timestamp: 100100, now: 100150 },
      { seq: 5, nonce: 'n-05', timestamp: 100200, now: 100250 },
      { seq: 6, nonce: 'n-06', timestamp: 100300, now: 100300 },
    ],
  },
  {
    name: 'replay-and-decrease-rejected',
    windowMs: 60000,
    steps: [
      { seq: 1, nonce: 'n-01', timestamp: 100000, now: 100000 },
      { seq: 1, nonce: 'n-99', timestamp: 100100, now: 100100 },
      { seq: 3, nonce: 'n-03', timestamp: 100200, now: 100200 },
      { seq: 2, nonce: 'n-02', timestamp: 100300, now: 100300 },
      { seq: 4, nonce: 'n-01', timestamp: 100400, now: 100400 },
    ],
  },
  {
    name: 'timestamp-window',
    windowMs: 60000,
    steps: [
      { seq: 1, nonce: 'n-01', timestamp: 40000, now: 100000 },
      { seq: 1, nonce: 'n-01', timestamp: 40001, now: 100000 },
      { seq: 2, nonce: 'n-02', timestamp: 170000, now: 100000 },
      { seq: 3, nonce: 'n-03', timestamp: 100000, now: 100000 },
    ],
  },
  {
    name: 'eviction-allows-old-nonce-after-window',
    windowMs: 1000,
    steps: [
      { seq: 1, nonce: 'n-a', timestamp: 1000, now: 1000 },
      { seq: 2, nonce: 'n-a', timestamp: 1500, now: 1500 },
      { seq: 3, nonce: 'n-fresh', timestamp: 5000, now: 5000 },
      // n-a evicted (ts 1000 < 5000-1000), so reusing it is allowed by the
      // nonce cache; seq still enforces forward progress.
      { seq: 4, nonce: 'n-a', timestamp: 5100, now: 5100 },
    ],
  },
]

const replayCases = replayCaseDefs.map((def) => {
  const window = new ReplayWindow(def.windowMs)
  const steps = def.steps.map((step) => {
    const verdict = window.check(step.seq, step.nonce, step.timestamp, step.now)
    if (verdict === 'ok') window.commit(step.seq, step.nonce, step.timestamp, step.now)
    return { ...step, expect: verdict === 'ok' ? 'accept' : verdict }
  })
  return { name: def.name, windowMs: def.windowMs, steps }
})

writeVectors('replay-window.json', {
  description:
    'Replay-window decisions. expect: accept | timestamp | sequence | nonce (checked in that order). State updates only on accept.',
  cases: replayCases,
})

console.log('done')
