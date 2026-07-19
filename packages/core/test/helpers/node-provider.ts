/**
 * DEV/TEST ONLY crypto provider backed by node:crypto.
 *
 * Never shipped: lives outside src/ so it cannot end up in dist. It exposes
 * raw HKDF outputs (deriveRawKeys) solely for test-vector generation — the
 * public CryptoProvider contract never returns key bytes.
 */
import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto'
import {
  HKDF_INFO,
  NONCE_PREFIX_BYTES,
  concatBytes,
  type CryptoProvider,
  type KeyDerivationInput,
  type SessionKeys,
} from '../../src/index'

export function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  return new Uint8Array(createHmac('sha256', salt).update(ikm).digest())
}

export function hkdfExpand(prk: Uint8Array, info: string | Uint8Array, length: number): Uint8Array {
  const infoBytes = typeof info === 'string' ? new TextEncoder().encode(info) : info
  const blocks: Uint8Array[] = []
  let previous = new Uint8Array(0)
  let generated = 0
  for (let counter = 1; generated < length; counter++) {
    const hmac = createHmac('sha256', prk)
    hmac.update(previous)
    hmac.update(infoBytes)
    hmac.update(Uint8Array.of(counter))
    previous = new Uint8Array(hmac.digest())
    blocks.push(previous)
    generated += previous.length
  }
  return concatBytes(...blocks).slice(0, length)
}

export interface RawSessionKeys {
  master: Uint8Array
  macW2N: Uint8Array
  macN2W: Uint8Array
  encW2N: Uint8Array
  encN2W: Uint8Array
  noncePrefix: Uint8Array
}

export function deriveRawKeys(input: {
  clientRandom: Uint8Array
  serverRandom: Uint8Array
  keyMaterial: Uint8Array
}): RawSessionKeys {
  const salt = concatBytes(input.clientRandom, input.serverRandom)
  const master = hkdfExtract(salt, input.keyMaterial)
  return {
    master,
    macW2N: hkdfExpand(master, HKDF_INFO.macW2N, 32),
    macN2W: hkdfExpand(master, HKDF_INFO.macN2W, 32),
    encW2N: hkdfExpand(master, HKDF_INFO.encW2N, 32),
    encN2W: hkdfExpand(master, HKDF_INFO.encN2W, 32),
    noncePrefix: hkdfExpand(master, HKDF_INFO.noncePrefix, NONCE_PREFIX_BYTES),
  }
}

export const nodeProvider: CryptoProvider<Uint8Array> = {
  randomBytes(length: number): Uint8Array {
    return new Uint8Array(randomBytes(length))
  },

  deriveSessionKeys(input: KeyDerivationInput): Promise<SessionKeys<Uint8Array>> {
    const raw = deriveRawKeys(input)
    const keys: SessionKeys<Uint8Array> = {
      mode: input.mode,
      macW2N: raw.macW2N,
      macN2W: raw.macN2W,
      ...(input.mode === 2 ? { encW2N: raw.encW2N, encN2W: raw.encN2W } : {}),
      noncePrefix: raw.noncePrefix,
    }
    return Promise.resolve(keys)
  },

  hmacSign(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
    return Promise.resolve(new Uint8Array(createHmac('sha256', key).update(data).digest()))
  },

  async hmacVerify(key: Uint8Array, data: Uint8Array, mac: Uint8Array): Promise<boolean> {
    const expected = await this.hmacSign(key, data)
    return mac.length === expected.length && timingSafeEqual(expected, mac)
  },

  aesGcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array) {
    const cipher = createCipheriv('aes-256-gcm', key, nonce)
    cipher.setAAD(aad)
    const ciphertext = concatBytes(
      new Uint8Array(cipher.update(plaintext)),
      new Uint8Array(cipher.final()),
    )
    return Promise.resolve({ ciphertext, tag: new Uint8Array(cipher.getAuthTag()) })
  },

  aesGcmOpen(
    key: Uint8Array,
    nonce: Uint8Array,
    aad: Uint8Array,
    ciphertext: Uint8Array,
    tag: Uint8Array,
  ) {
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, nonce)
      decipher.setAAD(aad)
      decipher.setAuthTag(tag)
      const plaintext = concatBytes(
        new Uint8Array(decipher.update(ciphertext)),
        new Uint8Array(decipher.final()),
      )
      return Promise.resolve(plaintext)
    } catch {
      return Promise.resolve(null)
    }
  },

  zeroize(keys: SessionKeys<Uint8Array>): void {
    keys.macW2N.fill(0)
    keys.macN2W.fill(0)
    keys.encW2N?.fill(0)
    keys.encN2W?.fill(0)
  },
}

/** Deterministic bytes for reproducible test vectors: HMAC-SHA256(label, counter). */
export function detBytes(label: string, length: number): Uint8Array {
  const out: Uint8Array[] = []
  let generated = 0
  for (let counter = 0; generated < length; counter++) {
    const block = new Uint8Array(
      createHmac('sha256', 'secure-bridge-test-vectors').update(`${label}:${counter}`).digest(),
    )
    out.push(block)
    generated += block.length
  }
  return concatBytes(...out).slice(0, length)
}
