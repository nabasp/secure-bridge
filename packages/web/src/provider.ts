/**
 * WebCrypto (SubtleCrypto) provider — the only crypto used by the web SDK.
 * No userland crypto. Session keys are derived and held as non-extractable
 * CryptoKey objects; nothing in this module can return key bytes. The only
 * derived raw bits are the 4-byte GCM nonce prefix, which is public wire
 * data by design.
 */
import {
  GCM_TAG_BYTES,
  HKDF_INFO,
  NONCE_PREFIX_BYTES,
  concatBytes,
  utf8Encode,
  type AeadResult,
  type CryptoProvider,
  type KeyDerivationInput,
  type SessionKeys,
} from '@secure-bridge/core'

const subtle = globalThis.crypto.subtle

function hkdfParams(info: string, salt: Uint8Array): HkdfParams {
  return {
    name: 'HKDF',
    hash: 'SHA-256',
    salt: salt as BufferSource,
    info: utf8Encode(info) as BufferSource,
  }
}

async function deriveMacKey(master: CryptoKey, info: string, salt: Uint8Array): Promise<CryptoKey> {
  return subtle.deriveKey(
    hkdfParams(info, salt),
    master,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false, // non-extractable
    ['sign', 'verify'],
  )
}

async function deriveEncKey(master: CryptoKey, info: string, salt: Uint8Array): Promise<CryptoKey> {
  return subtle.deriveKey(
    hkdfParams(info, salt),
    master,
    { name: 'AES-GCM', length: 256 },
    false, // non-extractable
    ['encrypt', 'decrypt'],
  )
}

export const webCryptoProvider: CryptoProvider<CryptoKey> = {
  randomBytes(length: number): Uint8Array {
    const bytes = new Uint8Array(length)
    globalThis.crypto.getRandomValues(bytes)
    return bytes
  },

  async deriveSessionKeys(input: KeyDerivationInput): Promise<SessionKeys<CryptoKey>> {
    const salt = concatBytes(input.clientRandom, input.serverRandom)
    const master = await subtle.importKey('raw', input.keyMaterial as BufferSource, 'HKDF', false, [
      'deriveKey',
      'deriveBits',
    ])
    const [macW2N, macN2W] = await Promise.all([
      deriveMacKey(master, HKDF_INFO.macW2N, salt),
      deriveMacKey(master, HKDF_INFO.macN2W, salt),
    ])
    const noncePrefix = new Uint8Array(
      await subtle.deriveBits(
        hkdfParams(HKDF_INFO.noncePrefix, salt),
        master,
        NONCE_PREFIX_BYTES * 8,
      ),
    )
    if (input.mode === 2) {
      const [encW2N, encN2W] = await Promise.all([
        deriveEncKey(master, HKDF_INFO.encW2N, salt),
        deriveEncKey(master, HKDF_INFO.encN2W, salt),
      ])
      return { mode: input.mode, macW2N, macN2W, encW2N, encN2W, noncePrefix }
    }
    return { mode: input.mode, macW2N, macN2W, noncePrefix }
  },

  async hmacSign(key: CryptoKey, data: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(await subtle.sign('HMAC', key, data as BufferSource))
  },

  async hmacVerify(key: CryptoKey, data: Uint8Array, mac: Uint8Array): Promise<boolean> {
    // SubtleCrypto.verify performs the comparison internally (constant-time).
    return subtle.verify('HMAC', key, mac as BufferSource, data as BufferSource)
  },

  async aesGcmSeal(
    key: CryptoKey,
    nonce: Uint8Array,
    aad: Uint8Array,
    plaintext: Uint8Array,
  ): Promise<AeadResult> {
    const sealed = new Uint8Array(
      await subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce as BufferSource,
          additionalData: aad as BufferSource,
          tagLength: GCM_TAG_BYTES * 8,
        },
        key,
        plaintext as BufferSource,
      ),
    )
    return {
      ciphertext: sealed.slice(0, sealed.length - GCM_TAG_BYTES),
      tag: sealed.slice(sealed.length - GCM_TAG_BYTES),
    }
  },

  async aesGcmOpen(
    key: CryptoKey,
    nonce: Uint8Array,
    aad: Uint8Array,
    ciphertext: Uint8Array,
    tag: Uint8Array,
  ): Promise<Uint8Array | null> {
    try {
      const plaintext = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: nonce as BufferSource,
          additionalData: aad as BufferSource,
          tagLength: GCM_TAG_BYTES * 8,
        },
        key,
        concatBytes(ciphertext, tag) as BufferSource,
      )
      return new Uint8Array(plaintext)
    } catch {
      return null
    }
  },

  // CryptoKey handles cannot be zeroized from JS; dropping the references
  // (SecureSession.close) is the best the platform allows.
}
