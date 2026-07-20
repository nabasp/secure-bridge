// DEMO ONLY — a browser-resident "native host" so the demo runs in a plain
// browser. It speaks the real protocol via @secure-bridge/core (native role)
// and hands the page a MessagePort exactly like the iOS isolated-world shim
// does. Never ship anything like this in a real app: the whole point of the
// native side is that it lives OUTSIDE the page.
import {
  NativeHandshake,
  SecureSession,
  decodeFrame,
  encodeFrame,
  peekType,
  toBase64,
  isBridgeError,
  concatBytes,
  utf8Encode,
  HKDF_INFO,
  NONCE_PREFIX_BYTES,
  GCM_TAG_BYTES,
  type AeadResult,
  type CryptoProvider,
  type Frame,
  type KeyDerivationInput,
  type ProtocolMode,
  type SessionKeys,
} from '@secure-bridge/core'

// DEMO ONLY WebCrypto provider (mirrors the SDK's internal provider).
const subtle = globalThis.crypto.subtle

function hkdfParams(info: string, salt: Uint8Array): HkdfParams {
  return {
    name: 'HKDF',
    hash: 'SHA-256',
    salt: salt as BufferSource,
    info: utf8Encode(info) as BufferSource,
  }
}

const provider: CryptoProvider<CryptoKey> = {
  randomBytes: (n) => globalThis.crypto.getRandomValues(new Uint8Array(n)),
  async deriveSessionKeys(input: KeyDerivationInput): Promise<SessionKeys<CryptoKey>> {
    const salt = concatBytes(input.clientRandom, input.serverRandom)
    const master = await subtle.importKey('raw', input.keyMaterial as BufferSource, 'HKDF', false, [
      'deriveKey',
      'deriveBits',
    ])
    const mac = (info: string) =>
      subtle.deriveKey(
        hkdfParams(info, salt),
        master,
        { name: 'HMAC', hash: 'SHA-256', length: 256 },
        false,
        ['sign', 'verify'],
      )
    const enc = (info: string) =>
      subtle.deriveKey(hkdfParams(info, salt), master, { name: 'AES-GCM', length: 256 }, false, [
        'encrypt',
        'decrypt',
      ])
    const noncePrefix = new Uint8Array(
      await subtle.deriveBits(
        hkdfParams(HKDF_INFO.noncePrefix, salt),
        master,
        NONCE_PREFIX_BYTES * 8,
      ),
    )
    if (input.mode === 2) {
      return {
        mode: input.mode,
        macW2N: await mac(HKDF_INFO.macW2N),
        macN2W: await mac(HKDF_INFO.macN2W),
        encW2N: await enc(HKDF_INFO.encW2N),
        encN2W: await enc(HKDF_INFO.encN2W),
        noncePrefix,
      }
    }
    return {
      mode: input.mode,
      macW2N: await mac(HKDF_INFO.macW2N),
      macN2W: await mac(HKDF_INFO.macN2W),
      noncePrefix,
    }
  },
  hmacSign: async (key, data) =>
    new Uint8Array(await subtle.sign('HMAC', key, data as BufferSource)),
  hmacVerify: (key, data, mac) =>
    subtle.verify('HMAC', key, mac as BufferSource, data as BufferSource),
  async aesGcmSeal(key, nonce, aad, plaintext): Promise<AeadResult> {
    const sealed = new Uint8Array(
      await subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce as BufferSource,
          additionalData: aad as BufferSource,
          tagLength: 128,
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
  async aesGcmOpen(key, nonce, aad, ciphertext, tag) {
    try {
      return new Uint8Array(
        await subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: nonce as BufferSource,
            additionalData: aad as BufferSource,
            tagLength: 128,
          },
          key,
          concatBytes(ciphertext, tag) as BufferSource,
        ),
      )
    } catch {
      return null
    }
  },
}

export interface MockHostController {
  readonly active: boolean
  mode: ProtocolMode
}

const PORT_REQUEST = '__secure_bridge_request_port__'
const PORT_HANDOFF = '__secure_bridge_port__'

/**
 * DEMO ONLY. Installs the mock host unless a real native host is present
 * (Android injected object). Returns a controller for the demo UI.
 */
export function installMockHost(): MockHostController {
  const controller = { active: false, mode: 1 as ProtocolMode }
  if ('SecureBridgeChannel' in globalThis) return controller // real Android host
  controller.active = true

  let handshake: NativeHandshake<CryptoKey> | null = null
  let session: SecureSession<CryptoKey> | null = null
  let hostPort: MessagePort | null = null

  const sendFrame = async (frame: Frame): Promise<void> => {
    if (session === null || hostPort === null) return
    hostPort.postMessage(await session.seal(encodeFrame(frame)))
  }

  const handleData = async (frame: Frame & { t: 'DATA' }): Promise<void> => {
    const data = frame.d as { event?: string } | null
    if (frame.id === undefined) return
    let response: unknown = frame.d
    if (data !== null && typeof data === 'object') {
      if (data.event === 'getDeviceInfo') {
        response = {
          platform: 'browser (mock native host)',
          model: navigator.userAgent.slice(0, 60),
          os: navigator.platform || 'unknown',
        }
      } else if (data.event === 'tamper') {
        // The "attack": write a raw forged envelope directly on the channel.
        const fake =
          '{"protocol":"SB1","version":1,"sessionId":"' +
          (session?.sessionId ?? '00000000-0000-4000-8000-000000000000') +
          '","messageId":"00000000-0000-4000-8000-00000000dead","seq":999999,"timestamp":' +
          String(Date.now()) +
          ',"nonce":"' +
          toBase64(provider.randomBytes(12)) +
          '","mac":"' +
          toBase64(provider.randomBytes(32)) +
          '","payload":{"t":"DATA","d":{"forged":true}}}'
        hostPort?.postMessage(fake)
        response = { injected: true }
      }
    }
    await sendFrame({ t: 'DATA', re: frame.id, d: response })
  }

  const handleRaw = async (raw: string): Promise<void> => {
    try {
      const type = peekType(raw)
      if (type === 'CONNECT') {
        session?.close()
        session = null
        handshake = new NativeHandshake(provider, { mode: controller.mode })
        hostPort?.postMessage(await handshake.receiveConnect(raw))
        return
      }
      if (type === 'FINISHED' && handshake !== null) {
        const { finishedRaw, readyRaw, result } = await handshake.receiveFinished(raw)
        session = new SecureSession({
          provider,
          keys: result.keys,
          sessionId: result.sessionId,
          version: result.version,
          mode: result.mode,
          role: 'native',
        })
        handshake = null
        hostPort?.postMessage(finishedRaw)
        hostPort?.postMessage(readyRaw)
        return
      }
      if (session !== null) {
        const opened = await session.open(raw)
        const frame = decodeFrame(opened.payloadJson)
        if (frame.t === 'DATA') await handleData(frame)
        else if (frame.t === 'PING') await sendFrame({ t: 'PONG' })
      }
    } catch (error) {
      // mock host logs rejections like the native debug menus do
      if (isBridgeError(error)) console.info('[mock-host] rejected:', error.code)
    }
  }

  window.addEventListener('message', (event) => {
    if (event.data !== PORT_REQUEST) return
    const channel = new MessageChannel()
    hostPort = channel.port1
    hostPort.onmessage = (msg) => {
      if (typeof msg.data === 'string') void handleRaw(msg.data)
    }
    window.postMessage(PORT_HANDOFF, window.location.origin, [channel.port2])
  })

  return controller
}
