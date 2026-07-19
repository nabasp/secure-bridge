/**
 * @secure-bridge/core — platform-independent Secure Bridge protocol.
 *
 * Transport-only: payloads are opaque. No platform code, no runtime
 * dependencies. Crypto is injected via the CryptoProvider interface;
 * no API in this package returns key material.
 */

export {
  ERROR_CODES,
  BridgeError,
  bridgeError,
  docsUrlFor,
  isBridgeError,
  type BridgeErrorCode,
} from './errors/index'

export {
  PROTOCOL_ID,
  PROTOCOL_VERSION,
  SUPPORTED_VERSIONS,
  RESERVED_TYPES,
  Mode,
  DEFAULTS,
  REKEY_MESSAGE_LIMIT,
  HKDF_INFO,
  CLIENT_RANDOM_BYTES,
  SERVER_RANDOM_BYTES,
  KEY_MATERIAL_BYTES,
  MAC_BYTES,
  NONCE_BYTES,
  NONCE_PREFIX_BYTES,
  GCM_TAG_BYTES,
  oppositeDirection,
  type Direction,
  type ProtocolMode,
  type ReservedType,
} from './protocol/constants'

export {
  toBase64,
  fromBase64,
  utf8Encode,
  utf8Decode,
  concatBytes,
  u64be,
  constantTimeEqual,
  byteLengthUtf8,
} from './protocol/bytes'

export {
  encodeEnvelope,
  encodeMacInput,
  decodeEnvelope,
  headerAad,
  type EnvelopeHeader,
  type DecodedEnvelope,
} from './serializer/canonical'

export { jsonSerializer, type PayloadSerializer } from './serializer/json'

export {
  macKeyFor,
  encKeyFor,
  type AeadResult,
  type CryptoProvider,
  type KeyDerivationInput,
  type SessionKeys,
} from './crypto/provider'

export {
  encodeConnect,
  encodeHandshake,
  encodeFinished,
  encodeReady,
  decodeReady,
  decodeConnect,
  decodeHandshake,
  decodeFinished,
  isReady,
  peekType,
  type ConnectMessage,
  type HandshakeMessage,
  type FinishedMessage,
  type ReadyMessage,
} from './handshake/messages'

export {
  WebHandshake,
  NativeHandshake,
  type HandshakeResult,
  type NativeHandshakeConfig,
} from './handshake/machine'

export { encodeFrame, decodeFrame, type Frame } from './protocol/frames'

export { ReplayWindow, type ReplayVerdict } from './session/replay-window'
export { RateLimiter } from './session/rate-limiter'
export { SessionStateMachine, type SessionState, type StateListener } from './session/state'
export {
  SecureSession,
  type OpenedMessage,
  type SecureSessionInit,
  type SessionLimits,
} from './session/session'

export { type RawTransport } from './transport/index'
