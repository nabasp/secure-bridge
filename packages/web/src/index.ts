/**
 * @secure-bridge/web — browser SDK for Secure Bridge.
 *
 * WebCrypto only, zero runtime dependencies, no security-relevant options:
 * origins, mode, and limits are configured on the native side.
 */
export {
  createBridge,
  type Bridge,
  type CreateBridgeOptions,
  type RequestOptions,
  type SessionInfo,
} from './bridge'
export { detectNativeHost } from './channel'
export {
  BridgeError,
  isBridgeError,
  type BridgeErrorCode,
  type SessionState,
} from '@secure-bridge/core'
