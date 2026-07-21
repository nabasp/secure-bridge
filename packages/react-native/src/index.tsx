/**
 * @secure-bridge/react-native — attach the Secure Bridge native host onto a
 * `react-native-webview` instance. Transport-only; payloads are opaque.
 *
 * Security configuration lives on the native side (Android
 * `dev.securebridge`, iOS `SecureBridge`); this package is thin glue.
 */
export { useSecureBridge, type WebViewRef } from './useSecureBridge'
export type {
  SecureBridgeConfig,
  SecureBridgeMode,
  SecureBridgeError,
  SecureBridgeInstance,
  ResponderHandler,
  UseSecureBridgeResult,
} from './types'
