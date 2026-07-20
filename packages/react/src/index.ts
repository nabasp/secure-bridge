/**
 * @secure-bridge/react — React bindings for Secure Bridge.
 * No protocol logic; wraps @secure-bridge/web.
 */
export { BridgeProvider, useBridge, type BridgeProviderProps } from './provider'
export { useBridgeState, useConnection, useBridgeMessages, type ConnectionInfo } from './hooks'
export type { Bridge, BridgeError, SessionState, CreateBridgeOptions } from '@secure-bridge/web'
