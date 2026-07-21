/**
 * Thin accessor over the native `SecureBridgeRN` module and its event emitter.
 *
 * The module is a backward-compatible native module: it runs natively on the
 * legacy architecture and through the interop layer on the New Architecture, so
 * one implementation serves both. Payloads cross the boundary as JSON strings —
 * the protocol treats them as opaque, so there is nothing to type on the wire.
 */
import { NativeEventEmitter, NativeModules } from 'react-native'

const LINKING_ERROR =
  `The package '@secure-bridge/react-native' doesn't seem to be linked. Make sure you:\n` +
  '- Rebuilt the app after installing the package\n' +
  '- Ran `pod install` (iOS)\n' +
  '- Are not using Expo Go (custom native code requires a dev build)'

/** Shape of the native module surface (kept internal). */
export interface NativeSecureBridge {
  attach(reactTag: number, configJson: string): Promise<string>
  send(bridgeId: string, payloadJson: string): void
  registerResponder(bridgeId: string, event: string): void
  respondResult(bridgeId: string, requestId: string, resultJson: string): void
  detach(bridgeId: string): void
  // Required by NativeEventEmitter.
  addListener(eventName: string): void
  removeListeners(count: number): void
}

const nativeModule = NativeModules.SecureBridgeRN as NativeSecureBridge | undefined

export const SecureBridgeNative: NativeSecureBridge =
  nativeModule ??
  (new Proxy(
    {},
    {
      get() {
        throw new Error(LINKING_ERROR)
      },
    },
  ) as NativeSecureBridge)

export const SecureBridgeEmitter = new NativeEventEmitter(
  nativeModule as unknown as ConstructorParameters<typeof NativeEventEmitter>[0],
)

/** Native → JS event names. Each event payload carries a `bridgeId`. */
export const NativeEvents = {
  message: 'secureBridge:onMessage',
  error: 'secureBridge:onError',
  readyChanged: 'secureBridge:onReadyChanged',
  request: 'secureBridge:onRequest',
} as const

export interface MessageEventPayload {
  bridgeId: string
  dataJson: string
}
export interface ErrorEventPayload {
  bridgeId: string
  code: string
  message: string
}
export interface ReadyEventPayload {
  bridgeId: string
  ready: boolean
}
export interface RequestEventPayload {
  bridgeId: string
  requestId: string
  event: string
  payloadJson: string
}
