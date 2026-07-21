import { useEffect, useRef, useState, type Component } from 'react'
import { findNodeHandle, type EmitterSubscription } from 'react-native'
import {
  NativeEvents,
  SecureBridgeEmitter,
  SecureBridgeNative,
  type ErrorEventPayload,
  type MessageEventPayload,
  type ReadyEventPayload,
  type RequestEventPayload,
} from './native'
import type {
  ResponderHandler,
  SecureBridgeConfig,
  SecureBridgeError,
  SecureBridgeInstance,
  UseSecureBridgeResult,
} from './types'

/**
 * A ref attached to a host view (a `<View>`) that **wraps** the `react-native-webview`.
 *
 * We resolve this view's native tag and let the native side descend to find the
 * underlying WebView. A ref placed directly on `<WebView>` does NOT work:
 * react-native-webview (v13+) exposes an imperative handle (`goBack`, `reload`,
 * …), not a native node, so `findNodeHandle` on it fails. Kept loose (`unknown`)
 * so any `useRef<View>()` is accepted without type-variance friction.
 */
export type WebViewRef = {
  readonly current: unknown
}

function safeParse(json: string): unknown {
  try {
    return JSON.parse(json)
  } catch {
    return undefined
  }
}

/**
 * Attach the secure native bridge onto a mounted `react-native-webview`.
 *
 * The native SDKs require `attach()` to run **before** the WebView loads any
 * content. Render the WebView first with **no real `source`**, then gate the
 * source on `attached`:
 *
 * ```tsx
 * const ref = useRef<View>(null)
 * const { bridge, attached, ready } = useSecureBridge(ref, {
 *   allowedOrigins: ['https://app.company.com'],
 * })
 * useEffect(() => bridge?.onMessage((m) => console.log(m)), [bridge])
 * return (
 *   <View ref={ref} style={{ flex: 1 }}>
 *     <WebView
 *       source={attached ? { uri: 'https://app.company.com' } : undefined}
 *       style={StyleSheet.absoluteFill}
 *     />
 *   </View>
 * )
 * ```
 *
 * The hook attaches once per ref identity; recreate the wrapper (e.g. via a
 * React `key`) to re-attach with a new config.
 */
export function useSecureBridge(
  webViewRef: WebViewRef,
  config: SecureBridgeConfig,
): UseSecureBridgeResult {
  // Keep the latest config without making it an attach dependency.
  const configRef = useRef(config)
  configRef.current = config

  const [bridge, setBridge] = useState<SecureBridgeInstance | null>(null)
  const [attached, setAttached] = useState(false)
  const [ready, setReady] = useState(false)
  const [error, setError] = useState<SecureBridgeError | null>(null)

  useEffect(() => {
    let cancelled = false
    let bridgeId: string | null = null
    const subscriptions: EmitterSubscription[] = []
    const responders = new Map<string, ResponderHandler>()
    const messageListeners = new Set<(data: unknown) => void>()
    const errorListeners = new Set<(error: SecureBridgeError) => void>()
    const readyListeners = new Set<(ready: boolean) => void>()

    const node = findNodeHandle(webViewRef.current as Component | null)
    if (node == null) {
      setError({
        code: 'CONFIG_INVALID',
        message: 'WebView ref did not resolve. Render the <WebView> before attaching.',
      })
      return
    }

    SecureBridgeNative.attach(node, JSON.stringify(configRef.current))
      .then((id: string) => {
        if (cancelled) {
          SecureBridgeNative.detach(id)
          return
        }
        bridgeId = id

        subscriptions.push(
          SecureBridgeEmitter.addListener(NativeEvents.message, (raw) => {
            const p = raw as MessageEventPayload
            if (p.bridgeId !== id) return
            const data = safeParse(p.dataJson)
            messageListeners.forEach((listener) => listener(data))
          }),
          SecureBridgeEmitter.addListener(NativeEvents.error, (raw) => {
            const p = raw as ErrorEventPayload
            if (p.bridgeId !== id) return
            const err: SecureBridgeError = { code: p.code, message: p.message }
            errorListeners.forEach((listener) => listener(err))
          }),
          SecureBridgeEmitter.addListener(NativeEvents.readyChanged, (raw) => {
            const p = raw as ReadyEventPayload
            if (p.bridgeId !== id) return
            readyListeners.forEach((listener) => listener(p.ready))
          }),
          SecureBridgeEmitter.addListener(NativeEvents.request, (raw) => {
            const p = raw as RequestEventPayload
            if (p.bridgeId !== id) return
            const handler = responders.get(p.event)
            if (handler === undefined) return
            void Promise.resolve(handler(safeParse(p.payloadJson)))
              .then((result) =>
                SecureBridgeNative.respondResult(id, p.requestId, JSON.stringify(result ?? null)),
              )
              .catch(() => SecureBridgeNative.respondResult(id, p.requestId, JSON.stringify(null)))
          }),
        )

        // Convenience reactive state, layered on the same listener sets.
        readyListeners.add(setReady)
        readyListeners.add((next) => {
          if (next) setError(null)
        })
        errorListeners.add(setError)

        const instance: SecureBridgeInstance = {
          bridgeId: id,
          send(payload: unknown) {
            SecureBridgeNative.send(id, JSON.stringify(payload ?? null))
          },
          respondTo(event: string, handler: ResponderHandler) {
            responders.set(event, handler)
            SecureBridgeNative.registerResponder(id, event)
            return () => {
              responders.delete(event)
            }
          },
          onMessage(listener: (data: unknown) => void) {
            messageListeners.add(listener)
            return () => {
              messageListeners.delete(listener)
            }
          },
          onError(listener: (error: SecureBridgeError) => void) {
            errorListeners.add(listener)
            return () => {
              errorListeners.delete(listener)
            }
          },
          onReadyChanged(listener: (ready: boolean) => void) {
            readyListeners.add(listener)
            return () => {
              readyListeners.delete(listener)
            }
          },
          detach() {
            SecureBridgeNative.detach(id)
          },
        }

        setBridge(instance)
        setAttached(true)
      })
      .catch((err: { code?: string; message?: string }) => {
        if (cancelled) return
        setError({
          code: err?.code ?? 'CONFIG_INVALID',
          message: err?.message ?? 'Failed to attach the secure bridge.',
        })
      })

    return () => {
      cancelled = true
      subscriptions.forEach((subscription) => subscription.remove())
      if (bridgeId !== null) SecureBridgeNative.detach(bridgeId)
      setBridge(null)
      setAttached(false)
      setReady(false)
    }
    // Attach once per WebView identity; config is read via configRef.
  }, [webViewRef])

  return { bridge, attached, ready, error }
}
