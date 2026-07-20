import { createContext, useContext, useEffect, useRef, type ReactNode } from 'react'
import { createBridge, type Bridge, type CreateBridgeOptions } from '@secure-bridge/web'

/** @internal */
export const BridgeContext = createContext<Bridge<unknown> | null>(null)

export interface BridgeProviderProps {
  /**
   * Bring your own bridge (useful for tests); otherwise one is created with
   * `options` and connected on mount.
   */
  bridge?: Bridge<unknown>
  options?: CreateBridgeOptions
  /** Connect automatically on mount (default true). */
  connectOnMount?: boolean
  children: ReactNode
}

/**
 * Provides a Secure Bridge instance to the component tree.
 *
 * ```tsx
 * <BridgeProvider>
 *   <App />
 * </BridgeProvider>
 * ```
 */
export function BridgeProvider({
  bridge,
  options,
  connectOnMount = true,
  children,
}: BridgeProviderProps): ReactNode {
  const instanceRef = useRef<Bridge<unknown> | null>(null)
  instanceRef.current ??= bridge ?? createBridge(options)
  const instance = instanceRef.current

  useEffect(() => {
    if (connectOnMount) {
      // connection errors surface through bridge.onError / useConnection
      instance.connect().catch(() => undefined)
    }
    return () => {
      // Only disconnect bridges we own; an injected bridge is the caller's.
      if (bridge === undefined) instance.disconnect()
    }
    // mount-only by design: the bridge instance is stable for the component lifetime
  }, [])

  return <BridgeContext.Provider value={instance}>{children}</BridgeContext.Provider>
}

/** The bridge from the nearest BridgeProvider. Throws outside a provider. */
export function useBridge<T = unknown>(): Bridge<T> {
  const bridge = useContext(BridgeContext)
  if (bridge === null) {
    throw new Error('useBridge must be used inside a <BridgeProvider>.')
  }
  return bridge as Bridge<T>
}
