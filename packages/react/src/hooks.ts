import { useEffect, useState, useSyncExternalStore } from 'react'
import type { BridgeError, SessionState } from '@secure-bridge/web'
import { useBridge } from './provider'

/** The live connection state machine value: idle → connecting → handshaking → ready → closed. */
export function useBridgeState(): SessionState {
  const bridge = useBridge()
  return useSyncExternalStore(
    (onStoreChange) => bridge.onStateChange(onStoreChange),
    () => bridge.state,
    () => bridge.state,
  )
}

export interface ConnectionInfo {
  state: SessionState
  isReady: boolean
  /** The most recent bridge error, cleared when a session becomes ready. */
  error: BridgeError | null
}

/** Connection state machine + last error, for loading/error UI. */
export function useConnection(): ConnectionInfo {
  const bridge = useBridge()
  const state = useBridgeState()
  const [error, setError] = useState<BridgeError | null>(null)

  useEffect(() => {
    const offError = bridge.onError(setError)
    const offReady = bridge.onReady(() => setError(null))
    return () => {
      offError()
      offReady()
    }
  }, [bridge])

  return { state, isReady: state === 'ready', error }
}

/** Subscribe to application messages. The callback ref is kept fresh. */
export function useBridgeMessages<T = unknown>(onMessage: (message: T) => void): void {
  const bridge = useBridge<T>()
  useEffect(() => bridge.onMessage(onMessage), [bridge, onMessage])
}
