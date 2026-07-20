// @vitest-environment jsdom
import { act, cleanup, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'

afterEach(cleanup)
import type { Bridge, BridgeError, SessionState } from '@secure-bridge/web'
import { BridgeProvider, useBridge, useBridgeState, useConnection } from '../src/index'

/** Minimal scripted bridge — the react package has no protocol logic to test. */
function fakeBridge(): Bridge<unknown> & {
  setState: (s: SessionState) => void
  emitError: (e: BridgeError) => void
  fireReady: () => void
} {
  let state: SessionState = 'idle'
  const stateListeners = new Set<(s: SessionState) => void>()
  const errorListeners = new Set<(e: BridgeError) => void>()
  const readyListeners = new Set<() => void>()
  return {
    connect: () => Promise.resolve(),
    disconnect: () => undefined,
    send: () => undefined,
    request: (data) => Promise.resolve(data),
    onMessage: () => () => undefined,
    onConnect: () => () => undefined,
    onDisconnect: () => () => undefined,
    onReady: (cb) => {
      readyListeners.add(cb)
      return () => readyListeners.delete(cb)
    },
    onError: (cb) => {
      errorListeners.add(cb)
      return () => errorListeners.delete(cb)
    },
    onStateChange: (cb) => {
      stateListeners.add(cb)
      return () => stateListeners.delete(cb)
    },
    get state() {
      return state
    },
    sessionInfo: null,
    setState: (next: SessionState) => {
      state = next
      for (const listener of stateListeners) listener(next)
    },
    emitError: (error: BridgeError) => {
      for (const listener of errorListeners) listener(error)
    },
    fireReady: () => {
      for (const listener of readyListeners) listener()
    },
  }
}

function StateProbe() {
  const state = useBridgeState()
  const { isReady, error } = useConnection()
  return (
    <div>
      <span data-testid="state">{state}</span>
      <span data-testid="ready">{String(isReady)}</span>
      <span data-testid="error">{error?.code ?? 'none'}</span>
    </div>
  )
}

describe('@secure-bridge/react', () => {
  it('useBridge throws outside a provider', () => {
    function Bad() {
      useBridge()
      return null
    }
    expect(() => render(<Bad />)).toThrow(/inside a <BridgeProvider>/)
  })

  it('provides the bridge and tracks the state machine', async () => {
    const bridge = fakeBridge()
    render(
      <BridgeProvider bridge={bridge} connectOnMount={false}>
        <StateProbe />
      </BridgeProvider>,
    )
    expect(screen.getByTestId('state').textContent).toBe('idle')
    act(() => bridge.setState('connecting'))
    expect(screen.getByTestId('state').textContent).toBe('connecting')
    act(() => bridge.setState('ready'))
    expect(screen.getByTestId('state').textContent).toBe('ready')
    expect(screen.getByTestId('ready').textContent).toBe('true')
  })

  it('useConnection surfaces errors and clears them on ready', async () => {
    const bridge = fakeBridge()
    render(
      <BridgeProvider bridge={bridge} connectOnMount={false}>
        <StateProbe />
      </BridgeProvider>,
    )
    const bridgeError = { code: 'RATE_LIMITED', docsUrl: '', message: 'x' } as BridgeError
    act(() => bridge.emitError(bridgeError))
    await waitFor(() => expect(screen.getByTestId('error').textContent).toBe('RATE_LIMITED'))
    act(() => bridge.fireReady())
    await waitFor(() => expect(screen.getByTestId('error').textContent).toBe('none'))
  })
})
