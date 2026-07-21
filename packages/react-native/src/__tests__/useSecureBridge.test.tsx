import { jest, describe, it, expect, beforeEach, afterEach } from '@jest/globals'
import { createElement, useRef, type ReactNode } from 'react'
import TestRenderer, { act } from 'react-test-renderer'
import { useSecureBridge } from '../useSecureBridge'
import type { UseSecureBridgeResult } from '../types'

// React 19's act() requires this flag to flush updates in a test environment.
;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true

// findNodeHandle must return a concrete tag for the attach path.
jest.mock('react-native', () => ({ findNodeHandle: () => 42 }))

// Mock the native layer. Everything is created inside the factory (so jest's
// hoisting is safe) and reached from tests via the mocked module.
jest.mock('../native', () => {
  const handlers: Record<string, (payload: unknown) => void> = {}
  return {
    __handlers: handlers,
    NativeEvents: {
      message: 'secureBridge:onMessage',
      error: 'secureBridge:onError',
      readyChanged: 'secureBridge:onReadyChanged',
      request: 'secureBridge:onRequest',
    },
    SecureBridgeNative: {
      attach: jest.fn(() => Promise.resolve('bridge-1')),
      send: jest.fn(),
      registerResponder: jest.fn(),
      respondResult: jest.fn(),
      detach: jest.fn(),
      addListener: jest.fn(),
      removeListeners: jest.fn(),
    },
    SecureBridgeEmitter: {
      addListener: (name: string, cb: (payload: unknown) => void) => {
        handlers[name] = cb
        return { remove: jest.fn() }
      },
    },
  }
})

// Typed view over the mocked module.
import * as nativeModule from '../native'
type Fn = ReturnType<typeof jest.fn>
const mocked = nativeModule as unknown as {
  __handlers: Record<string, (payload: unknown) => void>
  SecureBridgeNative: {
    attach: Fn
    send: Fn
    registerResponder: Fn
    respondResult: Fn
    detach: Fn
  }
}

const renderers: TestRenderer.ReactTestRenderer[] = []

function renderHook(): { get: () => UseSecureBridgeResult } {
  let latest = {} as UseSecureBridgeResult
  function Probe(): ReactNode {
    // Stable ref across renders — the hook re-attaches only when the ref identity
    // changes, exactly as with a real `useRef<WebView>()`.
    const ref = useRef({} as never)
    latest = useSecureBridge(ref, { allowedOrigins: ['https://app.co'] })
    return null
  }
  act(() => {
    renderers.push(TestRenderer.create(createElement(Probe)))
  })
  return { get: () => latest }
}

describe('useSecureBridge', () => {
  beforeEach(() => {
    for (const key of Object.keys(mocked.__handlers)) {
      Reflect.deleteProperty(mocked.__handlers, key)
    }
    jest.clearAllMocks()
  })

  afterEach(() => {
    act(() => {
      while (renderers.length > 0) renderers.pop()?.unmount()
    })
  })

  it('attaches with the resolved node handle and serialized config', async () => {
    const hook = renderHook()
    await act(async () => {})
    expect(mocked.SecureBridgeNative.attach).toHaveBeenCalledWith(
      42,
      JSON.stringify({ allowedOrigins: ['https://app.co'] }),
    )
    expect(hook.get().attached).toBe(true)
    expect(hook.get().bridge).not.toBeNull()
  })

  it('flips ready on a readyChanged event', async () => {
    const hook = renderHook()
    await act(async () => {})
    act(() => {
      mocked.__handlers['secureBridge:onReadyChanged']?.({ bridgeId: 'bridge-1', ready: true })
    })
    expect(hook.get().ready).toBe(true)
  })

  it('delivers messages to onMessage listeners with parsed data', async () => {
    const hook = renderHook()
    await act(async () => {})
    const received: unknown[] = []
    act(() => {
      hook.get().bridge?.onMessage((d) => received.push(d))
      mocked.__handlers['secureBridge:onMessage']?.({ bridgeId: 'bridge-1', dataJson: '{"hi":1}' })
    })
    expect(received).toEqual([{ hi: 1 }])
  })

  it('runs a responder and reports the result back to native', async () => {
    const hook = renderHook()
    await act(async () => {})
    act(() => {
      hook.get().bridge?.respondTo('echo', (p) => p)
    })
    expect(mocked.SecureBridgeNative.registerResponder).toHaveBeenCalledWith('bridge-1', 'echo')
    await act(async () => {
      mocked.__handlers['secureBridge:onRequest']?.({
        bridgeId: 'bridge-1',
        requestId: 'r1',
        event: 'echo',
        payloadJson: '{"event":"echo","n":2}',
      })
    })
    expect(mocked.SecureBridgeNative.respondResult).toHaveBeenCalledWith(
      'bridge-1',
      'r1',
      '{"event":"echo","n":2}',
    )
  })
})
