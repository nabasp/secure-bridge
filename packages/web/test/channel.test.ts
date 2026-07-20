import { afterEach, describe, expect, it, vi } from 'vitest'
import { discoverChannel, resetChannelDiscoveryForTests } from '../src/channel'

/**
 * A stand-in for the object androidx.webkit injects as
 * `window.SecureBridgeChannel`. It is a single shared global that supports both
 * DOM `addEventListener('message', …)` and a legacy `onmessage` property; native
 * replies are delivered by `emit()`.
 */
class FakeInjectedChannel {
  postMessage = vi.fn<(message: string) => void>()
  onmessage: ((event: { data: unknown }) => void) | null = null
  private readonly messageListeners = new Set<(event: { data: unknown }) => void>()

  addEventListener(type: 'message', listener: (event: { data: unknown }) => void): void {
    if (type === 'message') this.messageListeners.add(listener)
  }

  removeEventListener(type: 'message', listener: (event: { data: unknown }) => void): void {
    if (type === 'message') this.messageListeners.delete(listener)
  }

  /** Simulate native `JavaScriptReplyProxy.postMessage(data)`. */
  emit(data: unknown): void {
    const event = { data }
    this.onmessage?.(event)
    for (const listener of [...this.messageListeners]) listener(event)
  }
}

function installInjected(): FakeInjectedChannel {
  const channel = new FakeInjectedChannel()
  ;(globalThis as Record<string, unknown>)['SecureBridgeChannel'] = channel
  return channel
}

afterEach(() => {
  delete (globalThis as Record<string, unknown>)['SecureBridgeChannel']
  resetChannelDiscoveryForTests()
})

describe('injected channel (androidx WebMessageListener)', () => {
  it('delivers native messages to onMessage listeners', async () => {
    const injected = installInjected()
    const channel = await discoverChannel({ timeoutMs: 100 })
    expect(channel).not.toBeNull()
    const received: string[] = []
    channel!.onMessage((data) => received.push(data))

    injected.emit('{"type":"HANDSHAKE"}')
    expect(received).toEqual(['{"type":"HANDSHAKE"}'])
  })

  it('ignores non-string message payloads', async () => {
    const injected = installInjected()
    const channel = await discoverChannel({ timeoutMs: 100 })
    const received: string[] = []
    channel!.onMessage((data) => received.push(data))

    injected.emit(new ArrayBuffer(4))
    injected.emit('ok')
    expect(received).toEqual(['ok'])
  })

  it('closing a stale wrapper does not clobber a newer connection (StrictMode reconnect)', async () => {
    // The injected object is a single shared global. A disconnect→reconnect —
    // which React StrictMode forces in dev — produces two wrappers over the same
    // object. Closing the first must not stop the second from receiving.
    const injected = installInjected()
    const first = await discoverChannel({ timeoutMs: 100 })
    const second = await discoverChannel({ timeoutMs: 100 })

    const firstReceived: string[] = []
    const secondReceived: string[] = []
    first!.onMessage((data) => firstReceived.push(data))
    second!.onMessage((data) => secondReceived.push(data))

    first!.close() // stale connection tears down after the reconnect

    injected.emit('{"type":"HANDSHAKE"}')

    expect(secondReceived).toEqual(['{"type":"HANDSHAKE"}'])
    expect(firstReceived).toEqual([]) // the closed wrapper is silent
  })

  it('close() removes the listener so no further messages arrive', async () => {
    const injected = installInjected()
    const channel = await discoverChannel({ timeoutMs: 100 })
    const received: string[] = []
    channel!.onMessage((data) => received.push(data))

    channel!.close()
    injected.emit('after-close')
    expect(received).toEqual([])
  })
})
