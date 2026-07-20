/**
 * PlatformChannel — the origin-bound pipe the native host hands to the page.
 *
 * Two handoff shapes are supported:
 *
 * 1. Injected object (Android `addWebMessageListener`): the platform injects
 *    `window.SecureBridgeChannel` with `postMessage` + `onmessage` into
 *    frames matching the native-side allowedOriginRules only.
 * 2. Transferred MessagePort (iOS isolated-world shim, tests, mock hosts):
 *    a `message` event on `window` with data `"__secure_bridge_port__"` and
 *    the port in `ports[0]`.
 *
 * The web SDK takes no security-relevant options: which frames ever see
 * either handoff is decided entirely by the native side's origin rules.
 */
import type { RawTransport } from '@secure-bridge/core'

export type PlatformChannel = RawTransport

export const CHANNEL_OBJECT_NAME = 'SecureBridgeChannel'
export const PORT_HANDOFF_MARKER = '__secure_bridge_port__'
export const PORT_REQUEST_MARKER = '__secure_bridge_request_port__'

/**
 * Shape of the object androidx.webkit injects for a WebMessageListener. It
 * supports both the DOM EventTarget `addEventListener('message', …)` API and a
 * legacy `onmessage` property (see the androidx WebMessageListener docs).
 */
interface InjectedChannelObject {
  postMessage(message: string): void
  onmessage: ((event: { data: unknown }) => void) | null
  addEventListener?(type: 'message', listener: (event: { data: unknown }) => void): void
  removeEventListener?(type: 'message', listener: (event: { data: unknown }) => void): void
}

function isInjectedChannel(value: unknown): value is InjectedChannelObject {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as InjectedChannelObject).postMessage === 'function'
  )
}

function wrapInjectedObject(obj: InjectedChannelObject): PlatformChannel {
  const listeners = new Set<(data: string) => void>()
  const handler = (event: { data: unknown }): void => {
    if (typeof event.data !== 'string') return
    for (const listener of [...listeners]) listener(event.data)
  }
  // The injected object is a single shared global, so more than one wrapper can
  // exist at once (e.g. a disconnect→reconnect, which React StrictMode forces in
  // dev). Register via addEventListener when available so that closing a stale
  // wrapper removes only *its own* listener — assigning/nulling the shared
  // `onmessage` property would let a stale close() clobber a newer connection's
  // handler and silently drop inbound messages. Fall back to `onmessage` only
  // where addEventListener is unavailable.
  const useEventListener = typeof obj.addEventListener === 'function'
  if (useEventListener) {
    obj.addEventListener?.('message', handler)
  } else {
    obj.onmessage = handler
  }
  return {
    send: (data) => obj.postMessage(data),
    onMessage: (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    close: () => {
      if (useEventListener) {
        obj.removeEventListener?.('message', handler)
      } else if (obj.onmessage === handler) {
        // only clear if still ours — never null a newer wrapper's handler
        obj.onmessage = null
      }
      listeners.clear()
    },
  }
}

function wrapMessagePort(port: MessagePort): PlatformChannel {
  const listeners = new Set<(data: string) => void>()
  port.onmessage = (event) => {
    if (typeof event.data !== 'string') return
    for (const listener of [...listeners]) listener(event.data)
  }
  port.start?.()
  return {
    send: (data) => port.postMessage(data),
    onMessage: (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    close: () => {
      port.onmessage = null
      listeners.clear()
      port.close()
    },
  }
}

/**
 * Singleton discovery: starts listening for the port handoff as soon as the
 * SDK is first used, so an early native handoff is not lost even if
 * connect() is called later.
 */
let stashedPort: MessagePort | null = null
let portWaiters: ((port: MessagePort) => void)[] = []
let listening = false

function ensureListening(): void {
  if (listening || typeof globalThis.addEventListener !== 'function') return
  listening = true
  globalThis.addEventListener('message', (event: MessageEvent) => {
    if (event.data !== PORT_HANDOFF_MARKER) return
    const port = event.ports?.[0]
    if (port === undefined) return
    // A port is single-use: hand it to exactly one waiter (or stash it).
    const waiter = portWaiters.shift()
    if (waiter === undefined) {
      stashedPort = port
    } else {
      waiter(port)
    }
  })
}

/**
 * Ask a port provider (the iOS isolated-world shim, or a dev mock host) to
 * hand over the channel port. Same-window signal, own origin as target —
 * carries no data.
 */
function requestPort(): void {
  const win = globalThis as unknown as Window
  if (typeof win.postMessage !== 'function') return
  try {
    // '/' = own origin; works even where location.origin is 'file://' or
    // 'null' (invalid as a targetOrigin)
    win.postMessage(PORT_REQUEST_MARKER, '/')
  } catch {
    /* non-window contexts (tests) */
  }
}

/** Test-only reset of the module-level discovery state. */
export function resetChannelDiscoveryForTests(): void {
  stashedPort = null
  portWaiters = []
}

export interface DiscoverOptions {
  timeoutMs: number
  debug?: boolean
}

/**
 * Resolve the platform channel: injected object if present, otherwise wait
 * for the port handoff until the timeout. Rejects with `null` cause when no
 * native host announced itself (standalone browser).
 */
export function discoverChannel(options: DiscoverOptions): Promise<PlatformChannel | null> {
  const injected = (globalThis as Record<string, unknown>)[CHANNEL_OBJECT_NAME]
  if (isInjectedChannel(injected)) {
    return Promise.resolve(wrapInjectedObject(injected))
  }
  ensureListening()
  if (stashedPort !== null) {
    const port = stashedPort
    stashedPort = null
    return Promise.resolve(wrapMessagePort(port))
  }
  requestPort()
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      portWaiters = portWaiters.filter((w) => w !== onPort)
      resolve(null)
    }, options.timeoutMs)
    const onPort = (port: MessagePort): void => {
      clearTimeout(timer)
      stashedPort = null
      resolve(wrapMessagePort(port))
    }
    portWaiters.push(onPort)
  })
}

/** Quick probe for demo UIs: is a native host reachable? */
export async function detectNativeHost(timeoutMs = 1500): Promise<boolean> {
  const injected = (globalThis as Record<string, unknown>)[CHANNEL_OBJECT_NAME]
  if (isInjectedChannel(injected)) return true
  ensureListening()
  if (stashedPort !== null) return true
  requestPort()
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      portWaiters = portWaiters.filter((w) => w !== onPort)
      resolve(false)
    }, timeoutMs)
    const onPort = (port: MessagePort): void => {
      clearTimeout(timer)
      // do not consume: stash back for the bridge
      stashedPort = port
      resolve(true)
    }
    portWaiters.push(onPort)
  })
}
