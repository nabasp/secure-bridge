# @secure-bridge/web

Browser SDK for [Secure Bridge](../../README.md) — authenticated (and
optionally encrypted) transport between your web app and its native host.
WebCrypto only, zero runtime dependencies, ≤ 12 kB min+gzip.

## Quick start

```ts
import { createBridge } from '@secure-bridge/web'

const bridge = createBridge() // security config lives on the native side
await bridge.connect()

bridge.onMessage((msg) => console.log('from native:', msg))
bridge.send({ event: 'ready' })

const user = await bridge.request({ event: 'getUser' })
```

That is the whole integration. There are **no security options here by
design**: origins, mode, and limits are configured on the native (trusted)
side, so a compromised page cannot weaken them.

## API

```ts
createBridge<T = unknown>(opts?: { debug?: boolean }): Bridge<T>

bridge.connect(): Promise<void>
bridge.disconnect(): void
bridge.send(data: T): void
bridge.request(data: T, opts?: { timeoutMs?: number }): Promise<T>
bridge.onMessage / onConnect / onDisconnect / onReady / onError  // → unsubscribe fn
bridge.state        // 'idle' | 'connecting' | 'handshaking' | 'ready' | 'closed'
bridge.onStateChange(cb)
bridge.sessionInfo  // { sessionId, version, mode } | null — IDs only
```

- Auto-reconnect is on by default: a lost session reconnects with a fresh
  handshake (single-use resumption token, keys never reused).
- Errors are typed: `{ code, message, docsUrl }` — see
  [docs/errors](../../docs/errors).
- `detectNativeHost()` lets demo UIs distinguish standalone-browser mode.

Call `createBridge()` early (module scope) so the SDK is listening before
the native host hands over the channel.
