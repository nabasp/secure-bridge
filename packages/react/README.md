# @secure-bridge/react

React bindings for [`@secure-bridge/web`](../web). No protocol logic.
Peer dependency: react ≥ 18.

## Quick start

```tsx
import { BridgeProvider, useBridge, useConnection } from '@secure-bridge/react'

function Root() {
  return (
    <BridgeProvider>
      <App />
    </BridgeProvider>
  )
}

function App() {
  const bridge = useBridge<MyProtocol>()
  const { state, isReady, error } = useConnection()

  if (!isReady) return <Spinner state={state} />
  return <button onClick={() => bridge.send({ event: 'ping' })}>Ping</button>
}
```

## Hooks

- `useBridge<T>()` — the bridge from the nearest provider.
- `useBridgeState()` — live `'idle' | 'connecting' | 'handshaking' | 'ready' | 'closed'`.
- `useConnection()` — `{ state, isReady, error }` for loading/error UI.
- `useBridgeMessages<T>(cb)` — subscribe to incoming messages.

`BridgeProvider` connects on mount by default and disconnects bridges it
created on unmount; pass `bridge={...}` to bring your own (tests).
