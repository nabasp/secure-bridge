# @secure-bridge/react-native

React Native bindings for [Secure Bridge](https://github.com/nabasp/secure-bridge) — attach the
secure, origin-bound native host onto a [`react-native-webview`](https://github.com/react-native-webview/react-native-webview).

Secure Bridge is a **security-first, transport-only** layer between web content in a WebView and
its native host. This package is thin glue: it drives the already-audited native SDKs
([`dev.securebridge`](../../android/securebridge) on Android,
[`SecureBridge`](../../ios/SecureBridge) on iOS) from your React Native app. Security lives on the
native side — nothing in JS can weaken it.

## Install

```sh
npm install @secure-bridge/react-native react-native-webview
# iOS
cd ios && pod install
```

`react`, `react-native` and `react-native-webview` are peer dependencies.

## Usage

The native SDKs require `attach()` to run **before** the WebView loads any content — the
origin-bound channel must exist before the page runs. So render the WebView first with **no real
`source`**, then gate the source on `attached`:

```tsx
import { useRef, useEffect } from 'react'
import { View, StyleSheet } from 'react-native'
import WebView from 'react-native-webview'
import { useSecureBridge } from '@secure-bridge/react-native'

function Screen() {
  // Put the ref on a wrapping <View>, NOT on <WebView>: react-native-webview's
  // ref is an imperative handle, not a native node. The bridge descends from
  // this view to find the underlying WebView.
  const ref = useRef<View>(null)
  const { bridge, attached, ready, error } = useSecureBridge(ref, {
    allowedOrigins: ['https://app.company.com'],
    mode: 'auth', // or 'encrypted' (HMAC + AES-256-GCM)
  })

  useEffect(() => {
    if (!bridge) return
    const off = bridge.onMessage((data) => console.log('from web:', data))
    bridge.respondTo('getUser', async () => ({ id: 1, name: 'Ada' }))
    return off
  }, [bridge])

  return (
    <View ref={ref} style={{ flex: 1 }}>
      <WebView
        // attach-before-load: withhold the real source until attached
        source={attached ? { uri: 'https://app.company.com' } : undefined}
        style={StyleSheet.absoluteFill}
      />
    </View>
  )
}
```

`useSecureBridge` attaches once per ref identity. Recreate the wrapper (e.g. via a React
`key`) to re-attach with a new config.

### API

`useSecureBridge(webViewRef, config)` returns `{ bridge, attached, ready, error }`.

The `bridge` mirrors the native host API (all listeners return an unsubscribe function):

- `send(payload)` — send an application payload (any JSON-serializable value).
- `respondTo(event, handler)` — reply to web `request({ event, ... })` calls.
- `onMessage(cb)` / `onError(cb)` / `onReadyChanged(cb)` — subscribe to events.
- `detach()` — close the session and zeroize keys (also runs automatically on unmount).

`config` mirrors the native `BridgeConfig`: `allowedOrigins`, `mode`, `debug`, `maxMessageBytes`,
`rateLimitPerSecond`, `timestampWindowMs`, `maxConsecutiveFailures`, `handshakeAttemptsPerMinute`,
and the `dangerously*` escape hatches.

## Example app

A runnable demo lives in [`example/`](./example) — it loads the shared
[`web-react`](../../examples/web-react) demo over the secure bridge. See the example README for
the native build steps (it uses local paths to the in-repo native SDKs, so it builds before any
release is cut).

## Architecture note

The native module is a **backward-compatible** React Native module: it runs natively on the
legacy architecture and through the interop layer on the New Architecture, so one implementation
serves both. Payloads cross the JS↔native boundary as JSON strings — the protocol treats them as
opaque, so there is nothing to type on the wire.
