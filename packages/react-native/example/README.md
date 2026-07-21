# Secure Bridge — React Native example

The React Native analogue of `android/example` and `ios/Example`. It hosts a
[`react-native-webview`](https://github.com/react-native-webview/react-native-webview), attaches
the secure bridge with [`useSecureBridge`](../src/useSecureBridge.ts), and loads the shared
[`web-react`](../../../examples/web-react) demo over the encrypted/authenticated channel.

This example is **not** part of the pnpm workspace — it is a self-contained React Native app with
its own dependencies. It resolves the library from source (`link:..`) and the native host SDKs
from local paths (Android composite build; iOS `:path` pods), so it builds before any release is
cut.

## Prerequisites

Complete the [React Native environment setup](https://reactnative.dev/docs/set-up-your-environment)
(Android SDK / Xcode). Then, from the repo root, build the web demo the example loads:

```sh
pnpm --filter web-react-example build   # or: pnpm --filter web-react-example dev
```

Install the example's own dependencies:

```sh
cd packages/react-native/example
npm install
```

## Run the web demo

Serve the demo the WebView loads (from the repo root):

```sh
pnpm --filter web-react-example dev     # http://localhost:5173
```

On Android, forward the port to the emulator (localhost is a secure context, so the web SDK's
`crypto.subtle` is available):

```sh
adb reverse tcp:5173 tcp:5173
```

## Start Metro + build

```sh
# from packages/react-native/example
npm start                 # Metro on 8081
npm run android           # Android emulator/device
npm run ios               # iOS simulator (runs `pod install` on first build)
```

You should see the bridge reach **READY**, and the demo's Echo / Native info / request-response
screens work end to end — the RN app is the trusted native host answering `getDeviceInfo`, `echo`,
etc.
