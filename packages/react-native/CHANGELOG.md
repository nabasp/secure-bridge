# @secure-bridge/react-native

## 0.2.0

### Minor Changes

- 92d0300: Add `@secure-bridge/react-native`: attach the secure, origin-bound native host onto a
  `react-native-webview` via the `useSecureBridge(webViewRef, config)` hook. Backward-compatible
  native module (New Architecture + legacy bridge) that drives the published Android
  (`io.github.nabasp:securebridge`) and iOS (`SecureBridge`) host SDKs.
