# Secure Bridge

Security-first, transport-only communication layer between web applications running in a
WebView and their native host apps (Android + iOS). Secure Bridge provides authenticated
(and optionally encrypted) message transport — it is **not** an RPC framework; payloads are
opaque to the library.

## What's in this repo

| Path                    | What it is                                                                                                                    |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `packages/core`         | `@secure-bridge/core` — platform-independent protocol (envelope, crypto orchestration, handshake, session, replay protection) |
| `packages/web`          | `@secure-bridge/web` — browser SDK (WebCrypto, zero deps, ≤ 12 kB min+gzip)                                                   |
| `packages/react`        | `@secure-bridge/react` — provider + hooks over the web SDK                                                                    |
| `packages/react-native` | `@secure-bridge/react-native` — attach the native host onto a `react-native-webview` (`useSecureBridge`)                      |
| `android/securebridge`  | Android SDK (Kotlin, androidx.webkit `addWebMessageListener`)                                                                 |
| `ios/SecureBridge`      | iOS SDK (Swift Package, WKScriptMessageHandler + CryptoKit)                                                                   |
| `protocol-spec/`        | Normative wire format, handshake, crypto — plus cross-platform test vectors                                                   |
| `examples/`             | React web demo + native demo apps                                                                                             |
| `docs/`                 | Error-code reference and guides                                                                                               |

## Development

JS side (pnpm + Turborepo):

```sh
pnpm install
pnpm build
pnpm test
pnpm lint
```

Native SDKs:

```sh
pnpm test:android   # Gradle (requires JDK 17+ and the Android SDK)
pnpm test:ios       # SwiftPM (requires Xcode 16+)
```

## Security model (short version)

- Origin-bound platform channels only; `addJavascriptInterface` is forbidden with no fallback.
- Every message is HMAC-SHA256 authenticated over a canonical envelope; replay-protected by
  sequence numbers, nonces, and a timestamp window.
- Optional AES-256-GCM payload encryption (Mode 2) with counter-based nonces and header-as-AAD.
- Security configuration lives on the native side only; anything that weakens security is a
  `dangerously*` flag.

See [protocol-spec/SPEC.md](protocol-spec/SPEC.md) for the normative protocol.

## Docs

- Quick starts: [web](packages/web/README.md) · [React](packages/react/README.md) ·
  [React Native](packages/react-native/README.md) · [Android](android/securebridge/README.md) ·
  [iOS](ios/SecureBridge/README.md)
- [Error reference](docs/errors) — one page per code, linked from every error's `docsUrl`
- [Protocol spec](protocol-spec/SPEC.md) + [test vectors](protocol-spec/test-vectors)
  for third-party implementers
- [End-to-end test checklist](docs/e2e-checklist.md)
