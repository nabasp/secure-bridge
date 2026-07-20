# @secure-bridge/core

Platform-independent implementation of the Secure Bridge protocol (SB1):
canonical envelope serialization, handshake and session state machines,
replay window, rate limiter, typed errors. Crypto is injected through the
`CryptoProvider` interface — this package contains **no** crypto
implementation and **no** platform code, and has zero runtime dependencies.

Most applications never use this package directly; use
[`@secure-bridge/web`](../web) in the browser and the Android/iOS SDKs
natively. It exists for:

- the web SDK (bundles it),
- test hosts and tools that speak the protocol (see the example app's mock
  native host),
- third-party implementers, together with
  [`protocol-spec/SPEC.md`](../../protocol-spec/SPEC.md) and the shared
  [test vectors](../../protocol-spec/test-vectors).

## Key types

```ts
interface CryptoProvider<KH> {
  randomBytes(n): Uint8Array
  deriveSessionKeys(input): Promise<SessionKeys<KH>>   // HKDF-SHA256 schedule
  hmacSign / hmacVerify                                 // constant-time verify
  aesGcmSeal / aesGcmOpen                               // Mode 2
}

class WebHandshake / NativeHandshake   // CONNECT/HANDSHAKE/FINISHED/READY
class SecureSession                    // seal()/open() in the normative order
class ReplayWindow, RateLimiter, SessionStateMachine
```

Key handles are opaque (`KH`), so a WebCrypto provider can use
non-extractable `CryptoKey`s — no API here can return key bytes.
