# End-to-End Manual Test Checklist

Run through this list before every release. Automated coverage is noted per
item; anything marked **manual** has no automation and must be checked by hand.

## Prerequisites

```sh
pnpm install && pnpm build
pnpm --filter web-react-example dev      # dev server on http://localhost:5173
```

## 1. Web demo, standalone browser (mock native host)

Open http://localhost:5173 in a desktop browser.

- [ ] Yellow banner announces the in-page mock native host (standalone detection).
- [ ] Connection panel reaches **ready** with a session ID, version 1, Mode 1,
      and a handshake duration (< 50 ms typical). _(automated: vitest bridge suite)_
- [ ] Echo: sending `{"event":"echo","text":"hello native"}` returns the same JSON.
- [ ] Native info renders the mock host's platform/model/OS.
- [ ] Stress test: ~1000 messages, RATE_LIMITED count > 0, p95 latency shown.
      _(automated: session rate-limit unit tests)_
- [ ] Tamper demo: log line "forged envelope rejected: INVALID_MAC".
      _(automated: vitest tamper test)_

## 2. Android example (dev-server mode)

The dev server must be reached over `http://localhost:5173` (a secure context)
rather than the `10.0.2.2` emulator alias — the web SDK's `crypto.subtle` is only
available on https/localhost, so `adb reverse` is required.

```sh
# terminal 1: dev server on http://localhost:5173
pnpm --filter web-react-example dev
# terminal 2:
adb reverse tcp:5173 tcp:5173          # map emulator localhost:5173 -> host
cd android && ./gradlew :example:installDebug
```

- [ ] App shows "Bridge: READY" in the top bar after load.
      _(automated: HandshakeInstrumentedTest — `./gradlew :example:connectedDebugAndroidTest`,
      requires a running emulator)_
- [ ] No standalone banner in the page (real native host detected).
- [ ] Echo and Native info round-trip; Native info shows Android device data.
- [ ] Tamper demo: rejection appears in the WEB UI log **and** the native
      rejection log (top bar). **manual**
- [ ] Mode toggle (1 ⇄ 2) recreates the session; panel shows "2 — AES-256-GCM". **manual**
- [ ] Stress test completes; native rejection log shows RATE_LIMITED entries. **manual**
- [ ] Bundled-assets mode: set `USE_DEV_SERVER=false` in example
      build.gradle.kts, rebuild — page loads from
      `https://appassets.androidplatform.net` and everything above repeats. **manual**

## 3. iOS example (dev-server mode)

```sh
pnpm --filter web-react-example dev
open ios/Example/SecureBridgeExample.xcodeproj   # run on a simulator
```

- [ ] "Bridge: READY" indicator turns green after load.
      _(automated: HandshakeUITest — bundled-web mode, runs in CI)_
- [ ] Echo / Native info round-trip; Native info shows iOS device data.
- [ ] Tamper demo: rejection appears in the web UI **and** the native log strip. **manual**
- [ ] Mode toggle recreates the session in Mode 2. **manual**
- [ ] Bundled mode: launch with env `SB_USE_BUNDLED_WEB=1` — loads WebDist over
      the `sb-app://demo` scheme handler (ES modules do not load over file://)
      and all flows repeat. _(automated: HandshakeUITest)_

## 4. Security spot checks (all platforms)

- [ ] Remove the page origin from `allowedOrigins` → handshake never completes;
      web shows the teaching HANDSHAKE_FAILED error. **manual**
- [ ] Attach after `loadUrl`/`load()` → CONFIG_INVALID explaining the ordering.
      _(automated: Robolectric + XCTest)_
- [ ] Wildcard `*` origin → CONFIG_INVALID at attach. _(automated on both platforms)_
- [ ] Kill and relaunch the dev server mid-session → web auto-reconnects with a
      fresh handshake (watch session ID change). **manual**

## 5. Cross-platform parity

```sh
pnpm test               # TS incl. vector suite
pnpm test:android       # Kotlin incl. VectorTest
pnpm test:ios           # Swift incl. VectorTests
```

- [ ] All three vector suites green on the same
      `protocol-spec/test-vectors/*.json` files. _(automated: CI `test-vectors` job)_
