# HANDSHAKE_FAILED

**Handshake did not complete.**

The CONNECT/HANDSHAKE/FINISHED/READY exchange failed or timed out.

## Common causes

1. `SecureBridge.attach()` was called **after** content load — attach first,
   then `loadUrl()` / `load()`.
2. The page origin is not in the native `allowedOrigins` list.
3. The page is running in a standalone browser with no native host.
4. A malformed or non-canonical handshake message (custom client?).

---

Error shape on all platforms: `{ code: "HANDSHAKE_FAILED", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/handshake-failed`
