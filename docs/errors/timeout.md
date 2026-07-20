# TIMEOUT

**Operation timed out.**

A `request()` did not receive a response within `timeoutMs` (default
5000 ms).

## Common causes

1. No native handler registered for the event (`respondTo(name)` missing).
2. The native handler threw or never returned a value.
3. The message or its response was rate limited — check for RATE_LIMITED.

---

Error shape on all platforms: `{ code: "TIMEOUT", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/timeout`
