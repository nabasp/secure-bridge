# INVALID_MAC

**Message authentication failed.**

The HMAC-SHA256 over the canonical envelope did not verify. The message was
altered in transit, or its sender does not hold the session keys (injection
from another JS context, an extension, or other channel access).

**This rejection is the security model working.** The message was dropped
before any application code saw it.

## Common causes

1. A third party wrote to the underlying channel (see the tamper demo in the
   example app — this is exactly what it simulates).
2. A proxy/instrumentation layer modified message bytes in flight.
3. Web and native ended up in different sessions after a partial reconnect —
   check for `SESSION_TERMINATED` earlier in the logs.

## Notes

No further detail is provided by design: distinguishing _why_ a MAC failed
would create an oracle.

---

Error shape on all platforms: `{ code: "INVALID_MAC", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/invalid-mac`
