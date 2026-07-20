# RATE_LIMITED

**Message rate limit exceeded.**

The per-session inbound rate limiter (default 500 msg/s) or the handshake
attempt limiter (default 5/min) rejected the message. Rate-limit rejections
never terminate the session.

## Fix

Batch messages, or raise `rateLimitPerSecond` in the native config.
Disabling entirely requires `dangerouslyDisableRateLimit = true` — don't.

---

Error shape on all platforms: `{ code: "RATE_LIMITED", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/rate-limited`
