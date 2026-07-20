# INVALID_SESSION

**No ready session for this message.**

A message referenced a session that does not exist, is closed, or carries
the wrong sessionId/version.

## Common causes

1. Message sent after the session was terminated or detached.
2. A stale page (pre-reload) still posting on the old channel.
3. A forged envelope guessing at session ids.

---

Error shape on all platforms: `{ code: "INVALID_SESSION", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/invalid-session`
