# SESSION_TERMINATED

**Session terminated after repeated failures.**

More than the allowed number of consecutive validation failures (default 10) occurred, so the session was killed and its keys destroyed — someone was
probing the channel, or the two sides fell out of sync.

## What happens next

The web SDK auto-reconnects with a fresh handshake and fresh keys. Check
earlier log entries for the specific rejection codes that accumulated.

---

Error shape on all platforms: `{ code: "SESSION_TERMINATED", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/session-terminated`
