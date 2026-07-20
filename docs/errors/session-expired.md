# SESSION_EXPIRED

**Session expired.**

The session ended due to inactivity or reached the 2^32 per-direction
message cap (which forces a rekey). Reconnect; with auto-reconnect on the
web side this is handled for you.

---

Error shape on all platforms: `{ code: "SESSION_EXPIRED", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/session-expired`
