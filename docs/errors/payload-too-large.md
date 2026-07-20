# PAYLOAD_TOO_LARGE

**Message exceeds the size limit.**

The payload exceeds the limit (default 1 MB), checked **before any crypto
work** as a DoS guard.

## Fix

Send less per message, or raise `maxMessageBytes` in the native config if
you really need to. Streaming/chunking is out of scope for v1.

---

Error shape on all platforms: `{ code: "PAYLOAD_TOO_LARGE", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/payload-too-large`
