# DOWNGRADE_DETECTED

**Handshake transcript mismatch.**

The FINISHED transcript MAC did not verify. The CONNECT or HANDSHAKE bytes
seen by the two peers differ — the signature of a version/mode downgrade
attempt or any in-flight tampering with the negotiation. The session is
aborted; keys are discarded.

If this happens outside a test, treat it as an active attack indicator.

---

Error shape on all platforms: `{ code: "DOWNGRADE_DETECTED", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/downgrade-detected`
