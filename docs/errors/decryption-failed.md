# DECRYPTION_FAILED

**Payload could not be decrypted (Mode 2).**

The AES-256-GCM open failed: wrong ciphertext/tag, tampered header (the
header is authenticated as AAD), or a nonce that does not match the
counter construction. No further detail is provided by design.

---

Error shape on all platforms: `{ code: "DECRYPTION_FAILED", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/decryption-failed`
