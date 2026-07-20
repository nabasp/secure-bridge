# INVALID_NONCE

**Nonce already seen (possible replay).**

A message arrived whose nonce was already accepted inside the replay window.
Either a replay attack, or a transport layer that duplicates deliveries.

## Common causes

1. Replayed capture of a valid message.
2. A custom channel wrapper delivering the same message twice.

---

Error shape on all platforms: `{ code: "INVALID_NONCE", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/invalid-nonce`
