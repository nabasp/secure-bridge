# INVALID_TIMESTAMP

**Timestamp outside the acceptance window.**

The message timestamp differs from the receiver clock by more than the
window (default 60 s). Web and native share the device clock, so in practice
this means a very old (possibly replayed) or queued-up message.

## Common causes

1. Replay of an old captured message.
2. The app process was suspended mid-send and resumed much later.
3. A custom `timestampWindowMs` set too tight.

---

Error shape on all platforms: `{ code: "INVALID_TIMESTAMP", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/invalid-timestamp`
