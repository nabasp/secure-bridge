# INVALID_SEQUENCE

**Sequence number not strictly increasing.**

Per-direction sequence numbers must strictly increase (gaps are fine;
repeats and decreases are not). An exact replay of a valid message fails
here first — see the tamper/replay demos.

## Common causes

1. Replayed message.
2. Two peers accidentally sharing one session (never share bridges across
   WebViews).

---

Error shape on all platforms: `{ code: "INVALID_SEQUENCE", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/invalid-sequence`
