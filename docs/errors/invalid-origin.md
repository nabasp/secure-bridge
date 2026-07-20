# INVALID_ORIGIN

**Origin not allowed.**

A message arrived from an origin (or subframe) that is not in the native
`allowedOrigins` list. The platform channel already filters origins; this
per-message re-check is defense in depth.

## Fix

Add the exact origin your web app is served from to `allowedOrigins` on the
native side, e.g. `https://app.company.com`. Subframes are never accepted.

---

Error shape on all platforms: `{ code: "INVALID_ORIGIN", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/invalid-origin`
