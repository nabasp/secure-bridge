# CONFIG_INVALID

**Bridge configuration rejected at attach().**

Configuration is validated fail-fast so mistakes surface at startup, not
in production. The error message names the offending value and the fix.

## The rules

- `allowedOrigins` must be non-empty, exact origins.
- `*` is never accepted.
- `http://` only for localhost and only when `debug = true`.
- `file://` only with `dangerouslyAllowFileOrigin = true`.
- `attach()` must run **before** any content is loaded.
- All limits must be positive.

---

Error shape on all platforms: `{ code: "CONFIG_INVALID", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/config-invalid`
