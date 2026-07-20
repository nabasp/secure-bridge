# SERIALIZATION_FAILED

**Message could not be serialized or parsed.**

Either an outgoing payload is not JSON-serializable, or an incoming
envelope was malformed / not canonically encoded (wrong key order,
whitespace, exponent numbers, duplicate keys). Non-canonical envelopes are
rejected because the MAC is computed over exact bytes.

---

Error shape on all platforms: `{ code: "SERIALIZATION_FAILED", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/serialization-failed`
