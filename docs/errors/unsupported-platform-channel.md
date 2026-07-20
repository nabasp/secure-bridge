# UNSUPPORTED_PLATFORM_CHANNEL

**No origin-bound channel available.**

The platform cannot provide an origin-bound message channel, and Secure
Bridge has **no fallback by design** — the alternatives (Android
`addJavascriptInterface`, URL-scheme interception) are exposed to every
frame and origin and would silently void the security model.

## Fix (Android)

Update the system WebView (androidx.webkit `WEB_MESSAGE_LISTENER` requires
WebView 85+, released 2020).

---

Error shape on all platforms: `{ code: "UNSUPPORTED_PLATFORM_CHANNEL", message, docsUrl }`.
Canonical URL: `https://securebridge.dev/errors/unsupported-platform-channel`
