package dev.securebridge

import android.util.Log
import android.webkit.WebView
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature

/**
 * Secure Bridge — authenticated (and optionally encrypted) transport between
 * this app and web content in a WebView. Transport-only: payloads are opaque.
 *
 * ```kotlin
 * val bridge = SecureBridge.attach(webView) {
 *     allowedOrigins = listOf("https://app.company.com")
 * }
 * bridge.respondTo("getUser") { currentUser() }
 * webView.loadUrl("https://app.company.com")
 * ```
 */
object SecureBridge {
    /**
     * Attach the bridge to [webView]. MUST be called before any content is
     * loaded — the origin-bound channel has to exist before the page runs.
     *
     * @throws BridgeException CONFIG_INVALID for misconfiguration (fail-fast),
     *   UNSUPPORTED_PLATFORM_CHANNEL if the WebView cannot provide an
     *   origin-bound channel (no fallback exists by design).
     */
    @JvmStatic
    fun attach(webView: WebView, configure: BridgeConfig.() -> Unit): Bridge {
        val config = BridgeConfig().apply(configure)
        config.validate { message -> if (config.debug) Log.w(TAG, message) }

        // `about:blank` is treated as "no content yet": it has no real origin
        // (never in allowedOrigins) and runs no page scripts, and the origin-bound
        // channel registered below persists across the next navigation. Wrappers
        // like react-native-webview reset the view to about:blank on mount, so
        // rejecting it would make attach-before-load impossible for them.
        val currentUrl = webView.url
        if (currentUrl != null && currentUrl != ABOUT_BLANK) {
            throw BridgeException(
                ErrorCode.CONFIG_INVALID,
                "SecureBridge.attach() must be called BEFORE loading content " +
                    "(WebView is already at $currentUrl). The origin-bound channel must " +
                    "exist before the page runs: attach first, then loadUrl().",
            )
        }

        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            // Hard rule: no fallback. The legacy JS-interface API is exposed
            // to all frames and all origins and MUST never be used.
            throw BridgeException(
                ErrorCode.UNSUPPORTED_PLATFORM_CHANNEL,
                "This WebView does not support WebViewCompat.addWebMessageListener " +
                    "(androidx.webkit WEB_MESSAGE_LISTENER). Secure Bridge requires an " +
                    "origin-bound channel and has no fallback. Update the system WebView " +
                    "(minimum: WebView 85).",
            )
        }

        val bridge = BridgeImpl(config)
        WebViewCompat.addWebMessageListener(
            webView,
            CHANNEL_OBJECT_NAME,
            config.allowedOrigins.toSet(),
        ) { _, message, sourceOrigin, isMainFrame, replyProxy ->
            bridge.onPlatformMessage(message.data, sourceOrigin.toString(), isMainFrame, replyProxy)
        }
        return bridge
    }

    internal const val CHANNEL_OBJECT_NAME = "SecureBridgeChannel"
    internal const val TAG = "SecureBridge"
    private const val ABOUT_BLANK = "about:blank"
}
