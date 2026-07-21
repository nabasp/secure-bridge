package dev.securebridge

import android.webkit.WebView
import androidx.test.core.app.ApplicationProvider
import androidx.webkit.WebViewFeature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * attach() lifecycle rules under Robolectric. Robolectric's WebView shadow
 * does not support androidx.webkit's WEB_MESSAGE_LISTENER feature, which is
 * exactly the "old WebView" case: attach must refuse with
 * UNSUPPORTED_PLATFORM_CHANNEL and never fall back.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AttachTest {
    private fun webView(): WebView = WebView(ApplicationProvider.getApplicationContext())

    @Test
    fun configIsValidatedBeforePlatformChecks() {
        try {
            SecureBridge.attach(webView()) { allowedOrigins = listOf("*") }
            fail("expected CONFIG_INVALID")
        } catch (e: BridgeException) {
            assertEquals(ErrorCode.CONFIG_INVALID, e.code)
        }
    }

    @Test
    fun unsupportedWebViewThrowsUnsupportedPlatformChannel_noFallback() {
        // Robolectric: WEB_MESSAGE_LISTENER is not supported
        assertTrue(!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER))
        try {
            SecureBridge.attach(webView()) {
                allowedOrigins = listOf("https://app.company.com")
            }
            fail("expected UNSUPPORTED_PLATFORM_CHANNEL")
        } catch (e: BridgeException) {
            assertEquals(ErrorCode.UNSUPPORTED_PLATFORM_CHANNEL, e.code)
            assertTrue(e.message!!.contains("no fallback"))
        }
    }

    @Test
    fun attachAfterLoadIsRejectedWithOrderingExplanation() {
        val view = webView()
        view.loadUrl("https://app.company.com/")
        try {
            SecureBridge.attach(view) { allowedOrigins = listOf("https://app.company.com") }
            fail("expected an attach-ordering error")
        } catch (e: BridgeException) {
            assertEquals(ErrorCode.CONFIG_INVALID, e.code)
            assertTrue(e.message!!.contains("BEFORE loading content"))
        }
    }

    @Test
    fun attachAtAboutBlankIsTreatedAsNotLoaded() {
        // Wrappers (e.g. react-native-webview) reset the view to about:blank on
        // mount. attach() must NOT reject that as an ordering violation — it should
        // pass the URL check and proceed (here reaching the platform-channel check).
        val view = webView()
        view.loadUrl("about:blank")
        try {
            SecureBridge.attach(view) { allowedOrigins = listOf("https://app.company.com") }
            fail("expected UNSUPPORTED_PLATFORM_CHANNEL (past the URL check)")
        } catch (e: BridgeException) {
            assertEquals(ErrorCode.UNSUPPORTED_PLATFORM_CHANNEL, e.code)
        }
    }
}
