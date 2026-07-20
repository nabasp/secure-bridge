package dev.securebridge.example

import android.webkit.WebView
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.securebridge.Mode
import dev.securebridge.SecureBridge
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * End-to-end WebView handshake on a real device/emulator: serves the built
 * web-react example over http://localhost (allowed because debug=true) and
 * asserts the session reaches READY through the real platform channel.
 */
@RunWith(AndroidJUnit4::class)
class HandshakeInstrumentedTest {
    private fun assetDispatcher(): Dispatcher {
        val assets = InstrumentationRegistry.getInstrumentation().targetContext.assets
        return object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path?.trimStart('/')?.ifEmpty { null } ?: "index.html"
                val assetPath = "web/" + (if (path == "index.html" || !path.contains('.')) "index.html" else path)
                return try {
                    val body = assets.open(assetPath).readBytes()
                    val type = when {
                        assetPath.endsWith(".html") -> "text/html"
                        assetPath.endsWith(".js") -> "text/javascript"
                        assetPath.endsWith(".css") -> "text/css"
                        else -> "application/octet-stream"
                    }
                    MockResponse().setResponseCode(200)
                        .setHeader("Content-Type", type)
                        .setBody(okio.Buffer().write(body))
                } catch (_: Exception) {
                    MockResponse().setResponseCode(404)
                }
            }
        }
    }

    @Test
    fun handshakeReachesReadyOverRealChannel() {
        val server = MockWebServer()
        server.dispatcher = assetDispatcher()
        server.start()
        val origin = "http://localhost:${server.port}"

        val readyLatch = CountDownLatch(1)
        val messageLatch = CountDownLatch(1)
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            val context = InstrumentationRegistry.getInstrumentation().targetContext
            val webView = WebView(context)
            webView.settings.javaScriptEnabled = true
            val bridge = SecureBridge.attach(webView) {
                allowedOrigins = listOf(origin)
                mode = Mode.ENCRYPTED
                debug = true
            }
            bridge.onReadyChanged { ready -> if (ready) readyLatch.countDown() }
            bridge.onMessage { messageLatch.countDown() }
            bridge.respondTo("echo") { payload -> payload }
            bridge.respondTo("getDeviceInfo") { org.json.JSONObject().put("platform", "Android-test") }
            webView.loadUrl(origin)
        }

        assertTrue(
            "handshake did not reach READY within 30s",
            readyLatch.await(30, TimeUnit.SECONDS),
        )
        server.shutdown()
    }
}
