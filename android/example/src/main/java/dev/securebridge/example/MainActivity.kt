package dev.securebridge.example

import android.annotation.SuppressLint
import android.os.Build
import android.os.Bundle
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.webkit.WebViewAssetLoader
import androidx.webkit.WebViewClientCompat
import dev.securebridge.Mode
import dev.securebridge.SecureBridge
import org.json.JSONObject

/**
 * Secure Bridge Android demo: a Compose activity hosting a WebView with the
 * SDK attached. Loads the web-react example from the dev server (debug) or
 * from bundled assets over the WebViewAssetLoader https origin.
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme { DemoScreen() } }
    }
}

private const val ASSET_ORIGIN = "https://appassets.androidplatform.net"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DemoScreen() {
    var mode by remember { mutableStateOf(Mode.AUTH) }
    var ready by remember { mutableStateOf(false) }
    var webViewGeneration by remember { mutableIntStateOf(0) }
    val rejectionLog = remember { mutableStateListOf<String>() }

    Scaffold(
        topBar = {
            Column {
                TopAppBar(
                    title = { Text(if (ready) "Bridge: READY" else "Bridge: connecting…") },
                    actions = {
                        TextButton(onClick = {
                            // recreates WebView + bridge with the other mode
                            mode = if (mode == Mode.AUTH) Mode.ENCRYPTED else Mode.AUTH
                            ready = false
                            webViewGeneration += 1
                        }) {
                            Text(if (mode == Mode.AUTH) "Mode 1 → 2" else "Mode 2 → 1")
                        }
                    },
                )
                if (rejectionLog.isNotEmpty()) {
                    LazyColumn(modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp)) {
                        items(rejectionLog.take(4)) { entry ->
                            Text(entry, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        },
    ) { padding ->
        key(webViewGeneration) {
            BridgeWebView(
                mode = mode,
                onReadyChanged = { ready = it },
                onRejection = { code -> rejectionLog.add(0, "✗ rejected: $code") },
                modifier = Modifier.fillMaxSize().padding(padding),
            )
        }
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
private fun BridgeWebView(
    mode: Mode,
    onReadyChanged: (Boolean) -> Unit,
    onRejection: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    AndroidView(
        modifier = modifier,
        factory = { context ->
            val webView = WebView(context)
            webView.settings.javaScriptEnabled = true

            val useDevServer = BuildConfig.USE_DEV_SERVER
            val bridge = SecureBridge.attach(webView) {
                allowedOrigins = if (useDevServer) {
                    listOf(BuildConfig.DEV_SERVER_URL)
                } else {
                    listOf(ASSET_ORIGIN)
                }
                this.mode = mode
                debug = true // DEMO ONLY: also whitelists the http:// dev origin
            }

            bridge.onReadyChanged(onReadyChanged)
            bridge.onError { error -> onRejection(error.code.name) }

            bridge.respondTo("getDeviceInfo") {
                JSONObject()
                    .put("platform", "Android")
                    .put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
                    .put("os", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})")
            }
            bridge.respondTo("echo") { payload -> payload }
            bridge.respondTo("tamper") { _ ->
                // DEMO ONLY: simulate an attacker with page-level channel access
                // by delivering a forged envelope to the web SDK's receive path.
                val forged =
                    """{\"protocol\":\"SB1\",\"version\":1,\"sessionId\":\"00000000-0000-4000-8000-000000000000\",\"messageId\":\"00000000-0000-4000-8000-00000000dead\",\"seq\":999999,\"timestamp\":${System.currentTimeMillis()},\"nonce\":\"AAAAAAAAAAAAAAAA\",\"mac\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"payload\":{\"t\":\"DATA\",\"d\":{\"forged\":true}}}"""
                webView.post {
                    webView.evaluateJavascript(
                        "window.SecureBridgeChannel && window.SecureBridgeChannel.dispatchEvent" +
                            "(new MessageEvent('message', {data:\"$forged\"}));",
                        null,
                    )
                }
                JSONObject().put("injected", true)
            }

            if (!useDevServer) {
                // DEMO ONLY: bundled web build served over the asset-loader origin
                val assetLoader = WebViewAssetLoader.Builder()
                    .addPathHandler("/", WebViewAssetLoader.AssetsPathHandler(context))
                    .build()
                webView.webViewClient = object : WebViewClientCompat() {
                    override fun shouldInterceptRequest(
                        view: WebView,
                        request: android.webkit.WebResourceRequest,
                    ) = assetLoader.shouldInterceptRequest(request.url)
                }
                webView.loadUrl("$ASSET_ORIGIN/web/index.html")
            } else {
                webView.loadUrl(BuildConfig.DEV_SERVER_URL)
            }
            webView
        },
    )
}
