package dev.securebridge.reactnative

import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.UiThreadUtil
import com.facebook.react.bridge.WritableMap
import com.facebook.react.modules.core.DeviceEventManagerModule
import com.facebook.react.uimanager.UIManagerHelper
import dev.securebridge.Bridge
import dev.securebridge.BridgeConfig
import dev.securebridge.BridgeException
import dev.securebridge.Mode
import dev.securebridge.SecureBridge
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withTimeout
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Backward-compatible React Native module (runs natively on the legacy
 * architecture and via the interop layer on the New Architecture). It attaches
 * the Secure Bridge Android host SDK onto the `react-native-webview` identified
 * by a React tag and relays the bridge's events/commands to JS.
 *
 * Payloads cross the boundary as JSON strings — the protocol treats them as
 * opaque, so there is nothing to type on the wire.
 */
class SecureBridgeRNModule(private val reactContext: ReactApplicationContext) :
  ReactContextBaseJavaModule(reactContext) {

  private class BridgeEntry(val bridge: Bridge) {
    /** requestId -> deferred completed by JS `respondResult`. */
    val pending = ConcurrentHashMap<String, CompletableDeferred<Any?>>()
  }

  private val bridges = ConcurrentHashMap<String, BridgeEntry>()
  private val idSeq = AtomicInteger(0)

  override fun getName() = NAME

  @ReactMethod
  fun attach(reactTag: Double, configJson: String, promise: Promise) {
    val tag = reactTag.toInt()
    UiThreadUtil.runOnUiThread {
      try {
        val webView = resolveWebView(tag)
          ?: throw IllegalStateException(
            "No WebView found for reactTag=$tag. The ref must point to a mounted " +
              "react-native-webview instance.",
          )
        val config = JSONObject(configJson)
        val bridgeId = "sb-" + idSeq.incrementAndGet()
        val bridge = SecureBridge.attach(webView) { applyConfig(config) }
        val entry = BridgeEntry(bridge)

        bridge.onMessage { data ->
          emit(
            EVENT_MESSAGE,
            Arguments.createMap().apply {
              putString("bridgeId", bridgeId)
              putString("dataJson", jsonToString(data))
            },
          )
        }
        bridge.onError { error ->
          emit(
            EVENT_ERROR,
            Arguments.createMap().apply {
              putString("bridgeId", bridgeId)
              putString("code", error.code.name)
              putString("message", error.message ?: "")
            },
          )
        }
        bridge.onReadyChanged { ready ->
          emit(
            EVENT_READY,
            Arguments.createMap().apply {
              putString("bridgeId", bridgeId)
              putBoolean("ready", ready)
            },
          )
        }

        bridges[bridgeId] = entry
        promise.resolve(bridgeId)
      } catch (e: BridgeException) {
        promise.reject(e.code.name, e.message, e)
      } catch (e: Exception) {
        promise.reject("CONFIG_INVALID", e.message, e)
      }
    }
  }

  @ReactMethod
  fun send(bridgeId: String, payloadJson: String) {
    bridges[bridgeId]?.bridge?.send(parseJsonValue(payloadJson))
  }

  @ReactMethod
  fun registerResponder(bridgeId: String, event: String) {
    val entry = bridges[bridgeId] ?: return
    entry.bridge.respondTo(event) { payload ->
      val requestId = "req-" + idSeq.incrementAndGet()
      val deferred = CompletableDeferred<Any?>()
      entry.pending[requestId] = deferred
      emit(
        EVENT_REQUEST,
        Arguments.createMap().apply {
          putString("bridgeId", bridgeId)
          putString("requestId", requestId)
          putString("event", event)
          putString("payloadJson", payload.toString())
        },
      )
      try {
        withTimeout(RESPONDER_TIMEOUT_MS) { deferred.await() }
      } catch (_: TimeoutCancellationException) {
        entry.pending.remove(requestId)
        null
      }
    }
  }

  @ReactMethod
  fun respondResult(bridgeId: String, requestId: String, resultJson: String) {
    val entry = bridges[bridgeId] ?: return
    entry.pending.remove(requestId)?.complete(parseJsonValue(resultJson))
  }

  @ReactMethod
  fun detach(bridgeId: String) {
    val entry = bridges.remove(bridgeId) ?: return
    entry.pending.values.forEach { it.cancel() }
    UiThreadUtil.runOnUiThread { entry.bridge.detach() }
  }

  // Required by NativeEventEmitter; no bookkeeping needed here.
  @ReactMethod fun addListener(eventName: String) = Unit

  @ReactMethod fun removeListeners(count: Double) = Unit

  // --- helpers ---

  private fun emit(event: String, params: WritableMap) {
    reactContext
      .getJSModule(DeviceEventManagerModule.RCTDeviceEventEmitter::class.java)
      .emit(event, params)
  }

  private fun resolveWebView(tag: Int): WebView? {
    val uiManager = UIManagerHelper.getUIManagerForReactTag(reactContext, tag) ?: return null
    val view = uiManager.resolveView(tag) ?: return null
    return findWebView(view)
  }

  private fun findWebView(view: View): WebView? {
    if (view is WebView) return view
    if (view is ViewGroup) {
      for (i in 0 until view.childCount) {
        findWebView(view.getChildAt(i))?.let { return it }
      }
    }
    return null
  }

  private fun BridgeConfig.applyConfig(json: JSONObject) {
    json.optJSONArray("allowedOrigins")?.let { arr ->
      allowedOrigins = List(arr.length()) { arr.getString(it) }
    }
    when (json.optString("mode")) {
      "encrypted" -> mode = Mode.ENCRYPTED
      "auth" -> mode = Mode.AUTH
    }
    if (json.has("debug")) debug = json.getBoolean("debug")
    if (json.has("maxMessageBytes")) maxMessageBytes = json.getInt("maxMessageBytes")
    if (json.has("rateLimitPerSecond")) rateLimitPerSecond = json.getInt("rateLimitPerSecond")
    if (json.has("timestampWindowMs")) timestampWindowMs = json.getLong("timestampWindowMs")
    if (json.has("maxConsecutiveFailures")) maxConsecutiveFailures = json.getInt("maxConsecutiveFailures")
    if (json.has("handshakeAttemptsPerMinute")) {
      handshakeAttemptsPerMinute = json.getInt("handshakeAttemptsPerMinute")
    }
    if (json.has("dangerouslyAllowFileOrigin")) {
      dangerouslyAllowFileOrigin = json.getBoolean("dangerouslyAllowFileOrigin")
    }
    if (json.has("dangerouslyDisableRateLimit")) {
      dangerouslyDisableRateLimit = json.getBoolean("dangerouslyDisableRateLimit")
    }
    if (json.has("dangerouslyEnableDebugInRelease")) {
      dangerouslyEnableDebugInRelease = json.getBoolean("dangerouslyEnableDebugInRelease")
    }
  }

  private fun jsonToString(value: Any?): String = when (value) {
    null, JSONObject.NULL -> "null"
    is JSONObject, is JSONArray -> value.toString()
    is String -> JSONObject.quote(value)
    is Number, is Boolean -> value.toString()
    else -> JSONObject.quote(value.toString())
  }

  /** Parse a JSON string into a value the SDK can wrap (JSONObject/JSONArray/primitive/null). */
  private fun parseJsonValue(json: String): Any? {
    val parsed = try {
      JSONTokener(json).nextValue()
    } catch (_: Exception) {
      return null
    }
    return if (parsed == JSONObject.NULL) null else parsed
  }

  companion object {
    const val NAME = "SecureBridgeRN"
    private const val RESPONDER_TIMEOUT_MS = 30_000L
    private const val EVENT_MESSAGE = "secureBridge:onMessage"
    private const val EVENT_ERROR = "secureBridge:onError"
    private const val EVENT_READY = "secureBridge:onReadyChanged"
    private const val EVENT_REQUEST = "secureBridge:onRequest"
  }
}
