package dev.securebridge

import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.webkit.JavaScriptReplyProxy
import dev.securebridge.internal.B64
import dev.securebridge.internal.Crypto
import dev.securebridge.internal.HandshakeMessages
import dev.securebridge.internal.NativeHandshake
import dev.securebridge.internal.RateLimiter
import dev.securebridge.internal.SecureSession
import dev.securebridge.internal.SessionLimits
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.json.JSONObject

/**
 * The attached bridge. All listeners are invoked on the main thread and
 * return unsubscribe functions.
 */
interface Bridge {
    /** True while a session is READY. */
    val isReady: Boolean

    /** Application messages from the web side (parsed JSON: JSONObject/JSONArray/primitives). */
    fun onMessage(listener: (Any?) -> Unit): () -> Unit

    /** Every rejected message / protocol error (for logging and debug UIs). */
    fun onError(listener: (BridgeException) -> Unit): () -> Unit

    /** Session lifecycle: true when READY, false when the session ends. */
    fun onReadyChanged(listener: (Boolean) -> Unit): () -> Unit

    /** Send an application payload (any JSON-representable value). */
    fun send(payload: Any?)

    /**
     * Request/response sugar: handles web `request({event: name, ...})`
     * calls whose payload is an object with `event == name`. Convention
     * only — payloads remain opaque to the protocol.
     */
    fun respondTo(name: String, handler: suspend (JSONObject) -> Any?)

    /** Tear down: close the session, zeroize keys, stop processing. */
    fun detach()
}

@OptIn(ExperimentalCoroutinesApi::class)
internal class BridgeImpl(private val config: BridgeConfig) : Bridge {
    private val serialDispatcher = Dispatchers.Default.limitedParallelism(1)
    private val scope = CoroutineScope(SupervisorJob() + serialDispatcher)
    private val mainHandler = Handler(Looper.getMainLooper())

    private var handshake: NativeHandshake? = null
    private var session: SecureSession? = null
    private var replyProxy: JavaScriptReplyProxy? = null
    private var detached = false
    private val handshakeLimiter = RateLimiter(
        refillPerSecond = config.handshakeAttemptsPerMinute / 60.0,
        nowMs = nowMs(),
        capacity = config.handshakeAttemptsPerMinute.toDouble(),
    )

    private val messageListeners = LinkedHashSet<(Any?) -> Unit>()
    private val errorListeners = LinkedHashSet<(BridgeException) -> Unit>()
    private val readyListeners = LinkedHashSet<(Boolean) -> Unit>()
    private val responders = LinkedHashMap<String, suspend (JSONObject) -> Any?>()

    /** token -> expiry; single-use, short TTL. Never contains key material. */
    private val resumptionTokens = LinkedHashMap<String, Long>()

    override val isReady: Boolean get() = session?.isClosed == false

    override fun onMessage(listener: (Any?) -> Unit): () -> Unit {
        synchronized(messageListeners) { messageListeners.add(listener) }
        return { synchronized(messageListeners) { messageListeners.remove(listener) } }
    }

    override fun onError(listener: (BridgeException) -> Unit): () -> Unit {
        synchronized(errorListeners) { errorListeners.add(listener) }
        return { synchronized(errorListeners) { errorListeners.remove(listener) } }
    }

    override fun onReadyChanged(listener: (Boolean) -> Unit): () -> Unit {
        synchronized(readyListeners) { readyListeners.add(listener) }
        return { synchronized(readyListeners) { readyListeners.remove(listener) } }
    }

    override fun send(payload: Any?) {
        scope.launch {
            val activeSession = session ?: return@launch emitError(BridgeException(ErrorCode.DISCONNECTED))
            try {
                val frame = JSONObject().put("t", "DATA").put("d", JSONObject.wrap(payload))
                deliver(activeSession.seal(frame.toString()))
            } catch (e: BridgeException) {
                emitError(e)
            }
        }
    }

    override fun respondTo(name: String, handler: suspend (JSONObject) -> Any?) {
        synchronized(responders) { responders[name] = handler }
    }

    override fun detach() {
        scope.launch {
            session?.close()
            session = null
            handshake = null
            replyProxy = null
        }
        detached = true
        scope.cancel()
        synchronized(messageListeners) { messageListeners.clear() }
        synchronized(responders) { responders.clear() }
    }

    /** Entry point from the WebMessageListener (called on the UI thread). */
    fun onPlatformMessage(
        data: String?,
        sourceOrigin: String,
        isMainFrame: Boolean,
        proxy: JavaScriptReplyProxy,
    ) {
        // TEMP DIAGNOSTIC — remove once the Android handshake is fixed.
        log("platform message in: main=$isMainFrame origin=$sourceOrigin data=${data?.take(40)}")
        if (detached || data == null) return
        // Defense in depth: the platform already enforces allowedOriginRules;
        // re-check origin and frame anyway. Origin values are normalized
        // without trailing slashes by the platform.
        if (!isMainFrame) {
            log("message from subframe rejected")
            emitError(BridgeException(ErrorCode.INVALID_ORIGIN, "Subframe messages are not accepted."))
            return
        }
        if (!originAllowed(sourceOrigin)) {
            emitError(
                BridgeException(
                    ErrorCode.INVALID_ORIGIN,
                    "Message origin not in allowedOrigins. Allowed: ${config.allowedOrigins.joinToString()}.",
                ),
            )
            return
        }
        replyProxy = proxy
        scope.launch { process(data) }
    }

    private fun originAllowed(origin: String): Boolean {
        val normalized = origin.trimEnd('/')
        return config.allowedOrigins.any { allowed ->
            val allowedNorm = allowed.trimEnd('/')
            if (allowedNorm.startsWith("https://*.")) {
                val suffix = allowedNorm.removePrefix("https://*.")
                normalized.startsWith("https://") && normalized.removePrefix("https://").let {
                    it == suffix || it.endsWith(".$suffix")
                }
            } else {
                normalized == allowedNorm
            }
        }
    }

    private suspend fun process(raw: String) {
        try {
            when (HandshakeMessages.peekType(raw)) {
                "CONNECT" -> handleConnect(raw)
                "FINISHED" -> handleFinished(raw)
                else -> handleEnveloped(raw)
            }
        } catch (e: BridgeException) {
            log("rejected: ${e.code}")
            emitError(e)
        }
    }

    private fun handleConnect(raw: String) {
        if (!handshakeLimiter.tryAcquire(nowMs())) {
            throw BridgeException(ErrorCode.RATE_LIMITED, "Too many handshake attempts.")
        }
        session?.close()
        setSession(null)
        handshake = NativeHandshake(
            mode = config.mode.wire,
            onResumptionToken = { token -> consumeResumptionToken(token) },
            issueResumptionToken = { issueResumptionToken() },
        )
        deliver(handshake!!.receiveConnect(raw))
    }

    private fun handleFinished(raw: String) {
        val activeHandshake = handshake
            ?: throw BridgeException(ErrorCode.HANDSHAKE_FAILED, "FINISHED without a handshake in progress.")
        val result = activeHandshake.receiveFinished(raw)
        handshake = null
        setSession(
            SecureSession(
                keysRef = result.keys,
                sessionId = result.sessionId,
                version = result.version,
                mode = result.mode,
                limits = SessionLimits(
                    timestampWindowMs = config.timestampWindowMs,
                    maxMessageBytes = config.maxMessageBytes,
                    rateLimitPerSecond = if (config.dangerouslyDisableRateLimit) {
                        Double.MAX_VALUE
                    } else {
                        config.rateLimitPerSecond.toDouble()
                    },
                    maxConsecutiveFailures = config.maxConsecutiveFailures,
                ),
            ),
        )
        deliver(result.finishedRaw)
        deliver(result.readyRaw)
        log("session ready (id=${result.sessionId}, mode=${result.mode})")
    }

    private suspend fun handleEnveloped(raw: String) {
        val activeSession = session ?: throw BridgeException(ErrorCode.INVALID_SESSION)
        val opened = try {
            activeSession.open(raw)
        } catch (e: BridgeException) {
            if (e.code == ErrorCode.SESSION_TERMINATED) setSession(null)
            throw e
        }
        val frame = try {
            JSONObject(opened.payloadJson)
        } catch (_: Exception) {
            throw BridgeException(ErrorCode.SERIALIZATION_FAILED)
        }
        when (frame.opt("t")) {
            "DATA" -> handleData(frame, activeSession)
            "PING" -> deliver(activeSession.seal("""{"t":"PONG"}"""))
            "DISCONNECT" -> {
                log("web side disconnected")
                activeSession.close()
                setSession(null)
            }
            "PONG", "ACK", "ERROR", "REKEY" -> Unit
            else -> throw BridgeException(ErrorCode.SERIALIZATION_FAILED)
        }
    }

    private suspend fun handleData(frame: JSONObject, activeSession: SecureSession) {
        if (!frame.has("d")) throw BridgeException(ErrorCode.SERIALIZATION_FAILED)
        val data = frame.opt("d")
        dispatchToMain { listeners -> listeners.forEach { it(data) } }

        val requestId = frame.opt("id") as? String ?: return
        val payload = data as? JSONObject ?: return
        val event = payload.opt("event") as? String ?: return
        val handler = synchronized(responders) { responders[event] } ?: return
        val response = handler(payload)
        val responseFrame = JSONObject()
            .put("t", "DATA")
            .put("re", requestId)
            .put("d", JSONObject.wrap(response))
        deliver(activeSession.seal(responseFrame.toString()))
    }

    private fun issueResumptionToken(): String {
        val token = B64.encode(Crypto.randomBytes(24))
        resumptionTokens[token] = nowMs() + RESUMPTION_TTL_MS
        // bound the map: drop expired and oldest entries
        val iterator = resumptionTokens.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (entry.value < nowMs() || resumptionTokens.size > 8) iterator.remove()
        }
        return token
    }

    private fun consumeResumptionToken(token: String) {
        val expiry = resumptionTokens.remove(token)
        if (expiry == null || expiry < nowMs()) {
            // Not fatal: the handshake is fresh either way; continuity is lost.
            log("resumption token invalid or expired")
        }
    }

    private fun setSession(newSession: SecureSession?) {
        val wasReady = session?.isClosed == false
        session = newSession
        val isNowReady = newSession?.isClosed == false
        if (wasReady != isNowReady) {
            val snapshot = synchronized(readyListeners) { readyListeners.toList() }
            mainHandler.post { snapshot.forEach { it(isNowReady) } }
        }
    }

    private fun deliver(message: String) {
        val proxy = replyProxy
        if (proxy == null) {
            log("no reply proxy; dropping outbound message")
            return
        }
        // TEMP DIAGNOSTIC — remove once the Android handshake is fixed.
        log("deliver out: ${message.take(40)}")
        mainHandler.post { proxy.postMessage(message) }
    }

    private fun dispatchToMain(block: (List<(Any?) -> Unit>) -> Unit) {
        val snapshot = synchronized(messageListeners) { messageListeners.toList() }
        mainHandler.post { block(snapshot) }
    }

    private fun emitError(error: BridgeException) {
        val snapshot = synchronized(errorListeners) { errorListeners.toList() }
        mainHandler.post { snapshot.forEach { it(error) } }
    }

    private fun log(message: String) {
        if (config.debug) Log.d(SecureBridge.TAG, message)
    }

    private companion object {
        const val RESUMPTION_TTL_MS = 30_000L
        fun nowMs(): Long = System.currentTimeMillis()
    }
}
