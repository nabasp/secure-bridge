#if canImport(WebKit)
import Foundation
import WebKit

/// The attached bridge. All listeners are invoked on the main thread and
/// return unsubscribe functions.
public final class Bridge: NSObject {
    private let config: BridgeConfig
    private let queue = DispatchQueue(label: "dev.securebridge.session")
    private weak var webView: WKWebView?

    private var handshake: NativeHandshake?
    private var session: SecureSession?
    private var handshakeLimiter: RateLimiter
    private var detached = false

    private var messageListeners: [UUID: (Any?) -> Void] = [:]
    private var errorListeners: [UUID: (BridgeError) -> Void] = [:]
    private var readyListeners: [UUID: (Bool) -> Void] = [:]
    private var responders: [String: (Any) async -> Any?] = [:]

    /// token -> expiry; single-use, short TTL. Never contains key material.
    private var resumptionTokens: [String: Int64] = [:]
    private static let resumptionTtlMs: Int64 = 30_000

    init(config: BridgeConfig) {
        self.config = config
        self.handshakeLimiter = RateLimiter(
            perSecond: Double(config.handshakeAttemptsPerMinute) / 60.0,
            nowMs: Int64(Date().timeIntervalSince1970 * 1000),
            capacity: Double(config.handshakeAttemptsPerMinute)
        )
        super.init()
    }

    // MARK: - Public API

    /// True while a session is READY.
    public var isReady: Bool {
        queue.sync { session?.isClosed == false }
    }

    /// Application messages from the web side (parsed JSON values).
    @discardableResult
    public func onMessage(_ listener: @escaping (Any?) -> Void) -> () -> Void {
        let id = UUID()
        queue.async { self.messageListeners[id] = listener }
        return { [weak self] in self?.queue.async { self?.messageListeners[id] = nil } }
    }

    /// Every rejected message / protocol error (for logging and debug UIs).
    @discardableResult
    public func onError(_ listener: @escaping (BridgeError) -> Void) -> () -> Void {
        let id = UUID()
        queue.async { self.errorListeners[id] = listener }
        return { [weak self] in self?.queue.async { self?.errorListeners[id] = nil } }
    }

    /// Session lifecycle: true when READY, false when the session ends.
    @discardableResult
    public func onReadyChanged(_ listener: @escaping (Bool) -> Void) -> () -> Void {
        let id = UUID()
        queue.async { self.readyListeners[id] = listener }
        return { [weak self] in self?.queue.async { self?.readyListeners[id] = nil } }
    }

    /// Send an application payload (any JSON-serializable value).
    public func send(_ payload: Any?) {
        queue.async {
            guard let session = self.session else {
                return self.emitError(BridgeError(.disconnected))
            }
            do {
                let frame = try Frames.encodeData(payload)
                self.deliver(try session.seal(frame))
            } catch let error as BridgeError {
                self.emitError(error)
            } catch {
                self.emitError(BridgeError(.serializationFailed))
            }
        }
    }

    /// Request/response sugar: handles web `request({event: name, ...})`
    /// calls whose payload is an object with `event == name`. Convention
    /// only — payloads remain opaque to the protocol.
    public func respondTo(_ name: String, handler: @escaping (Any) async -> Any?) {
        queue.async { self.responders[name] = handler }
    }

    /// Tear down: remove the script handler, close the session, zeroize keys.
    public func detach() {
        let webViewRef = webView
        queue.sync {
            detached = true
            session?.close()
            session = nil
            handshake = nil
            responders.removeAll()
            messageListeners.removeAll()
        }
        DispatchQueue.main.async {
            webViewRef?.configuration.userContentController.removeScriptMessageHandler(
                forName: TransportScript.handlerName,
                contentWorld: .world(name: TransportScript.contentWorldName)
            )
        }
    }

    deinit {
        // Handler removal also happens here in case detach() was never called.
        let webViewRef = webView
        DispatchQueue.main.async {
            webViewRef?.configuration.userContentController.removeScriptMessageHandler(
                forName: TransportScript.handlerName,
                contentWorld: .world(name: TransportScript.contentWorldName)
            )
        }
    }

    // MARK: - Wiring

    @MainActor
    func install(into webView: WKWebView) {
        self.webView = webView
        let world = WKContentWorld.world(name: TransportScript.contentWorldName)
        let controller = webView.configuration.userContentController
        controller.add(ScriptMessageProxy(bridge: self), contentWorld: world, name: TransportScript.handlerName)
        controller.addUserScript(
            WKUserScript(
                source: TransportScript.source(allowedOrigins: config.allowedOrigins),
                injectionTime: .atDocumentStart,
                forMainFrameOnly: true,
                in: world
            )
        )
    }

    /// Validates frame + origin on EVERY message (normative), then processes.
    func handleScriptMessage(_ message: WKScriptMessage) {
        guard !detached else { return }
        guard message.frameInfo.isMainFrame else {
            emitErrorAsync(BridgeError(.invalidOrigin, "Subframe messages are not accepted."))
            return
        }
        let origin = Self.originString(message.frameInfo.securityOrigin)
        guard originAllowed(origin) else {
            emitErrorAsync(BridgeError(
                .invalidOrigin,
                "Message origin not in allowedOrigins. Allowed: \(config.allowedOrigins.joined(separator: ", "))."
            ))
            return
        }
        guard let raw = message.body as? String else {
            emitErrorAsync(BridgeError(.serializationFailed))
            return
        }
        queue.async { self.process(raw) }
    }

    static func originString(_ origin: WKSecurityOrigin) -> String {
        let scheme = origin.`protocol`
        let host = origin.host
        let port = origin.port
        let defaultPort = (scheme == "https" && port == 443) || (scheme == "http" && port == 80) || port == 0
        return defaultPort ? "\(scheme)://\(host)" : "\(scheme)://\(host):\(port)"
    }

    func originAllowed(_ origin: String) -> Bool {
        config.allowedOrigins.contains { allowed in
            if allowed.hasPrefix("https://*.") {
                let suffix = String(allowed.dropFirst("https://*.".count))
                guard origin.hasPrefix("https://") else { return false }
                let host = String(origin.dropFirst("https://".count))
                return host == suffix || host.hasSuffix("." + suffix)
            }
            if allowed.hasPrefix("file://") { return origin.hasPrefix("file://") || origin == "null://" }
            return origin == allowed.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        }
    }

    // MARK: - Protocol processing (on `queue`)

    private func process(_ raw: String) {
        do {
            switch HandshakeMessages.peekType(raw) {
            case "CONNECT": try handleConnect(raw)
            case "FINISHED": try handleFinished(raw)
            default: try handleEnveloped(raw)
            }
        } catch let error as BridgeError {
            log("rejected: \(error.code.rawValue)")
            emitError(error)
        } catch {
            emitError(BridgeError(.serializationFailed))
        }
    }

    private func handleConnect(_ raw: String) throws {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        guard handshakeLimiter.tryAcquire(nowMs: nowMs) else {
            throw BridgeError(.rateLimited, "Too many handshake attempts.")
        }
        session?.close()
        setSession(nil)
        let newHandshake = NativeHandshake(
            mode: config.mode.rawValue,
            onResumptionToken: { [weak self] token in self?.consumeResumptionToken(token) },
            issueResumptionToken: { [weak self] in self?.issueResumptionToken() ?? "" }
        )
        handshake = newHandshake
        deliver(try newHandshake.receiveConnect(raw))
    }

    private func handleFinished(_ raw: String) throws {
        guard let activeHandshake = handshake else {
            throw BridgeError(.handshakeFailed, "FINISHED without a handshake in progress.")
        }
        let result = try activeHandshake.receiveFinished(raw)
        handshake = nil
        setSession(SecureSession(
            keys: result.keys,
            sessionId: result.sessionId,
            version: result.version,
            mode: result.mode,
            limits: SessionLimits(
                timestampWindowMs: config.timestampWindowMs,
                maxMessageBytes: config.maxMessageBytes,
                rateLimitPerSecond: config.dangerouslyDisableRateLimit
                    ? Double.greatestFiniteMagnitude
                    : Double(config.rateLimitPerSecond),
                maxConsecutiveFailures: config.maxConsecutiveFailures
            )
        ))
        deliver(result.finishedRaw)
        deliver(result.readyRaw)
        log("session ready (id=\(result.sessionId), mode=\(result.mode))")
    }

    private func handleEnveloped(_ raw: String) throws {
        guard let activeSession = session else { throw BridgeError(.invalidSession) }
        let opened: SecureSession.Opened
        do {
            opened = try activeSession.open(raw)
        } catch let error as BridgeError {
            if error.code == .sessionTerminated { setSession(nil) }
            throw error
        }
        let frame = try Frames.decode(opened.payloadJson)
        switch frame.type {
        case "DATA":
            handleData(frame, session: activeSession)
        case "PING":
            deliver(try activeSession.seal(#"{"t":"PONG"}"#))
        case "DISCONNECT":
            log("web side disconnected")
            activeSession.close()
            setSession(nil)
        case "PONG", "ACK", "ERROR", "REKEY":
            break
        default:
            throw BridgeError(.serializationFailed)
        }
    }

    private func handleData(_ frame: Frames.Frame, session activeSession: SecureSession) {
        let data = frame.data
        let listeners = Array(messageListeners.values)
        DispatchQueue.main.async { listeners.forEach { $0(data) } }

        guard
            let requestId = frame.id,
            let payload = data as? [String: Any],
            let event = payload["event"] as? String,
            let handler = responders[event]
        else { return }
        Task { [weak self] in
            let response = await handler(payload)
            self?.queue.async {
                guard let self, self.session === activeSession, !activeSession.isClosed else { return }
                do {
                    let responseFrame = try Frames.encodeData(response, replyTo: requestId)
                    self.deliver(try activeSession.seal(responseFrame))
                } catch let error as BridgeError {
                    self.emitError(error)
                } catch {
                    self.emitError(BridgeError(.serializationFailed))
                }
            }
        }
    }

    // MARK: - Resumption tokens

    private func issueResumptionToken() -> String {
        let token = B64.encode(Crypto.randomBytes(24))
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        resumptionTokens[token] = nowMs + Self.resumptionTtlMs
        resumptionTokens = resumptionTokens.filter { $0.value >= nowMs }
        while resumptionTokens.count > 8 {
            if let first = resumptionTokens.keys.first { resumptionTokens[first] = nil }
        }
        return token
    }

    private func consumeResumptionToken(_ token: String) {
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
        let expiry = resumptionTokens.removeValue(forKey: token)
        if expiry == nil || (expiry ?? 0) < nowMs {
            log("resumption token invalid or expired")
        }
    }

    // MARK: - Plumbing

    private func setSession(_ newSession: SecureSession?) {
        let wasReady = session?.isClosed == false
        session = newSession
        let isNowReady = newSession?.isClosed == false
        if wasReady != isNowReady {
            let listeners = Array(readyListeners.values)
            DispatchQueue.main.async { listeners.forEach { $0(isNowReady) } }
        }
    }

    private func deliver(_ text: String) {
        guard
            let payload = try? JSONSerialization.data(withJSONObject: [text]),
            let jsonArray = String(data: payload, encoding: .utf8)
        else { return }
        // __sbDeliver lives in the isolated world; page scripts cannot call it.
        let script = "window.__sbDeliver && window.__sbDeliver(\(jsonArray)[0]);"
        let webViewRef = webView
        DispatchQueue.main.async {
            webViewRef?.evaluateJavaScript(
                script,
                in: nil,
                in: .world(name: TransportScript.contentWorldName),
                completionHandler: { _ in }
            )
        }
    }

    private func emitError(_ error: BridgeError) {
        let listeners = Array(errorListeners.values)
        DispatchQueue.main.async { listeners.forEach { $0(error) } }
    }

    private func emitErrorAsync(_ error: BridgeError) {
        queue.async { self.emitError(error) }
    }

    private func log(_ message: String) {
        if config.debug { NSLog("[SecureBridge] %@", message) }
    }
}

/// Keeps the WKUserContentController from retaining the Bridge strongly
/// (handler removal still happens on detach/deinit).
private final class ScriptMessageProxy: NSObject, WKScriptMessageHandler {
    private weak var bridge: Bridge?

    init(bridge: Bridge) {
        self.bridge = bridge
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        bridge?.handleScriptMessage(message)
    }
}

/// Internal frames carried inside envelope payloads (reserved types; never
/// exposed to application code).
enum Frames {
    struct Frame {
        let type: String
        let id: String?
        let replyTo: String?
        let data: Any?
    }

    static func encodeData(_ payload: Any?, replyTo: String? = nil) throws -> String {
        var obj: [String: Any] = ["t": "DATA", "d": payload ?? NSNull()]
        if let replyTo { obj["re"] = replyTo }
        guard
            JSONSerialization.isValidJSONObject(obj),
            let data = try? JSONSerialization.data(withJSONObject: obj),
            let text = String(data: data, encoding: .utf8)
        else { throw BridgeError(.serializationFailed) }
        return text
    }

    static func decode(_ text: String) throws -> Frame {
        guard
            let data = text.data(using: .utf8),
            let parsed = try? JSONSerialization.jsonObject(with: data),
            let obj = parsed as? [String: Any],
            let type = obj["t"] as? String
        else { throw BridgeError(.serializationFailed) }
        switch type {
        case "DATA":
            guard obj.keys.contains("d") else { throw BridgeError(.serializationFailed) }
            return Frame(type: type, id: obj["id"] as? String, replyTo: obj["re"] as? String, data: obj["d"])
        case "PING", "PONG", "ACK", "ERROR", "REKEY", "DISCONNECT":
            return Frame(type: type, id: obj["id"] as? String, replyTo: nil, data: nil)
        default:
            throw BridgeError(.serializationFailed)
        }
    }
}
#endif
