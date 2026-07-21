import Foundation
import React
import SecureBridge
import WebKit

/// Backward-compatible React Native module (legacy `RCTEventEmitter`; runs under
/// the New Architecture via the interop layer). It attaches the Secure Bridge
/// iOS host SDK onto the `react-native-webview` identified by a React tag and
/// relays the bridge's events/commands to JS.
///
/// Payloads cross the boundary as JSON strings — the protocol treats them as
/// opaque, so there is nothing to type on the wire.
@objc(SecureBridgeRN)
final class SecureBridgeRN: RCTEventEmitter {
  private let lock = DispatchQueue(label: "dev.securebridge.rn")
  private var bridges: [String: Bridge] = [:]
  private var pending: [String: CheckedContinuation<Any?, Never>] = [:]
  private var idSeq = 0
  private var hasListeners = false

  override static func requiresMainQueueSetup() -> Bool { true }

  override func supportedEvents() -> [String]! {
    ["secureBridge:onMessage", "secureBridge:onError", "secureBridge:onReadyChanged", "secureBridge:onRequest"]
  }

  override func startObserving() { hasListeners = true }
  override func stopObserving() { hasListeners = false }

  // MARK: - Commands

  @objc(attach:configJson:resolver:rejecter:)
  func attach(
    _ reactTag: NSNumber,
    configJson: String,
    resolver resolve: @escaping RCTPromiseResolveBlock,
    rejecter reject: @escaping RCTPromiseRejectBlock
  ) {
    bridge.uiManager.addUIBlock { [weak self] _, viewRegistry in
      guard let self else { return }
      guard let view = viewRegistry?[reactTag] else {
        reject("CONFIG_INVALID", "No view found for reactTag \(reactTag).", nil)
        return
      }
      guard let webView = Self.findWebView(view) else {
        reject(
          "CONFIG_INVALID",
          "No WKWebView found under reactTag \(reactTag). The ref must point to a react-native-webview.",
          nil
        )
        return
      }
      let json = Self.parseObject(configJson)
      let origins = (json["allowedOrigins"] as? [String]) ?? []
      let bridgeId = "sb-\(self.nextId())"
      MainActor.assumeIsolated {
        do {
          let secureBridge = try SecureBridge.attach(to: webView, allowedOrigins: origins) { cfg in
            Self.apply(&cfg, json)
          }
          secureBridge.onReadyChanged { [weak self] ready in
            self?.emit("secureBridge:onReadyChanged", ["bridgeId": bridgeId, "ready": ready])
          }
          secureBridge.onError { [weak self] error in
            self?.emit(
              "secureBridge:onError",
              ["bridgeId": bridgeId, "code": error.code.rawValue, "message": error.message]
            )
          }
          secureBridge.onMessage { [weak self] data in
            self?.emit("secureBridge:onMessage", ["bridgeId": bridgeId, "dataJson": Self.jsonString(data)])
          }
          self.lock.sync { self.bridges[bridgeId] = secureBridge }
          resolve(bridgeId)
        } catch let error as BridgeError {
          reject(error.code.rawValue, error.message, error)
        } catch {
          reject("CONFIG_INVALID", error.localizedDescription, error)
        }
      }
    }
  }

  @objc(send:payloadJson:)
  func send(_ bridgeId: String, payloadJson: String) {
    guard let secureBridge = lock.sync(execute: { bridges[bridgeId] }) else { return }
    secureBridge.send(Self.parseValue(payloadJson))
  }

  @objc(registerResponder:event:)
  func registerResponder(_ bridgeId: String, event: String) {
    guard let secureBridge = lock.sync(execute: { bridges[bridgeId] }) else { return }
    secureBridge.respondTo(event) { [weak self] payload in
      guard let self else { return nil }
      let requestId = "req-\(self.nextId())"
      let payloadJson = Self.jsonString(payload)
      return await withCheckedContinuation { (continuation: CheckedContinuation<Any?, Never>) in
        self.lock.sync { self.pending[requestId] = continuation }
        self.emit(
          "secureBridge:onRequest",
          ["bridgeId": bridgeId, "requestId": requestId, "event": event, "payloadJson": payloadJson]
        )
      }
    }
  }

  @objc(respondResult:requestId:resultJson:)
  func respondResult(_ bridgeId: String, requestId: String, resultJson: String) {
    let continuation = lock.sync { pending.removeValue(forKey: requestId) }
    continuation?.resume(returning: Self.parseValue(resultJson))
  }

  @objc(detach:)
  func detach(_ bridgeId: String) {
    let secureBridge = lock.sync { bridges.removeValue(forKey: bridgeId) }
    secureBridge?.detach()
  }

  // MARK: - Helpers

  private func emit(_ name: String, _ body: [String: Any]) {
    if hasListeners { sendEvent(withName: name, body: body) }
  }

  private func nextId() -> Int {
    lock.sync {
      idSeq += 1
      return idSeq
    }
  }

  private static func findWebView(_ view: UIView) -> WKWebView? {
    if let webView = view as? WKWebView { return webView }
    for subview in view.subviews {
      if let found = findWebView(subview) { return found }
    }
    return nil
  }

  private static func apply(_ config: inout BridgeConfig, _ json: [String: Any]) {
    if let mode = json["mode"] as? String { config.mode = mode == "encrypted" ? .encrypted : .auth }
    if let value = json["debug"] as? Bool { config.debug = value }
    if let value = json["maxMessageBytes"] as? Int { config.maxMessageBytes = value }
    if let value = json["rateLimitPerSecond"] as? Int { config.rateLimitPerSecond = value }
    if let value = json["timestampWindowMs"] as? Int { config.timestampWindowMs = Int64(value) }
    if let value = json["maxConsecutiveFailures"] as? Int { config.maxConsecutiveFailures = value }
    if let value = json["handshakeAttemptsPerMinute"] as? Int { config.handshakeAttemptsPerMinute = value }
    if let value = json["dangerouslyAllowFileOrigin"] as? Bool { config.dangerouslyAllowFileOrigin = value }
    if let value = json["dangerouslyDisableRateLimit"] as? Bool { config.dangerouslyDisableRateLimit = value }
    if let value = json["dangerouslyEnableDebugInRelease"] as? Bool {
      config.dangerouslyEnableDebugInRelease = value
    }
  }

  private static func parseObject(_ json: String) -> [String: Any] {
    guard
      let data = json.data(using: .utf8),
      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { return [:] }
    return obj
  }

  /// Parse a JSON string (possibly a bare primitive) into a value the SDK can seal.
  private static func parseValue(_ json: String) -> Any? {
    guard let data = json.data(using: .utf8) else { return nil }
    let value = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
    return value is NSNull ? nil : value
  }

  /// Serialize any JSON value (object, array, or primitive) to a JSON string.
  private static func jsonString(_ value: Any?) -> String {
    let wrapped: [Any] = [value ?? NSNull()]
    guard
      let data = try? JSONSerialization.data(withJSONObject: wrapped),
      let string = String(data: data, encoding: .utf8)
    else { return "null" }
    return String(string.dropFirst().dropLast()) // strip the surrounding [ ]
  }
}
