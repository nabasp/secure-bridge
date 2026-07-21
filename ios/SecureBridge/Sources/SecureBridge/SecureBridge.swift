#if canImport(WebKit)
import Foundation
import WebKit

/// Secure Bridge — authenticated (and optionally encrypted) transport between
/// this app and web content in a WKWebView. Transport-only: payloads are opaque.
///
/// ```swift
/// let bridge = try SecureBridge.attach(to: webView,
///     allowedOrigins: ["https://app.company.com"])
/// bridge.respondTo("getUser") { _ in await currentUser() }
/// webView.load(URLRequest(url: appUrl))
/// ```
public enum SecureBridge {
    /// Attach the bridge to `webView`. MUST be called before any content is
    /// loaded — the origin-bound channel has to exist before the page runs.
    ///
    /// - Throws: `BridgeError` with `.configInvalid` for misconfiguration
    ///   (fail-fast) or ordering violations.
    @MainActor
    public static func attach(
        to webView: WKWebView,
        allowedOrigins: [String],
        configure: (inout BridgeConfig) -> Void = { _ in }
    ) throws -> Bridge {
        var config = BridgeConfig(allowedOrigins: allowedOrigins)
        configure(&config)
        try config.validate { message in
            if config.debug { NSLog("%@", message) }
        }

        // `about:blank` is treated as "no content yet": it has no real origin
        // (never in allowedOrigins) and runs no page scripts, and the isolated
        // handler installed below persists across the next navigation. Wrappers
        // like react-native-webview reset the view to about:blank on mount, so
        // rejecting it would make attach-before-load impossible for them.
        if let currentUrl = webView.url?.absoluteString, currentUrl != "about:blank" {
            throw BridgeError(
                .configInvalid,
                "SecureBridge.attach() must be called BEFORE loading content "
                    + "(WKWebView is already at \(currentUrl)). "
                    + "The origin-bound channel must exist before the page runs: "
                    + "attach first, then load()."
            )
        }

        let bridge = Bridge(config: config)
        bridge.install(into: webView)
        return bridge
    }
}

enum TransportScript {
    static let handlerName = "secureBridge"
    static let contentWorldName = "SecureBridgeIsolated"
    static let portHandoffMarker = "__secure_bridge_port__"
    static let portRequestMarker = "__secure_bridge_request_port__"

    /// The isolated-world shim. It bridges the page's MessagePort to the
    /// WKScriptMessageHandler. It runs in an isolated WKContentWorld: page
    /// scripts cannot see or tamper with it. Origin gating happens twice —
    /// here (the port is only handed to allowed origins' main frames) and
    /// natively on every message via frameInfo.
    static func source(allowedOrigins: [String]) -> String {
        let originsJson = (try? JSONSerialization.data(withJSONObject: allowedOrigins))
            .flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
        return """
        (function () {
          'use strict';
          var allowed = \(originsJson);
          var origin = String(location.origin || '');
          var originAllowed = allowed.some(function (entry) {
            if (entry.indexOf('https://*.') === 0) {
              var suffix = entry.slice('https://*.'.length);
              if (origin.indexOf('https://') !== 0) return false;
              var host = origin.slice('https://'.length);
              return host === suffix || host.slice(-(suffix.length + 1)) === '.' + suffix;
            }
            if (entry.indexOf('file://') === 0) return origin === 'file://' || origin === 'null';
            return origin === entry;
          });
          if (!originAllowed || window !== window.top) { return; }
          function providePort() {
            // Fresh channel per request: the SDK may reconnect after closing
            // its previous port (ports are single-use).
            var channel = new MessageChannel();
            var sdkPort = channel.port1;
            sdkPort.onmessage = function (event) {
              if (typeof event.data === 'string') {
                try { window.webkit.messageHandlers.\(handlerName).postMessage(event.data); } catch (e) {}
              }
            };
            window.__sbDeliver = function (text) { sdkPort.postMessage(text); };
            // '/' targets our own origin and stays valid for file:// pages
            window.postMessage('\(portHandoffMarker)', '/', [channel.port2]);
          }
          // The page SDK asks for the port when it is ready to receive it —
          // an unsolicited handoff at document start would race page scripts.
          window.addEventListener('message', function (event) {
            if (event.data === '\(portRequestMarker)') { providePort(); }
          });
        })();
        """
    }
}
#endif
