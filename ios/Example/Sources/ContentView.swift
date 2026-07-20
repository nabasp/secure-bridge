import SecureBridge
import SwiftUI
import WebKit

/// Demo config. DEMO ONLY: the dev server URL is allowed because debug=true.
enum DemoConfig {
    static let devServerURL = URL(string: "http://localhost:5173")
    static let bundledOrigin = "sb-app://demo"
    /// Set SB_USE_BUNDLED_WEB=1 to load the bundled web build (WebDist/) over
    /// a custom scheme handler (fully-bundled-app mode; ES modules do not
    /// load over file://).
    static var useDevServer: Bool {
        ProcessInfo.processInfo.environment["SB_USE_BUNDLED_WEB"] != "1"
    }
}

// DEMO ONLY: serves WebDist/ resources over sb-app://demo — the iOS analogue
// of Android's WebViewAssetLoader. Only this app can register the scheme.
final class BundledWebHandler: NSObject, WKURLSchemeHandler {
    func webView(_ webView: WKWebView, start urlSchemeTask: WKURLSchemeTask) {
        guard let url = urlSchemeTask.request.url else { return }
        var path = url.path.isEmpty || url.path == "/" ? "/index.html" : url.path
        if !path.contains(".") { path = "/index.html" }
        let resource = "WebDist" + path
        guard
            let fileURL = Bundle.main.url(
                forResource: (resource as NSString).deletingPathExtension,
                withExtension: (resource as NSString).pathExtension
            ),
            let data = try? Data(contentsOf: fileURL)
        else {
            urlSchemeTask.didFailWithError(URLError(.fileDoesNotExist))
            return
        }
        let mime: String
        switch (path as NSString).pathExtension {
        case "html": mime = "text/html"
        case "js": mime = "text/javascript"
        case "css": mime = "text/css"
        case "svg": mime = "image/svg+xml"
        default: mime = "application/octet-stream"
        }
        let response = URLResponse(
            url: url, mimeType: mime, expectedContentLength: data.count, textEncodingName: "utf-8"
        )
        urlSchemeTask.didReceive(response)
        urlSchemeTask.didReceive(data)
        urlSchemeTask.didFinish()
    }

    func webView(_ webView: WKWebView, stop urlSchemeTask: WKURLSchemeTask) {}
}

struct ContentView: View {
    @StateObject private var model = DemoModel()

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Circle()
                    .fill(model.isReady ? Color.green : Color.orange)
                    .frame(width: 10, height: 10)
                Text(model.isReady ? "Bridge: READY" : "Bridge: connecting…")
                    .font(.footnote.weight(.semibold))
                    .accessibilityIdentifier("bridge-status")
                Spacer()
                Button(model.mode == .auth ? "Mode 1 → 2" : "Mode 2 → 1") {
                    model.toggleMode()
                }
                .font(.footnote)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)

            if !model.rejectionLog.isEmpty {
                ScrollView(.horizontal) {
                    Text(model.rejectionLog.joined(separator: "   "))
                        .font(.caption2.monospaced())
                        .foregroundStyle(.red)
                        .padding(.horizontal, 12)
                }
                .frame(height: 18)
            }

            BridgeWebView(model: model)
                .id(model.generation) // recreate WebView on mode toggle
        }
    }
}

@MainActor
final class DemoModel: ObservableObject {
    @Published var isReady = false
    @Published var rejectionLog: [String] = []
    @Published private(set) var mode: Mode = .auth
    @Published private(set) var generation = 0

    func toggleMode() {
        mode = mode == .auth ? .encrypted : .auth
        isReady = false
        generation += 1
    }
}

struct BridgeWebView: UIViewRepresentable {
    @ObservedObject var model: DemoModel

    func makeUIView(context: Context) -> WKWebView {
        let useDevServer = DemoConfig.useDevServer
        let configuration = WKWebViewConfiguration()
        if !useDevServer {
            configuration.setURLSchemeHandler(BundledWebHandler(), forURLScheme: "sb-app")
        }
        let webView = WKWebView(frame: .zero, configuration: configuration)

        do {
            let bridge = try SecureBridge.attach(
                to: webView,
                allowedOrigins: useDevServer
                    ? [DemoConfig.devServerURL?.absoluteString ?? ""]
                    : [DemoConfig.bundledOrigin]
            ) { config in
                config.mode = model.mode
                config.debug = true // DEMO ONLY: whitelists the http:// dev origin
            }
            context.coordinator.bridge = bridge
            wire(bridge: bridge, webView: webView)
        } catch {
            model.rejectionLog.insert("attach failed: \(error)", at: 0)
        }

        if useDevServer, let url = DemoConfig.devServerURL {
            webView.load(URLRequest(url: url))
        } else if let url = URL(string: "\(DemoConfig.bundledOrigin)/index.html") {
            webView.load(URLRequest(url: url))
        }
        return webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator() }

    final class Coordinator {
        var bridge: Bridge?
    }

    private func wire(bridge: Bridge, webView: WKWebView) {
        let model = self.model
        bridge.onReadyChanged { ready in
            model.isReady = ready
        }
        bridge.onError { error in
            model.rejectionLog.insert("✗ \(error.code.rawValue)", at: 0)
            if model.rejectionLog.count > 10 { model.rejectionLog.removeLast() }
        }
        bridge.respondTo("getDeviceInfo") { _ in
            await MainActor.run {
                [
                    "platform": "iOS",
                    "model": UIDevice.current.model,
                    "os": "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)",
                ]
            }
        }
        bridge.respondTo("echo") { payload in payload }
        bridge.respondTo("tamper") { _ in
            // DEMO ONLY: simulate an attacker with channel access by feeding a
            // forged envelope into the delivery path (isolated world).
            let forged = #"{\"protocol\":\"SB1\",\"version\":1,\"sessionId\":\"00000000-0000-4000-8000-000000000000\",\"messageId\":\"00000000-0000-4000-8000-00000000dead\",\"seq\":999999,\"timestamp\":\#(Int(Date().timeIntervalSince1970 * 1000)),\"nonce\":\"AAAAAAAAAAAAAAAA\",\"mac\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\",\"payload\":{\"t\":\"DATA\",\"d\":{\"forged\":true}}}"#
            await MainActor.run {
                webView.evaluateJavaScript(
                    "window.__sbDeliver && window.__sbDeliver(\"\(forged)\");",
                    in: nil,
                    in: WKContentWorld.world(name: "SecureBridgeIsolated"),
                    completionHandler: { _ in }
                )
            }
            return ["injected": true]
        }
    }
}
