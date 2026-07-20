import XCTest

/// Handshake integration test: launches the example app in bundled-web mode
/// (file:// + dangerouslyAllowFileOrigin, DEMO ONLY) and waits for the bridge
/// status to reach READY — which requires the full CONNECT/HANDSHAKE/
/// FINISHED/READY exchange over the real WKWebView channel.
final class HandshakeUITest: XCTestCase {
    func testHandshakeReachesReady() {
        let app = XCUIApplication()
        app.launchEnvironment["SB_USE_BUNDLED_WEB"] = "1"
        app.launch()

        let status = app.staticTexts["bridge-status"]
        XCTAssertTrue(status.waitForExistence(timeout: 10))
        let ready = NSPredicate(format: "label CONTAINS 'READY'")
        expectation(for: ready, evaluatedWith: status)
        waitForExpectations(timeout: 30)
    }
}
