import XCTest
@testable import SecureBridge

final class ConfigValidationTests: XCTestCase {
    private func assertInvalid(
        _ fragment: String,
        _ configure: (inout BridgeConfig) -> Void,
        line: UInt = #line
    ) {
        var config = BridgeConfig(allowedOrigins: [])
        configure(&config)
        do {
            try config.validate { _ in }
            XCTFail("expected CONFIG_INVALID", line: line)
        } catch let error as BridgeError {
            XCTAssertEqual(.configInvalid, error.code, line: line)
            XCTAssertTrue(error.message.contains(fragment), "message: \(error.message)", line: line)
            XCTAssertEqual("https://securebridge.dev/errors/config-invalid", error.docsUrl, line: line)
        } catch {
            XCTFail("unexpected error type", line: line)
        }
    }

    func testRejectsEmptyOriginList() {
        assertInvalid("allowedOrigins is empty") { $0.allowedOrigins = [] }
    }

    func testRejectsWildcardOrigin() {
        assertInvalid("*") { $0.allowedOrigins = ["*"] }
    }

    func testRejectsHttpOrigin() {
        assertInvalid("http://insecure.example") { $0.allowedOrigins = ["http://insecure.example"] }
    }

    func testRejectsHttpLocalhostWithoutDebug() {
        assertInvalid("debug") { config in
            config.allowedOrigins = ["http://localhost:5173"]
            config.debug = false
        }
    }

    func testAllowsHttpLocalhostInDebug() throws {
        var config = BridgeConfig(allowedOrigins: ["http://localhost:5173"])
        config.debug = true
        try config.validate { _ in }
    }

    func testRejectsFileOriginWithoutDangerousFlag() {
        assertInvalid("dangerouslyAllowFileOrigin") { $0.allowedOrigins = ["file://"] }
    }

    func testAllowsFileOriginWithFlagAndWarns() throws {
        var config = BridgeConfig(allowedOrigins: ["file://"])
        config.dangerouslyAllowFileOrigin = true
        var warnings: [String] = []
        try config.validate { warnings.append($0) }
        XCTAssertTrue(warnings.contains { $0.contains("dangerouslyAllowFileOrigin") })
    }

    func testWarnsOnSubdomainWildcardAndDangerousFlags() throws {
        var config = BridgeConfig(allowedOrigins: ["https://*.company.com"])
        config.dangerouslyDisableRateLimit = true
        config.dangerouslyEnableDebugInRelease = true
        var warnings: [String] = []
        try config.validate { warnings.append($0) }
        XCTAssertTrue(warnings.contains { $0.contains("Subdomain wildcard") })
        XCTAssertTrue(warnings.contains { $0.contains("dangerouslyDisableRateLimit") })
        XCTAssertTrue(warnings.contains { $0.contains("dangerouslyEnableDebugInRelease") })
    }

    func testRejectsGarbageOrigin() {
        assertInvalid("not a valid origin") { $0.allowedOrigins = ["app.company.com"] }
    }

    func testValidConfigPasses() throws {
        var config = BridgeConfig(allowedOrigins: ["https://app.company.com"])
        config.mode = .encrypted
        try config.validate { _ in XCTFail("no warnings expected") }
    }
}

final class NativeHandshakeTests: XCTestCase {
    /// Simulate the web role using the same primitives (mirrors core's WebHandshake).
    private func webFinished(connectRaw: String, handshakeRaw: String) throws -> String {
        let connect = try HandshakeMessages.decodeConnect(connectRaw)
        guard
            let data = handshakeRaw.data(using: .utf8),
            let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            let serverRandom = obj["serverRandom"] as? String,
            let keyMaterial = obj["keyMaterial"] as? String,
            let mode = obj["mode"] as? NSNumber,
            let clientRandom = B64.decode(connect.clientRandom),
            let server = B64.decode(serverRandom),
            let ikm = B64.decode(keyMaterial)
        else { throw BridgeError(.handshakeFailed) }
        let keys = SessionKeys.derive(
            clientRandom: clientRandom, serverRandom: server, keyMaterial: ikm, mode: mode.intValue
        )
        let transcript = Array(connectRaw.utf8) + Array(handshakeRaw.utf8)
        let mac = Crypto.hmacSha256(key: keys.macW2N, data: transcript)
        return HandshakeMessages.encodeFinished(B64.encode(mac))
    }

    private func connectRaw() -> String {
        HandshakeMessages.encodeConnect(
            HandshakeMessages.Connect(
                supportedVersions: [1],
                clientRandom: B64.encode(Crypto.randomBytes(32)),
                resumptionToken: nil
            )
        )
    }

    func testCompletesInBothModes() throws {
        for mode in [1, 2] {
            let native = NativeHandshake(mode: mode)
            let connect = connectRaw()
            let handshakeRaw = try native.receiveConnect(connect)
            let finished = try webFinished(connectRaw: connect, handshakeRaw: handshakeRaw)
            let result = try native.receiveFinished(finished)
            XCTAssertEqual(mode, result.mode)
            XCTAssertEqual(1, result.version)
            XCTAssertEqual("{\"type\":\"READY\"}", result.readyRaw)
            XCTAssertEqual(mode == 2, result.keys.encW2N != nil)
        }
    }

    func testTamperedConnectDetectedViaTranscript() throws {
        let native = NativeHandshake(mode: 1)
        let original = connectRaw()
        // attacker strips/extends the version list in flight
        let tampered = original.replacingOccurrences(
            of: "\"supportedVersions\":[1]",
            with: "\"supportedVersions\":[1,9]"
        )
        let handshakeRaw = try native.receiveConnect(tampered)
        // the honest web side MACs its ORIGINAL bytes
        let finished = try webFinished(connectRaw: original, handshakeRaw: handshakeRaw)
        XCTAssertThrowsError(try native.receiveFinished(finished)) { error in
            XCTAssertEqual(.downgradeDetected, (error as? BridgeError)?.code)
        }
    }

    func testNoCommonVersionRejected() {
        let native = NativeHandshake(mode: 1)
        let raw = "{\"type\":\"CONNECT\",\"protocol\":\"SB1\",\"supportedVersions\":[99]"
            + ",\"clientRandom\":\"\(B64.encode(Crypto.randomBytes(32)))\"}"
        XCTAssertThrowsError(try native.receiveConnect(raw)) { error in
            XCTAssertEqual(.unsupportedProtocol, (error as? BridgeError)?.code)
        }
    }

    func testNonCanonicalConnectRejected() {
        let native = NativeHandshake(mode: 1)
        let raw = "{\"type\":\"CONNECT\",\"protocol\":\"SB1\", \"supportedVersions\":[1]"
            + ",\"clientRandom\":\"\(B64.encode(Crypto.randomBytes(32)))\"}"
        XCTAssertThrowsError(try native.receiveConnect(raw)) { error in
            XCTAssertEqual(.handshakeFailed, (error as? BridgeError)?.code)
        }
    }

    func testResumptionTokenPassedToValidator() throws {
        var seen: [String] = []
        let native = NativeHandshake(mode: 1, onResumptionToken: { seen.append($0) })
        let raw = HandshakeMessages.encodeConnect(
            HandshakeMessages.Connect(
                supportedVersions: [1],
                clientRandom: B64.encode(Crypto.randomBytes(32)),
                resumptionToken: "dG9rZW4="
            )
        )
        _ = try native.receiveConnect(raw)
        XCTAssertEqual(["dG9rZW4="], seen)
    }

    func testReadyCarriesIssuedToken() throws {
        let native = NativeHandshake(mode: 1, issueResumptionToken: { "dG9rZW4=" })
        let connect = connectRaw()
        let handshakeRaw = try native.receiveConnect(connect)
        let finished = try webFinished(connectRaw: connect, handshakeRaw: handshakeRaw)
        let result = try native.receiveFinished(finished)
        XCTAssertEqual("{\"type\":\"READY\",\"resumptionToken\":\"dG9rZW4=\"}", result.readyRaw)
    }
}

final class Base64Tests: XCTestCase {
    func testRoundTrip() {
        for len in 0...66 {
            let bytes = (0..<len).map { UInt8(($0 * 37 + len) & 0xff) }
            XCTAssertEqual(bytes, B64.decode(B64.encode(bytes)))
        }
    }

    func testStrictRejects() {
        XCTAssertNil(B64.decode("a"))
        XCTAssertNil(B64.decode("a==="))
        XCTAssertNil(B64.decode("ab!d"))
        XCTAssertNil(B64.decode("AB==")) // non-canonical padding bits
        XCTAssertNil(B64.decode("aGVsbG8")) // missing padding
    }
}
