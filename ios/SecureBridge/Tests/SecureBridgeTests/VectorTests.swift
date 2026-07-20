import XCTest
@testable import SecureBridge

/// Cross-platform test-vector parity (Swift side). The same JSON files are
/// asserted byte-exact by vitest (TS) and JUnit (Kotlin); CI fails if any
/// platform diverges.
final class VectorTests: XCTestCase {
    private func vectors(_ name: String) throws -> [String: Any] {
        // Tests/SecureBridgeTests/VectorTests.swift → repo root is 4 levels up
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<4 { url.deleteLastPathComponent() }
        url.appendPathComponent("../protocol-spec/test-vectors/\(name)")
        let data = try Data(contentsOf: url.standardizedFileURL)
        let parsed = try JSONSerialization.jsonObject(with: data)
        guard let obj = parsed as? [String: Any] else {
            throw BridgeError(.serializationFailed, "vector file is not an object")
        }
        return obj
    }

    private func cases(_ name: String) throws -> [[String: Any]] {
        guard let list = try vectors(name)["cases"] as? [[String: Any]] else {
            throw BridgeError(.serializationFailed, "vector file has no cases")
        }
        return list
    }

    private func b64(_ text: String) throws -> [UInt8] {
        guard let bytes = B64.decode(text) else {
            throw BridgeError(.serializationFailed, "vector contains invalid base64")
        }
        return bytes
    }

    private func header(_ json: [String: Any]) throws -> EnvelopeHeader {
        guard
            let version = json["version"] as? NSNumber,
            let sessionId = json["sessionId"] as? String,
            let messageId = json["messageId"] as? String,
            let seq = json["seq"] as? NSNumber,
            let timestamp = json["timestamp"] as? NSNumber,
            let nonce = json["nonce"] as? String
        else { throw BridgeError(.serializationFailed, "bad header in vector") }
        return EnvelopeHeader(
            version: version.int64Value, sessionId: sessionId, messageId: messageId,
            seq: seq.int64Value, timestamp: timestamp.int64Value, nonce: nonce
        )
    }

    func testHkdfDerivesAllKeys() throws {
        for testCase in try cases("hkdf.json") {
            guard let expected = testCase["expected"] as? [String: Any] else {
                return XCTFail("missing expected block")
            }
            let keys = SessionKeys.derive(
                clientRandom: try b64(testCase["clientRandom"] as? String ?? ""),
                serverRandom: try b64(testCase["serverRandom"] as? String ?? ""),
                keyMaterial: try b64(testCase["keyMaterial"] as? String ?? ""),
                mode: 2
            )
            XCTAssertEqual(expected["kMacW2N"] as? String, B64.encode(keys.macW2N))
            XCTAssertEqual(expected["kMacN2W"] as? String, B64.encode(keys.macN2W))
            XCTAssertEqual(expected["kEncW2N"] as? String, keys.encW2N.map(B64.encode))
            XCTAssertEqual(expected["kEncN2W"] as? String, keys.encN2W.map(B64.encode))
            XCTAssertEqual(expected["noncePrefix"] as? String, B64.encode(keys.noncePrefix))
        }
    }

    func testEnvelopeMacMatchesCanonicalBytes() throws {
        for testCase in try cases("envelope-mac.json") {
            let header = try header(testCase["header"] as? [String: Any] ?? [:])
            let payloadJson = testCase["payloadJson"] as? String ?? ""
            let macInput = try Envelope.encodeMacInput(header, payloadJson: payloadJson)
            XCTAssertEqual(testCase["macInput"] as? String, macInput)
            let mac = Crypto.hmacSha256(
                key: try b64(testCase["kMac"] as? String ?? ""),
                data: Array(macInput.utf8)
            )
            XCTAssertEqual(testCase["expectedMac"] as? String, B64.encode(mac))
            let wire = try Envelope.encode(header, mac: B64.encode(mac), payloadJson: payloadJson)
            XCTAssertEqual(testCase["wire"] as? String, wire)
            // decode round-trips the exact payload bytes
            let decoded = try Envelope.decode(wire)
            XCTAssertEqual(payloadJson, decoded.payloadJson)
            XCTAssertEqual(macInput, decoded.macInput)
        }
    }

    func testAesGcmMatchesNonceAadCtTag() throws {
        for testCase in try cases("aes-gcm.json") {
            let header = try header(testCase["header"] as? [String: Any] ?? [:])
            guard let counter = testCase["counter"] as? NSNumber else { return XCTFail("no counter") }
            let nonce = try b64(testCase["noncePrefix"] as? String ?? "") + u64be(counter.uint64Value)
            XCTAssertEqual(testCase["nonce"] as? String, B64.encode(nonce))
            let aad = Envelope.headerAad(header)
            XCTAssertEqual(testCase["aad"] as? String, aad)
            let plaintext = testCase["plaintext"] as? String ?? ""
            let sealed = try Crypto.aesGcmSeal(
                key: try b64(testCase["key"] as? String ?? ""),
                nonce: nonce,
                aad: Array(aad.utf8),
                plaintext: Array(plaintext.utf8)
            )
            XCTAssertEqual(testCase["expectedCiphertext"] as? String, B64.encode(sealed.ciphertext))
            XCTAssertEqual(testCase["expectedTag"] as? String, B64.encode(sealed.tag))
            let opened = Crypto.aesGcmOpen(
                key: try b64(testCase["key"] as? String ?? ""),
                nonce: nonce,
                aad: Array(aad.utf8),
                ciphertext: sealed.ciphertext,
                tag: sealed.tag
            )
            XCTAssertEqual(opened.map { String(bytes: $0, encoding: .utf8) } ?? nil, plaintext)
        }
    }

    func testHandshakeTranscriptMacs() throws {
        for testCase in try cases("handshake-transcript.json") {
            let connectRaw = testCase["connect"] as? String ?? ""
            let handshakeRaw = testCase["handshake"] as? String ?? ""
            let connect = try HandshakeMessages.decodeConnect(connectRaw)
            guard
                let handshakeData = handshakeRaw.data(using: .utf8),
                let handshakeObj = try JSONSerialization.jsonObject(with: handshakeData) as? [String: Any],
                let serverRandom = handshakeObj["serverRandom"] as? String,
                let keyMaterial = handshakeObj["keyMaterial"] as? String,
                let mode = handshakeObj["mode"] as? NSNumber
            else { return XCTFail("bad handshake in vector") }
            let keys = SessionKeys.derive(
                clientRandom: try b64(connect.clientRandom),
                serverRandom: try b64(serverRandom),
                keyMaterial: try b64(keyMaterial),
                mode: mode.intValue
            )
            let transcript = Array(connectRaw.utf8) + Array(handshakeRaw.utf8)
            let webMac = Crypto.hmacSha256(key: keys.macW2N, data: transcript)
            let nativeMac = Crypto.hmacSha256(key: keys.macN2W, data: transcript)
            XCTAssertEqual(testCase["expectedWebFinishedMac"] as? String, B64.encode(webMac))
            XCTAssertEqual(testCase["expectedNativeFinishedMac"] as? String, B64.encode(nativeMac))
            XCTAssertEqual(testCase["webFinished"] as? String, HandshakeMessages.encodeFinished(B64.encode(webMac)))
            XCTAssertEqual(
                testCase["nativeFinished"] as? String,
                HandshakeMessages.encodeFinished(B64.encode(nativeMac))
            )
        }
    }

    func testReplayWindowDecisions() throws {
        for testCase in try cases("replay-window.json") {
            guard
                let windowMs = testCase["windowMs"] as? NSNumber,
                let steps = testCase["steps"] as? [[String: Any]]
            else { return XCTFail("bad replay case") }
            let window = ReplayWindow(windowMs: windowMs.int64Value)
            for (index, step) in steps.enumerated() {
                guard
                    let seq = step["seq"] as? NSNumber,
                    let nonce = step["nonce"] as? String,
                    let timestamp = step["timestamp"] as? NSNumber,
                    let now = step["now"] as? NSNumber,
                    let expect = step["expect"] as? String
                else { return XCTFail("bad step") }
                let verdict = window.check(
                    seq: seq.int64Value, nonce: nonce,
                    timestamp: timestamp.int64Value, now: now.int64Value
                )
                let expected: ReplayWindow.Verdict
                switch expect {
                case "accept": expected = .ok
                case "timestamp": expected = .timestamp
                case "sequence": expected = .sequence
                case "nonce": expected = .nonce
                default: return XCTFail("unknown verdict \(expect)")
                }
                XCTAssertEqual(expected, verdict, "case \(testCase["name"] ?? "?") step \(index)")
                if verdict == .ok {
                    window.commit(
                        seq: seq.int64Value, nonce: nonce,
                        timestamp: timestamp.int64Value, now: now.int64Value
                    )
                }
            }
        }
    }
}
