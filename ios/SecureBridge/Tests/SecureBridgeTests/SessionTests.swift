import XCTest
@testable import SecureBridge

/// Native-side session pipeline tests. A minimal "web sender" is simulated
/// by sealing envelopes with the w2n keys directly.
final class SessionTests: XCTestCase {
    private static let sessionId = "0f8fad5b-d9cb-469f-a165-70867728950e"
    private var clock: Int64 = 1_720_000_000_000

    private func keys(mode: Int) -> SessionKeys {
        SessionKeys.derive(
            clientRandom: [UInt8](repeating: 1, count: 32),
            serverRandom: [UInt8](repeating: 2, count: 32),
            keyMaterial: [UInt8](repeating: 3, count: 32),
            mode: mode
        )
    }

    private func session(mode: Int, limits: SessionLimits = SessionLimits()) -> SecureSession {
        SecureSession(
            keys: keys(mode: mode),
            sessionId: Self.sessionId,
            version: 1,
            mode: mode,
            limits: limits,
            now: { self.clock }
        )
    }

    private func webSeal(mode: Int, seq: Int64, payloadJson: String) throws -> String {
        let k = keys(mode: mode)
        var nonce: String
        var wirePayload = payloadJson
        let messageId = String(format: "00000000-0000-4000-8000-%012d", seq)
        if mode == 2 {
            let nonceBytes = k.noncePrefix + u64be(UInt64(seq))
            nonce = B64.encode(nonceBytes)
            let header = EnvelopeHeader(
                version: 1, sessionId: Self.sessionId, messageId: messageId,
                seq: seq, timestamp: clock, nonce: nonce
            )
            guard let encKey = k.encW2N else { throw BridgeError(.invalidSession) }
            let sealed = try Crypto.aesGcmSeal(
                key: encKey, nonce: nonceBytes,
                aad: Array(Envelope.headerAad(header).utf8),
                plaintext: Array(payloadJson.utf8)
            )
            wirePayload = "{\"ct\":\"\(B64.encode(sealed.ciphertext))\",\"tag\":\"\(B64.encode(sealed.tag))\"}"
        } else {
            nonce = B64.encode(Crypto.randomBytes(12))
        }
        let header = EnvelopeHeader(
            version: 1, sessionId: Self.sessionId, messageId: messageId,
            seq: seq, timestamp: clock, nonce: nonce
        )
        let macInput = try Envelope.encodeMacInput(header, payloadJson: wirePayload)
        let mac = Crypto.hmacSha256(key: k.macW2N, data: Array(macInput.utf8))
        return try Envelope.encode(header, mac: B64.encode(mac), payloadJson: wirePayload)
    }

    private func assertCode(_ code: ErrorCode, _ block: () throws -> Void, line: UInt = #line) {
        do {
            try block()
            XCTFail("expected BridgeError \(code)", line: line)
        } catch let error as BridgeError {
            XCTAssertEqual(code, error.code, line: line)
        } catch {
            XCTFail("unexpected error type: \(error)", line: line)
        }
    }

    func testRoundTripsBothModes() throws {
        for mode in [1, 2] {
            let s = session(mode: mode)
            let opened = try s.open(try webSeal(mode: mode, seq: 1, payloadJson: #"{"event":"ready"}"#))
            XCTAssertEqual(#"{"event":"ready"}"#, opened.payloadJson)
            let out = try s.seal(#"{"pong":true}"#)
            let decoded = try Envelope.decode(out)
            XCTAssertEqual(Self.sessionId, decoded.header.sessionId)
            if mode == 2 {
                XCTAssertFalse(out.contains("pong"))
            }
        }
    }

    func testTamperedByteFailsMac() throws {
        for mode in [1, 2] {
            let s = session(mode: mode)
            let wire = try webSeal(mode: mode, seq: 1, payloadJson: #"{"amount":500}"#)
            let idx = wire.index(wire.endIndex, offsetBy: -5)
            let original = wire[idx]
            let replacement: Character = original == "0" ? "1" : "0"
            let flipped = wire.replacingCharacters(in: idx...idx, with: String(replacement))
            do {
                _ = try s.open(flipped)
                XCTFail("tampered envelope accepted")
            } catch let error as BridgeError {
                XCTAssertTrue(
                    [.invalidMac, .serializationFailed, .decryptionFailed].contains(error.code),
                    "unexpected code \(error.code)"
                )
            }
        }
    }

    func testReplayRejected() throws {
        let s = session(mode: 1)
        let wire = try webSeal(mode: 1, seq: 1, payloadJson: "\"hi\"")
        _ = try s.open(wire)
        assertCode(.invalidSequence) { _ = try s.open(wire) }
    }

    func testStaleTimestampRejected() throws {
        let s = session(mode: 1)
        let wire = try webSeal(mode: 1, seq: 1, payloadJson: "\"old\"")
        clock += 61_000
        assertCode(.invalidTimestamp) { _ = try s.open(wire) }
    }

    func testOversizedRejectedBeforeParsing() throws {
        let s = session(mode: 1, limits: SessionLimits(maxMessageBytes: 64))
        assertCode(.payloadTooLarge) { _ = try s.seal("\"" + String(repeating: "x", count: 100) + "\"") }
        assertCode(.payloadTooLarge) { _ = try s.open("{" + String(repeating: " ", count: 70_000) + "}") }
    }

    func testRateLimitDoesNotTerminate() throws {
        let s = session(mode: 1, limits: SessionLimits(rateLimitPerSecond: 2, maxConsecutiveFailures: 3))
        _ = try s.open(try webSeal(mode: 1, seq: 1, payloadJson: "\"a\""))
        _ = try s.open(try webSeal(mode: 1, seq: 2, payloadJson: "\"b\""))
        let third = try webSeal(mode: 1, seq: 3, payloadJson: "\"c\"")
        for _ in 0..<3 {
            assertCode(.rateLimited) { _ = try s.open(third) }
        }
        XCTAssertFalse(s.isClosed)
    }

    func testConsecutiveFailuresTerminate() throws {
        let s = session(mode: 1, limits: SessionLimits(maxConsecutiveFailures: 3))
        let wire = try webSeal(mode: 1, seq: 1, payloadJson: "\"x\"")
        _ = try s.open(wire)
        assertCode(.invalidSequence) { _ = try s.open(wire) }
        assertCode(.invalidSequence) { _ = try s.open(wire) }
        assertCode(.sessionTerminated) { _ = try s.open(wire) }
        XCTAssertTrue(s.isClosed)
        assertCode(.invalidSession) { _ = try s.open(wire) }
    }

    func testSuccessResetsFailureCounter() throws {
        let s = session(mode: 1, limits: SessionLimits(maxConsecutiveFailures: 3))
        let w1 = try webSeal(mode: 1, seq: 1, payloadJson: "\"1\"")
        _ = try s.open(w1)
        assertCode(.invalidSequence) { _ = try s.open(w1) }
        assertCode(.invalidSequence) { _ = try s.open(w1) }
        XCTAssertEqual(2, s.failureCount)
        _ = try s.open(try webSeal(mode: 1, seq: 2, payloadJson: "\"2\""))
        XCTAssertEqual(0, s.failureCount)
    }

    func testWrongSessionIdRejected() throws {
        let s = session(mode: 1)
        let wire = try webSeal(mode: 1, seq: 1, payloadJson: "\"x\"")
            .replacingOccurrences(of: Self.sessionId, with: "ffffffff-0000-4000-8000-000000000000")
        assertCode(.invalidSession) { _ = try s.open(wire) }
    }

    func testClosedSessionRefuses() throws {
        let s = session(mode: 2)
        s.close()
        assertCode(.invalidSession) { _ = try s.seal("\"x\"") }
    }
}

final class RateLimiterTests: XCTestCase {
    func testSubOnePerSecondRatesAllowTheirBurst() {
        // 5 attempts/minute: refill 0.083/s, burst capacity 5 — the handshake
        // limiter regression (capacity < 1 locked out ALL handshakes)
        let limiter = RateLimiter(perSecond: 5.0 / 60.0, nowMs: 0, capacity: 5)
        for _ in 0..<5 { XCTAssertTrue(limiter.tryAcquire(nowMs: 0)) }
        XCTAssertFalse(limiter.tryAcquire(nowMs: 0))
        XCTAssertTrue(limiter.tryAcquire(nowMs: 12_000))
    }
}
