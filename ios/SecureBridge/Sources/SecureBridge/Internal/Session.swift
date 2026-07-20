import Foundation

/// Bounded sliding-window replay protection. `check` is side-effect-free so
/// the pipeline commits only after the MAC verifies.
final class ReplayWindow {
    enum Verdict { case ok, timestamp, sequence, nonce }

    private let windowMs: Int64
    private var highestSeq: Int64 = 0
    private var seenNonces: [String: Int64] = [:]

    init(windowMs: Int64) {
        self.windowMs = windowMs
    }

    func check(seq: Int64, nonce: String, timestamp: Int64, now: Int64) -> Verdict {
        if abs(now - timestamp) > windowMs { return .timestamp }
        if seq <= highestSeq { return .sequence }
        if seenNonces[nonce] != nil { return .nonce }
        return .ok
    }

    func commit(seq: Int64, nonce: String, timestamp: Int64, now: Int64) {
        if seq > highestSeq { highestSeq = seq }
        seenNonces[nonce] = timestamp
        let cutoff = now - windowMs
        seenNonces = seenNonces.filter { $0.value >= cutoff }
    }

    var size: Int { seenNonces.count }
}

/// Token-bucket rate limiter (DoS guard, on by default). `capacity` is the
/// burst size; it defaults to the refill rate but never below 1 so sub-1/s
/// rates (e.g. 5 handshakes/minute) still allow their burst through.
final class RateLimiter {
    private let refillPerSecond: Double
    private let capacity: Double
    private var tokens: Double
    private var lastRefillMs: Int64

    init(perSecond: Double, nowMs: Int64, capacity: Double? = nil) {
        precondition(perSecond > 0, "rate limit must be positive")
        self.refillPerSecond = perSecond
        self.capacity = capacity ?? max(1, perSecond)
        self.tokens = self.capacity
        self.lastRefillMs = nowMs
    }

    func tryAcquire(nowMs: Int64) -> Bool {
        let elapsed = max(0, nowMs - lastRefillMs)
        tokens = min(capacity, tokens + Double(elapsed) * refillPerSecond / 1000.0)
        lastRefillMs = nowMs
        if tokens >= 1 {
            tokens -= 1
            return true
        }
        return false
    }
}

struct SessionLimits {
    var timestampWindowMs: Int64 = 60_000
    var maxMessageBytes: Int = 1024 * 1024
    var rateLimitPerSecond: Double = 500
    var maxConsecutiveFailures: Int = 10
}

/// Native-side session: seal (native → web) and open (web → native) in the
/// mandated validation order. Callers must serialize access (the SDK drives
/// this from a serial queue/actor).
final class SecureSession {
    private static let rekeyMessageLimit: Int64 = 4_294_967_296 // 2^32
    private static let envelopeOverheadChars = 4096

    let sessionId: String
    let mode: Int
    private let version: Int64
    private let limits: SessionLimits
    private let now: () -> Int64
    private var keys: SessionKeys?
    private let replay: ReplayWindow
    private let limiter: RateLimiter
    private var sendSeq: Int64 = 0
    private(set) var failureCount = 0
    private(set) var isClosed = false

    init(
        keys: SessionKeys,
        sessionId: String,
        version: Int64,
        mode: Int,
        limits: SessionLimits = SessionLimits(),
        now: @escaping () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    ) {
        self.keys = keys
        self.sessionId = sessionId
        self.version = version
        self.mode = mode
        self.limits = limits
        self.now = now
        self.replay = ReplayWindow(windowMs: limits.timestampWindowMs)
        self.limiter = RateLimiter(perSecond: limits.rateLimitPerSecond, nowMs: now())
    }

    var needsRekey: Bool { sendSeq >= Self.rekeyMessageLimit - 1 }

    struct Opened {
        let header: EnvelopeHeader
        let payloadJson: String
    }

    func seal(_ payloadJson: String) throws -> String {
        let sessionKeys = try requireOpen()
        guard payloadJson.utf8.count <= limits.maxMessageBytes else {
            throw BridgeError(.payloadTooLarge)
        }
        guard sendSeq < Self.rekeyMessageLimit else {
            throw BridgeError(.sessionExpired, "Per-direction message cap reached; rekey required.")
        }
        sendSeq += 1
        let seq = sendSeq
        var nonce: String
        var wirePayload = payloadJson
        if mode == 2 {
            let nonceBytes = sessionKeys.noncePrefix + u64be(UInt64(seq))
            nonce = B64.encode(nonceBytes)
            guard let encKey = sessionKeys.encN2W else { throw BridgeError(.invalidSession) }
            let header = EnvelopeHeader(
                version: version, sessionId: sessionId, messageId: NativeHandshake.uuid(),
                seq: seq, timestamp: now(), nonce: nonce
            )
            let sealed = try Crypto.aesGcmSeal(
                key: encKey,
                nonce: nonceBytes,
                aad: Array(Envelope.headerAad(header).utf8),
                plaintext: Array(payloadJson.utf8)
            )
            wirePayload = "{\"ct\":\"\(B64.encode(sealed.ciphertext))\",\"tag\":\"\(B64.encode(sealed.tag))\"}"
            let macInput = try Envelope.encodeMacInput(header, payloadJson: wirePayload)
            let mac = Crypto.hmacSha256(key: sessionKeys.macN2W, data: Array(macInput.utf8))
            return try Envelope.encode(header, mac: B64.encode(mac), payloadJson: wirePayload)
        }
        nonce = B64.encode(Crypto.randomBytes(12))
        let header = EnvelopeHeader(
            version: version, sessionId: sessionId, messageId: NativeHandshake.uuid(),
            seq: seq, timestamp: now(), nonce: nonce
        )
        let macInput = try Envelope.encodeMacInput(header, payloadJson: wirePayload)
        // native → web direction: sign with k_mac_n2w
        let mac = Crypto.hmacSha256(key: sessionKeys.macN2W, data: Array(macInput.utf8))
        return try Envelope.encode(header, mac: B64.encode(mac), payloadJson: wirePayload)
    }

    func open(_ raw: String) throws -> Opened {
        _ = try requireOpen()
        // 1. Cheap size guard before parsing.
        guard raw.count <= limits.maxMessageBytes + Self.envelopeOverheadChars else {
            throw BridgeError(.payloadTooLarge)
        }
        // 2. Rate limit — a flood must not terminate the session.
        let nowMs = now()
        guard limiter.tryAcquire(nowMs: nowMs) else {
            throw BridgeError(.rateLimited)
        }
        do {
            return try validate(raw, nowMs: nowMs)
        } catch let error as BridgeError {
            try recordFailure(error)
            throw error
        }
    }

    private func validate(_ raw: String, nowMs: Int64) throws -> Opened {
        let sessionKeys = try requireOpen()
        let decoded = try Envelope.decode(raw)
        let header = decoded.header
        guard header.sessionId == sessionId, header.version == version else {
            throw BridgeError(.invalidSession)
        }
        // 3. Exact payload size, still before any crypto.
        guard decoded.payloadJson.utf8.count <= limits.maxMessageBytes else {
            throw BridgeError(.payloadTooLarge)
        }
        // 4. Timestamp / replay checks (no state changes until the MAC verifies).
        switch replay.check(seq: header.seq, nonce: header.nonce, timestamp: header.timestamp, now: nowMs) {
        case .timestamp: throw BridgeError(.invalidTimestamp)
        case .sequence: throw BridgeError(.invalidSequence)
        case .nonce: throw BridgeError(.invalidNonce)
        case .ok: break
        }
        // 5. HMAC, constant-time.
        guard
            let macBytes = B64.decode(decoded.mac), macBytes.count == 32,
            Crypto.hmacVerify(key: sessionKeys.macW2N, data: Array(decoded.macInput.utf8), mac: macBytes)
        else {
            throw BridgeError(.invalidMac)
        }
        replay.commit(seq: header.seq, nonce: header.nonce, timestamp: header.timestamp, now: nowMs)

        // 6. Decrypt (Mode 2 only).
        var payloadJson = decoded.payloadJson
        if mode == 2 {
            payloadJson = try decrypt(sessionKeys, header: header, wirePayload: decoded.payloadJson)
        }
        failureCount = 0
        return Opened(header: header, payloadJson: payloadJson)
    }

    private func decrypt(_ sessionKeys: SessionKeys, header: EnvelopeHeader, wirePayload: String) throws -> String {
        let expectedNonce = B64.encode(sessionKeys.noncePrefix + u64be(UInt64(header.seq)))
        guard header.nonce == expectedNonce else { throw BridgeError(.decryptionFailed) }
        guard
            let data = wirePayload.data(using: .utf8),
            let parsed = try? JSONSerialization.jsonObject(with: data),
            let obj = parsed as? [String: Any],
            let ctB64 = obj["ct"] as? String,
            let tagB64 = obj["tag"] as? String,
            let ct = B64.decode(ctB64),
            let tag = B64.decode(tagB64), tag.count == 16,
            let encKey = sessionKeys.encW2N,
            let nonceBytes = B64.decode(header.nonce)
        else { throw BridgeError(.decryptionFailed) }
        guard
            let plaintext = Crypto.aesGcmOpen(
                key: encKey,
                nonce: nonceBytes,
                aad: Array(Envelope.headerAad(header).utf8),
                ciphertext: ct,
                tag: tag
            ),
            let text = String(bytes: plaintext, encoding: .utf8)
        else { throw BridgeError(.decryptionFailed) }
        return text
    }

    private func recordFailure(_ error: BridgeError) throws {
        if error.code == .rateLimited { return }
        failureCount += 1
        if failureCount >= limits.maxConsecutiveFailures {
            close()
            throw BridgeError(.sessionTerminated)
        }
    }

    private func requireOpen() throws -> SessionKeys {
        guard !isClosed, let sessionKeys = keys else { throw BridgeError(.invalidSession) }
        return sessionKeys
    }

    /// End the session and zeroize key material.
    func close() {
        guard !isClosed else { return }
        isClosed = true
        keys?.zeroize()
        keys = nil
    }
}
