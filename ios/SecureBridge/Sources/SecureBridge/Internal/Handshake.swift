import Foundation

/// Handshake control messages + the native-role state machine. See
/// protocol-spec/SPEC.md; the transcript MAC covers the raw bytes of
/// CONNECT + HANDSHAKE (full supportedVersions list included), and a
/// mismatch aborts with DOWNGRADE_DETECTED.
enum HandshakeMessages {
    static let supportedVersion: Int64 = 1

    struct Connect {
        let supportedVersions: [Int64]
        let clientRandom: String
        let resumptionToken: String?
    }

    static func encodeConnect(_ msg: Connect) -> String {
        let versions = msg.supportedVersions.map(String.init).joined(separator: ",")
        let resumption = msg.resumptionToken.map { ",\"resumptionToken\":\"\($0)\"" } ?? ""
        return "{\"type\":\"CONNECT\",\"protocol\":\"SB1\""
            + ",\"supportedVersions\":[\(versions)],\"clientRandom\":\"\(msg.clientRandom)\"\(resumption)}"
    }

    static func encodeHandshake(
        chosenVersion: Int64, mode: Int, serverRandom: String, sessionId: String, keyMaterial: String
    ) -> String {
        "{\"type\":\"HANDSHAKE\",\"chosenVersion\":\(chosenVersion),\"mode\":\(mode)"
            + ",\"serverRandom\":\"\(serverRandom)\",\"sessionId\":\"\(sessionId)\""
            + ",\"keyMaterial\":\"\(keyMaterial)\"}"
    }

    static func encodeFinished(_ transcriptMac: String) -> String {
        "{\"type\":\"FINISHED\",\"transcriptMac\":\"\(transcriptMac)\"}"
    }

    static func encodeReady(resumptionToken: String?) -> String {
        guard let token = resumptionToken else { return "{\"type\":\"READY\"}" }
        return "{\"type\":\"READY\",\"resumptionToken\":\"\(token)\"}"
    }

    static func peekType(_ raw: String) -> String? {
        guard
            let data = raw.data(using: .utf8),
            let parsed = try? JSONSerialization.jsonObject(with: data),
            let obj = parsed as? [String: Any]
        else { return nil }
        return obj["type"] as? String
    }

    private static func isB64(_ value: String, decodedBytes: Int? = nil) -> Bool {
        guard !value.isEmpty, let decoded = B64.decode(value) else { return false }
        if let expected = decodedBytes, decoded.count != expected { return false }
        return true
    }

    static func decodeConnect(_ raw: String) throws -> Connect {
        guard
            let data = raw.data(using: .utf8),
            let parsed = try? JSONSerialization.jsonObject(with: data),
            let obj = parsed as? [String: Any],
            obj["type"] as? String == "CONNECT"
        else { throw BridgeError(.handshakeFailed, "Malformed CONNECT message.") }
        guard
            obj["protocol"] as? String == "SB1",
            let versionsAny = obj["supportedVersions"] as? [Any],
            !versionsAny.isEmpty, versionsAny.count <= 16,
            let clientRandom = obj["clientRandom"] as? String,
            isB64(clientRandom, decodedBytes: 32)
        else { throw BridgeError(.handshakeFailed, "Malformed CONNECT message.") }
        var versions: [Int64] = []
        for value in versionsAny {
            guard let number = value as? NSNumber, let version = Int64(exactly: number), version >= 1 else {
                throw BridgeError(.handshakeFailed, "Malformed CONNECT message.")
            }
            versions.append(version)
        }
        let token = obj["resumptionToken"] as? String
        if obj["resumptionToken"] != nil, token == nil || !isB64(token ?? "") {
            throw BridgeError(.handshakeFailed, "Malformed CONNECT message.")
        }
        let msg = Connect(supportedVersions: versions, clientRandom: clientRandom, resumptionToken: token)
        guard encodeConnect(msg) == raw else {
            throw BridgeError(.handshakeFailed, "CONNECT message encoding is not canonical.")
        }
        return msg
    }

    static func decodeFinished(_ raw: String) throws -> String {
        guard
            let data = raw.data(using: .utf8),
            let parsed = try? JSONSerialization.jsonObject(with: data),
            let obj = parsed as? [String: Any],
            obj["type"] as? String == "FINISHED",
            let mac = obj["transcriptMac"] as? String,
            isB64(mac, decodedBytes: 32),
            encodeFinished(mac) == raw
        else { throw BridgeError(.handshakeFailed, "Malformed FINISHED message.") }
        return mac
    }
}

/// Native-role handshake state machine.
final class NativeHandshake {
    struct Result {
        let sessionId: String
        let version: Int64
        let mode: Int
        let keys: SessionKeys
        let finishedRaw: String
        let readyRaw: String
    }

    private enum State { case created, handshakeSent, complete, failed }

    private let mode: Int
    private let onResumptionToken: ((String) -> Void)?
    private let issueResumptionToken: (() -> String)?
    private var state: State = .created
    private var connectRaw = ""
    private var handshakeRaw = ""
    private var keys: SessionKeys?
    private var sessionId = ""

    init(
        mode: Int,
        onResumptionToken: ((String) -> Void)? = nil,
        issueResumptionToken: (() -> String)? = nil
    ) {
        self.mode = mode
        self.onResumptionToken = onResumptionToken
        self.issueResumptionToken = issueResumptionToken
    }

    func receiveConnect(_ raw: String) throws -> String {
        guard state == .created else { throw fail("CONNECT received in unexpected state.") }
        let msg = try HandshakeMessages.decodeConnect(raw)
        guard msg.supportedVersions.contains(HandshakeMessages.supportedVersion) else {
            state = .failed
            throw BridgeError(.unsupportedProtocol)
        }
        if let token = msg.resumptionToken { onResumptionToken?(token) }
        guard let clientRandom = B64.decode(msg.clientRandom) else {
            throw fail("CONNECT clientRandom is not valid base64.")
        }
        connectRaw = raw
        sessionId = Self.uuid()
        let serverRandom = Crypto.randomBytes(32)
        let keyMaterial = Crypto.randomBytes(32)
        handshakeRaw = HandshakeMessages.encodeHandshake(
            chosenVersion: HandshakeMessages.supportedVersion,
            mode: mode,
            serverRandom: B64.encode(serverRandom),
            sessionId: sessionId,
            keyMaterial: B64.encode(keyMaterial)
        )
        keys = SessionKeys.derive(
            clientRandom: clientRandom, serverRandom: serverRandom, keyMaterial: keyMaterial, mode: mode
        )
        state = .handshakeSent
        return handshakeRaw
    }

    func receiveFinished(_ raw: String) throws -> Result {
        guard state == .handshakeSent, let sessionKeys = keys else {
            throw fail("FINISHED received in unexpected state.")
        }
        let receivedMac = try HandshakeMessages.decodeFinished(raw)
        let transcript = Array(connectRaw.utf8) + Array(handshakeRaw.utf8)
        guard
            let received = B64.decode(receivedMac),
            Crypto.hmacVerify(key: sessionKeys.macW2N, data: transcript, mac: received)
        else {
            state = .failed
            throw BridgeError(.downgradeDetected)
        }
        let nativeMac = Crypto.hmacSha256(key: sessionKeys.macN2W, data: transcript)
        state = .complete
        return Result(
            sessionId: sessionId,
            version: HandshakeMessages.supportedVersion,
            mode: mode,
            keys: sessionKeys,
            finishedRaw: HandshakeMessages.encodeFinished(B64.encode(nativeMac)),
            readyRaw: HandshakeMessages.encodeReady(resumptionToken: issueResumptionToken?())
        )
    }

    private func fail(_ message: String) -> BridgeError {
        state = .failed
        return BridgeError(.handshakeFailed, message)
    }

    static func uuid() -> String {
        UUID().uuidString.lowercased()
    }
}
