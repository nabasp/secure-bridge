import Foundation

/// Canonical envelope serialization — mirrors the reference implementation
/// byte for byte (see protocol-spec/SPEC.md and the shared test vectors).
/// Built by hand in fixed key order; on receive the header is re-built from
/// parsed fields and byte-compared against the received text, rejecting any
/// non-canonical encoding. Payload bytes are spliced verbatim (opaque).
struct EnvelopeHeader: Equatable {
    let version: Int64
    let sessionId: String
    let messageId: String
    let seq: Int64
    let timestamp: Int64
    let nonce: String
}

struct DecodedEnvelope {
    let header: EnvelopeHeader
    let mac: String
    let payloadJson: String
    let macInput: String
}

enum Envelope {
    private static let payloadSep = "\",\"payload\":"

    private static func isCanonicalId(_ value: String) -> Bool {
        guard (1...64).contains(value.count) else { return false }
        return value.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
    }

    private static func isBase64Field(_ value: String, maxLen: Int) -> Bool {
        guard value.count <= maxLen else { return false }
        var padding = 0
        for char in value {
            if char == "=" {
                padding += 1
                if padding > 2 { return false }
                continue
            }
            if padding > 0 { return false } // '=' only at the end
            guard char.isASCII, char.isLetter || char.isNumber || char == "+" || char == "/" else {
                return false
            }
        }
        return true
    }

    private static func headerPrefix(_ h: EnvelopeHeader) -> String {
        "{\"protocol\":\"SB1\",\"version\":\(h.version)"
            + ",\"sessionId\":\"\(h.sessionId)\",\"messageId\":\"\(h.messageId)\""
            + ",\"seq\":\(h.seq),\"timestamp\":\(h.timestamp)"
            + ",\"nonce\":\"\(h.nonce)\",\"mac\":\""
    }

    /// AAD for Mode 2: header fields as a standalone canonical JSON object.
    static func headerAad(_ h: EnvelopeHeader) -> String {
        "{\"protocol\":\"SB1\",\"version\":\(h.version)"
            + ",\"sessionId\":\"\(h.sessionId)\",\"messageId\":\"\(h.messageId)\""
            + ",\"seq\":\(h.seq),\"timestamp\":\(h.timestamp)"
            + ",\"nonce\":\"\(h.nonce)\"}"
    }

    private static func assertHeader(_ h: EnvelopeHeader) throws {
        guard h.version >= 0, h.seq >= 0, h.timestamp >= 0,
              isCanonicalId(h.sessionId), isCanonicalId(h.messageId),
              isBase64Field(h.nonce, maxLen: 24)
        else {
            throw BridgeError(.serializationFailed, "Envelope header fields are not canonical.")
        }
    }

    static func encodeMacInput(_ header: EnvelopeHeader, payloadJson: String) throws -> String {
        try assertHeader(header)
        return headerPrefix(header) + payloadSep + payloadJson + "}"
    }

    static func encode(_ header: EnvelopeHeader, mac: String, payloadJson: String) throws -> String {
        try assertHeader(header)
        guard isBase64Field(mac, maxLen: 44) else {
            throw BridgeError(.serializationFailed, "MAC field is not canonical base64.")
        }
        return headerPrefix(header) + mac + payloadSep + payloadJson + "}"
    }

    static func decode(_ raw: String) throws -> DecodedEnvelope {
        guard
            let data = raw.data(using: .utf8),
            let parsed = try? JSONSerialization.jsonObject(with: data),
            let obj = parsed as? [String: Any]
        else {
            throw BridgeError(.serializationFailed, "Envelope is not valid JSON.")
        }
        guard
            obj["protocol"] as? String == "SB1",
            obj["payload"] != nil,
            let version = int64Field(obj["version"]),
            let sessionId = obj["sessionId"] as? String,
            let messageId = obj["messageId"] as? String,
            let seq = int64Field(obj["seq"]),
            let timestamp = int64Field(obj["timestamp"]),
            let nonce = obj["nonce"] as? String,
            let mac = obj["mac"] as? String,
            version >= 0, seq >= 0, timestamp >= 0,
            isCanonicalId(sessionId), isCanonicalId(messageId),
            isBase64Field(nonce, maxLen: 24), isBase64Field(mac, maxLen: 44)
        else {
            throw BridgeError(.serializationFailed, "Envelope fields are missing or malformed.")
        }
        let header = EnvelopeHeader(
            version: version, sessionId: sessionId, messageId: messageId,
            seq: seq, timestamp: timestamp, nonce: nonce
        )
        let prefix = headerPrefix(header)
        guard raw.hasPrefix(prefix), raw.hasSuffix("}") else {
            throw BridgeError(.serializationFailed, "Envelope encoding is not canonical.")
        }
        let afterPrefix = raw.index(raw.startIndex, offsetBy: prefix.count)
        let rest = String(raw[afterPrefix...])
        guard rest.hasPrefix(mac + payloadSep) else {
            throw BridgeError(.serializationFailed, "Envelope encoding is not canonical.")
        }
        let payloadStart = rest.index(rest.startIndex, offsetBy: mac.count + payloadSep.count)
        let payloadJson = String(rest[payloadStart..<rest.index(before: rest.endIndex)])
        return DecodedEnvelope(
            header: header,
            mac: mac,
            payloadJson: payloadJson,
            macInput: prefix + payloadSep + payloadJson + "}"
        )
    }

    /// Accept only integral JSON numbers (NSNumber that is not a double, or a
    /// double with no fractional part would be non-canonical anyway — the
    /// prefix byte-compare rejects exponent/decimal source forms).
    private static func int64Field(_ value: Any?) -> Int64? {
        guard let number = value as? NSNumber else { return nil }
        return Int64(exactly: number)
    }
}
