import Foundation

/// Strict base64 helpers mirroring the reference implementation: canonical
/// alphabet, mandatory padding, non-zero trailing bits rejected.
enum B64 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
    private static let lookup: [Int8] = {
        var table = [Int8](repeating: -1, count: 128)
        for (index, char) in alphabet.enumerated() {
            table[Int(char.asciiValue ?? 0)] = Int8(index)
        }
        return table
    }()

    static func encode(_ bytes: [UInt8]) -> String {
        // Foundation's encoder emits the same canonical form
        Data(bytes).base64EncodedString()
    }

    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
    }

    /// Strict decode; nil on malformed or non-canonical input.
    static func decode(_ text: String) -> [UInt8]? {
        guard text.count % 4 == 0 else { return nil }
        var padding = 0
        if text.hasSuffix("==") { padding = 2 } else if text.hasSuffix("=") { padding = 1 }
        let chars = Array(text.utf8)
        let charCount = chars.count - padding
        let outLen = chars.count / 4 * 3 - padding
        var out = [UInt8]()
        out.reserveCapacity(outLen)
        var buffer = 0
        var bits = 0
        for index in 0..<charCount {
            let code = Int(chars[index])
            guard code < 128, lookup[code] >= 0 else { return nil }
            buffer = buffer << 6 | Int(lookup[code])
            bits += 6
            if bits >= 8 {
                bits -= 8
                guard out.count < outLen else { return nil }
                out.append(UInt8(truncatingIfNeeded: buffer >> bits))
            }
        }
        if bits > 0 && buffer & ((1 << bits) - 1) != 0 { return nil }
        return out.count == outLen ? out : nil
    }
}

func u64be(_ value: UInt64) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 8)
    for i in 0..<8 {
        out[7 - i] = UInt8(truncatingIfNeeded: value >> (8 * UInt64(i)))
    }
    return out
}
