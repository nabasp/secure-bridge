import CryptoKit
import Foundation

/// CryptoKit-backed primitives: HMAC<SHA256>, AES.GCM, HKDF-SHA256.
enum Crypto {
    static func randomBytes(_ length: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: length)
        let status = SecRandomCopyBytes(kSecRandomDefault, length, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return bytes
    }

    static func hmacSha256(key: [UInt8], data: [UInt8]) -> [UInt8] {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(data), using: SymmetricKey(data: Data(key)))
        return Array(mac)
    }

    /// Constant-time comparison via CryptoKit's MessageAuthenticationCode validation.
    static func hmacVerify(key: [UInt8], data: [UInt8], mac: [UInt8]) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(Data(mac), authenticating: Data(data), using: SymmetricKey(data: Data(key)))
    }

    static func hkdfExtract(salt: [UInt8], ikm: [UInt8]) -> [UInt8] {
        hmacSha256(key: salt, data: ikm)
    }

    static func hkdfExpand(prk: [UInt8], info: [UInt8], length: Int) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(length)
        var previous = [UInt8]()
        var counter: UInt8 = 1
        while out.count < length {
            var block = previous
            block.append(contentsOf: info)
            block.append(counter)
            previous = hmacSha256(key: prk, data: block)
            out.append(contentsOf: previous.prefix(length - out.count))
            counter += 1
        }
        return out
    }

    struct Aead {
        let ciphertext: [UInt8]
        let tag: [UInt8]
    }

    static func aesGcmSeal(key: [UInt8], nonce: [UInt8], aad: [UInt8], plaintext: [UInt8]) throws -> Aead {
        let sealed = try AES.GCM.seal(
            Data(plaintext),
            using: SymmetricKey(data: Data(key)),
            nonce: AES.GCM.Nonce(data: Data(nonce)),
            authenticating: Data(aad)
        )
        return Aead(ciphertext: Array(sealed.ciphertext), tag: Array(sealed.tag))
    }

    /// Returns nil on authentication failure — no detail beyond that.
    static func aesGcmOpen(key: [UInt8], nonce: [UInt8], aad: [UInt8], ciphertext: [UInt8], tag: [UInt8]) -> [UInt8]? {
        guard
            let box = try? AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: Data(nonce)),
                ciphertext: Data(ciphertext),
                tag: Data(tag)
            ),
            let plaintext = try? AES.GCM.open(box, using: SymmetricKey(data: Data(key)), authenticating: Data(aad))
        else { return nil }
        return Array(plaintext)
    }
}

/// Directional session keys. Never exposed through any public API.
final class SessionKeys {
    let mode: Int
    private(set) var macW2N: [UInt8]
    private(set) var macN2W: [UInt8]
    private(set) var encW2N: [UInt8]?
    private(set) var encN2W: [UInt8]?
    let noncePrefix: [UInt8]

    private init(mode: Int, macW2N: [UInt8], macN2W: [UInt8], encW2N: [UInt8]?, encN2W: [UInt8]?, noncePrefix: [UInt8]) {
        self.mode = mode
        self.macW2N = macW2N
        self.macN2W = macN2W
        self.encW2N = encW2N
        self.encN2W = encN2W
        self.noncePrefix = noncePrefix
    }

    static func derive(clientRandom: [UInt8], serverRandom: [UInt8], keyMaterial: [UInt8], mode: Int) -> SessionKeys {
        var master = Crypto.hkdfExtract(salt: clientRandom + serverRandom, ikm: keyMaterial)
        func expand(_ label: String, _ length: Int) -> [UInt8] {
            Crypto.hkdfExpand(prk: master, info: Array(label.utf8), length: length)
        }
        let keys = SessionKeys(
            mode: mode,
            macW2N: expand("sb1 mac web->native", 32),
            macN2W: expand("sb1 mac native->web", 32),
            encW2N: mode == 2 ? expand("sb1 enc web->native", 32) : nil,
            encN2W: mode == 2 ? expand("sb1 enc native->web", 32) : nil,
            noncePrefix: expand("sb1 nonce prefix", 4)
        )
        for i in master.indices { master[i] = 0 }
        return keys
    }

    /// Best-effort zeroization on session end (no force-unwraps in SDK code).
    func zeroize() {
        macW2N.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
        macN2W.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
        encW2N?.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
        encN2W?.withUnsafeMutableBufferPointer { $0.update(repeating: 0) }
    }
}
