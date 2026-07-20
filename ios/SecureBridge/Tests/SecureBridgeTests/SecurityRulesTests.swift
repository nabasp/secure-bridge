import XCTest
@testable import SecureBridge

/// Static enforcement of quality/security rules over the SDK sources.
final class SecurityRulesTests: XCTestCase {
    private func sdkSources() throws -> [(path: String, content: String)] {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 { url.deleteLastPathComponent() }
        url.appendPathComponent("Sources/SecureBridge")
        let files = try FileManager.default.subpathsOfDirectory(atPath: url.path)
            .filter { $0.hasSuffix(".swift") }
        return try files.map { file in
            let full = url.appendingPathComponent(file)
            return (file, try String(contentsOf: full, encoding: .utf8))
        }
    }

    func testNoForceUnwrapsInSdkCode() throws {
        // try! / as! / )! / ]! — the classic force-unwrap shapes
        let patterns = ["try! ", " as! ", ")!", "]!"]
        var offenders: [String] = []
        for (path, content) in try sdkSources() {
            for (index, line) in content.components(separatedBy: "\n").enumerated() {
                let code = line.split(separator: "/").first.map(String.init) ?? line // strip trailing comments
                for pattern in patterns where code.contains(pattern) {
                    offenders.append("\(path):\(index + 1) — \(pattern)")
                }
            }
        }
        XCTAssertTrue(offenders.isEmpty, "force-unwraps are forbidden in SDK code: \(offenders)")
    }

    func testNoLegacyEvaluateJavaScriptIntoPageWorld() throws {
        // Native → web delivery must target the isolated content world only.
        for (path, content) in try sdkSources() {
            if content.contains("evaluateJavaScript(") {
                XCTAssertTrue(
                    content.contains("in: .world(name: TransportScript.contentWorldName)"),
                    "\(path): evaluateJavaScript must target the isolated content world"
                )
            }
        }
    }

    func testKeyMaterialNeverInPublicApi() throws {
        for (path, content) in try sdkSources() {
            for (index, line) in content.components(separatedBy: "\n").enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                let isPublic = trimmed.hasPrefix("public func") || trimmed.hasPrefix("public var")
                if isPublic && trimmed.contains("SessionKeys") {
                    XCTFail("\(path):\(index + 1) public API must never expose key material")
                }
            }
        }
    }
}
