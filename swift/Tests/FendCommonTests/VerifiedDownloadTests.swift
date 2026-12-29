import XCTest
@testable import FendCommon

final class VerifiedDownloadTests: XCTestCase {
    private static let archive = "node-v22.11.0-linux-arm64.tar.xz"
    /// SHA-256 of "hello".
    private static let helloDigest = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    private static let otherDigest = String(repeating: "0", count: 64)

    // MARK: - expectedChecksum

    func testExpectedChecksumMatchesExactFileName() {
        let checksums = """
        \(Self.otherDigest)  evil-\(Self.archive)
        \(Self.otherDigest)  \(Self.archive).asc
        \(Self.helloDigest)  \(Self.archive)
        """
        XCTAssertEqual(expectedChecksum(for: Self.archive, in: checksums), Self.helloDigest)
    }

    func testExpectedChecksumNormalizesCase() {
        let checksums = "\(Self.helloDigest.uppercased())  \(Self.archive)\r\n"
        XCTAssertEqual(expectedChecksum(for: Self.archive, in: checksums), Self.helloDigest)
    }

    func testExpectedChecksumRejectsMissingOrMalformedEntries() {
        let rejected = [
            "",
            "\(Self.helloDigest)  something-else.tar.xz",
            "\(Self.helloDigest.dropLast())  \(Self.archive)",
            "\(Self.helloDigest)00  \(Self.archive)",
            "\(String(repeating: "g", count: 64))  \(Self.archive)",
            Self.archive,
        ]
        for checksums in rejected {
            XCTAssertNil(expectedChecksum(for: Self.archive, in: checksums), checksums)
        }
    }

    // MARK: - verifyChecksum

    func testSHA256OfFile() throws {
        try withFile("hello") { file in
            XCTAssertEqual(try sha256Hex(of: file), Self.helloDigest)
        }
    }

    func testVerifyChecksumAcceptsMatchingFile() throws {
        try withFile("hello") { file in
            XCTAssertNoThrow(try verifyChecksum(
                of: file, named: Self.archive, checksums: "\(Self.helloDigest)  \(Self.archive)"
            ))
        }
    }

    func testVerifyChecksumRejectsTamperedFile() throws {
        try withFile("hello, tampered") { file in
            assertChecksumMismatch(try verifyChecksum(
                of: file, named: Self.archive, checksums: "\(Self.helloDigest)  \(Self.archive)"
            ))
        }
    }

    func testVerifyChecksumRejectsUnlistedFile() throws {
        try withFile("hello") { file in
            assertChecksumMismatch(try verifyChecksum(of: file, named: Self.archive, checksums: ""))
        }
    }

    // MARK: - downloadFile

    /// Refused by curl's protocol allowlist, so this never uses the network.
    func testDownloadRefusesAnythingButHTTPS() throws {
        try withFile("hello") { file in
            let destination = file.deletingLastPathComponent().appendingPathComponent("downloaded")
            XCTAssertThrowsError(try downloadFile(from: file, to: destination))
            XCTAssertFalse(FileManager.default.fileExists(atPath: destination.path))
        }
    }

    // MARK: - Helpers

    private func assertChecksumMismatch(
        _ expression: @autoclosure () throws -> Void,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case FendError.checksumMismatch = error else {
                XCTFail("expected .checksumMismatch, got \(error)", file: file, line: line)
                return
            }
        }
    }

    private func withFile(_ content: String, _ body: (URL) throws -> Void) throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-download-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("file")
        try Data(content.utf8).write(to: file)
        try body(file)
    }
}
