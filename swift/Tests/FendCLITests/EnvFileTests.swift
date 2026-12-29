import XCTest
@testable import FendCLI

final class EnvFileTests: XCTestCase {
    private static let secret = "hunter2-s3cr3t"

    // MARK: - Parsing

    func testParseEnvFile() throws {
        let content = """
        # comment
        PLAIN=value

        export EXPORTED=yes
        DOUBLE="a # b"
        SINGLE='c d'
        URL=https://example.com/?a=b
        EMPTY=
        """
        XCTAssertEqual(try parseEnvFile(content, name: ".env"), [
            "PLAIN": "value",
            "EXPORTED": "yes",
            "DOUBLE": "a # b",
            "SINGLE": "c d",
            "URL": "https://example.com/?a=b",
            "EMPTY": "",
        ])
    }

    func testLaterFilesAndPairsOverrideEarlierValues() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let first = try write("A=1\nB=1\nC=1", to: "first.env", in: dir)
        let second = try write("B=2\nC=2", to: "second.env", in: dir)

        let env = try parseExtraEnv(pairs: ["C=3"], files: [first.path, second.path])

        XCTAssertEqual(env, ["A": "1", "B": "2", "C": "3"])
    }

    // MARK: - Symlinks

    func testEnvFileSymlinkIsRejected() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let target = try write("TOKEN=\(Self.secret)", to: "host-secret", in: dir)
        let link = dir.appendingPathComponent(".env")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)

        assertRejected(try parseExtraEnv(pairs: [], files: [link.path]), mentioning: "is a symlink")
        // The same file is fine when named directly.
        XCTAssertEqual(try parseExtraEnv(pairs: [], files: [target.path]), ["TOKEN": Self.secret])
    }

    func testDanglingEnvFileSymlinkIsRejected() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let link = dir.appendingPathComponent(".env")
        try FileManager.default.createSymbolicLink(
            at: link, withDestinationURL: dir.appendingPathComponent("missing")
        )

        assertRejected(try parseExtraEnv(pairs: [], files: [link.path]), mentioning: "is a symlink")
    }

    func testMissingEnvFileIsRejected() {
        assertRejected(try parseExtraEnv(pairs: [], files: ["/nonexistent/.env"]), mentioning: "cannot read")
    }

    // MARK: - Redaction

    func testMalformedLinesAreRejectedWithoutTheirContent() {
        let malformed = [
            Self.secret, // no KEY=
            "\(Self.secret) key=value", // space in the name
            "=\(Self.secret)", // empty name
            "1KEY=\(Self.secret)", // name starts with a digit
            "KEY=\"\(Self.secret)", // unterminated quote
        ]
        for line in malformed {
            assertRejected(try parseEnvFile("OK=1\n\(line)", name: ".env"), mentioning: ".env:2:")
        }
    }

    func testSymlinkedParentDirIsRejected() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let outside = dir.appendingPathComponent("outside")
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
        _ = try write("TOKEN=\(Self.secret)", to: ".env", in: outside)
        let linkedDir = dir.appendingPathComponent("conf")
        try FileManager.default.createSymbolicLink(at: linkedDir, withDestinationURL: outside)

        let escaped = linkedDir.appendingPathComponent(".env").path
        assertRejected(try parseExtraEnv(pairs: [], files: [escaped]), mentioning: "is a symlink")
    }

    func testMalformedPairIsRejectedWithoutItsContent() {
        for pair in [Self.secret, "=\(Self.secret)", "1BAD=\(Self.secret)", "a-b=\(Self.secret)", "ab+cd=="] {
            assertRejected(try parseExtraEnv(pairs: ["OK=1", pair], files: []), mentioning: "occurrence 2")
        }
    }

    func testRedactAuditArgsHidesCredentialFlags() {
        let args = [
            "install",
            "--//registry.npmjs.org/:_authToken=npm_secret123",
            "--token", "tok_secret",
            "--registry=https://registry.npmjs.org",
        ]
        XCTAssertEqual(redactAuditArgs(args), [
            "install",
            "--//registry.npmjs.org/:_authToken=<redacted>",
            "--token", "<redacted>",
            "--registry=https://registry.npmjs.org",
        ])
    }

    // MARK: - Helpers

    /// Expect an error that contains `text` but never the secret.
    private func assertRejected(
        _ expression: @autoclosure () throws -> [String: String],
        mentioning text: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            let message = String(describing: error)
            XCTAssertTrue(message.contains(text), message, file: file, line: line)
            XCTAssertFalse(message.contains(Self.secret), "error leaks the value", file: file, line: line)
        }
    }

    private func write(_ content: String, to name: String, in dir: URL) throws -> URL {
        let url = dir.appendingPathComponent(name)
        try content.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    private func tempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-env-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
