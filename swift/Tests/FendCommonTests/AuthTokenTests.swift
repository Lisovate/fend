import XCTest
@testable import FendCommon

final class AuthTokenTests: XCTestCase {

    // MARK: - Format

    func testGeneratedTokenIs64LowercaseHexCharacters() throws {
        let token = try AuthToken.generate()
        XCTAssertEqual(token.hex.count, 64)
        XCTAssertTrue(token.hex.allSatisfy { "0123456789abcdef".contains($0) })
    }

    func testGeneratedTokensAreUnique() throws {
        let tokens = try (0..<20).map { _ in try AuthToken.generate().hex }
        XCTAssertEqual(Set(tokens).count, tokens.count)
    }

    // MARK: - Disk image

    func testDiskImageLayout() throws {
        let token = try AuthToken.generate()
        let image = token.diskImage
        let header = Data("FEND-AUTH-V1:\(token.hex)\n".utf8)

        XCTAssertEqual(AuthToken.diskImageSize, 4096)
        XCTAssertEqual(image.count, 4096)
        XCTAssertEqual(header.count, 78)
        XCTAssertEqual(Data(image.prefix(header.count)), header)
        XCTAssertTrue(image.dropFirst(header.count).allSatisfy { $0 == 0 })
    }

    func testWriteDiskImageCreatesOwnerOnlyFile() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("auth.img")
        let token = try AuthToken.generate()

        try token.writeDiskImage(to: url)

        XCTAssertEqual(try Data(contentsOf: url), token.diskImage)
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o600)
    }

    func testWriteDiskImageRefusesExistingFile() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("auth.img")
        try Data("existing".utf8).write(to: url)

        assertAuthenticationFailed(try AuthToken.generate().writeDiskImage(to: url))
        XCTAssertEqual(try Data(contentsOf: url), Data("existing".utf8))
    }

    func testWriteDiskImageRefusesSymlink() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let target = dir.appendingPathComponent("target")
        let link = dir.appendingPathComponent("auth.img")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: target)

        assertAuthenticationFailed(try AuthToken.generate().writeDiskImage(to: link))
        XCTAssertFalse(FileManager.default.fileExists(atPath: target.path))
    }

    // MARK: - Port-forward preamble

    func testPortForwardPreamble() throws {
        let token = try AuthToken.generate()
        let preamble = token.portForwardPreamble(port: 8080)

        XCTAssertEqual(preamble.count, 66)
        XCTAssertEqual(Data(preamble.prefix(64)), Data(token.hex.utf8))
        XCTAssertEqual(Array(preamble.suffix(2)), [0x1F, 0x90]) // 8080, big-endian
    }

    // MARK: - Helpers

    private func assertAuthenticationFailed(
        _ expression: @autoclosure () throws -> Void,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case FendError.authenticationFailed = error else {
                XCTFail("expected .authenticationFailed, got \(error)", file: file, line: line)
                return
            }
        }
    }

    private func tempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-auth-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
