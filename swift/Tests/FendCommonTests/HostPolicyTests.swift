import XCTest
@testable import FendCommon

final class HostPolicyTests: XCTestCase {

    // MARK: - Network ceiling

    func testPolicyOverridesLooserProjectNetworkMode() throws {
        let policy = try HostPolicy.parse(toml: "[network]\nmode = \"off\"")
        let result = try FendConfig.parseWithDiagnostics(toml: "[network]\nmode = \"on\"", policy: policy)

        XCTAssertEqual(result.config.network.mode, .off)
        XCTAssertEqual(result.config.network.ceiling, .off)
        XCTAssertEqual(result.diagnostics.map(\.line), [2])
    }

    func testCommandLineCannotExceedNetworkCeiling() throws {
        let policy = try HostPolicy.parse(toml: "[network]\nmode = \"off\"")
        let config = try FendConfig.parse(toml: "", policy: policy)

        XCTAssertEqual(try config.networkMode(override: nil), .off)
        XCTAssertEqual(try config.networkMode(override: .off), .off)
        XCTAssertThrowsError(try config.networkMode(override: .on)) { error in
            guard case FendError.policyViolation = error else {
                XCTFail("expected .policyViolation, got \(error)")
                return
            }
        }
    }

    func testProjectCanTightenNetworkBelowCeiling() throws {
        let policy = try HostPolicy.parse(toml: "[network]\nmode = \"on\"")
        let config = try FendConfig.parse(toml: "[network]\nmode = \"off\"", policy: policy)

        XCTAssertEqual(config.network.mode, .off)
        XCTAssertEqual(config.network.ceiling, .on)
        // The user may still opt back in for one run; only the policy can't be exceeded.
        XCTAssertEqual(try config.networkMode(override: .on), .on)
    }

    // MARK: - Audit limits

    func testProjectCannotLoosenDefaultsWithoutPolicy() throws {
        let toml = """
        [audit]
        level = "off"
        auto_approve_in_ci = true
        block = []
        prompt = []
        """
        let result = try FendConfig.parseWithDiagnostics(toml: toml)

        XCTAssertEqual(result.config.audit.level, .strict)
        XCTAssertFalse(result.config.audit.autoApproveInCI)
        XCTAssertEqual(result.config.audit.block, ["malware", "critical"])
        XCTAssertEqual(result.config.audit.prompt, ["high"])
        XCTAssertEqual(result.diagnostics.map(\.line), [2, 3])
    }

    func testPolicyOverridesLooserProjectAuditSettings() throws {
        let policy = try HostPolicy.parse(toml: """
        [audit]
        level = "warn"
        rebuild = false
        block = ["malware"]
        """)
        let config = try FendConfig.parse(toml: """
        [audit]
        level = "off"
        rebuild = true
        block = ["high"]
        """, policy: policy)

        XCTAssertEqual(config.audit.level, .warn)
        XCTAssertFalse(config.audit.rebuild)
        XCTAssertEqual(config.audit.block, ["malware", "high"])
    }

    func testPolicyCanRelaxDefaultsAndProjectCanTightenThem() throws {
        let policy = try HostPolicy.parse(toml: """
        [audit]
        level = "off"
        auto_approve_in_ci = true
        """)

        let relaxed = try FendConfig.parse(toml: "", policy: policy)
        XCTAssertEqual(relaxed.audit.level, .off)
        XCTAssertTrue(relaxed.audit.autoApproveInCI)

        let tightened = try FendConfig.parse(
            toml: "[audit]\nlevel = \"strict\"\nauto_approve_in_ci = false", policy: policy
        )
        XCTAssertEqual(tightened.audit.level, .strict)
        XCTAssertFalse(tightened.audit.autoApproveInCI)
    }

    // MARK: - Policy files

    func testStricterOfOrgAndUserPolicyWinsInEitherOrder() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let org = try write("[network]\nmode = \"off\"\n[audit]\nlevel = \"warn\"", to: "org.toml", in: dir)
        let user = try write("[network]\nmode = \"on\"\n[audit]\nlevel = \"strict\"", to: "user.toml", in: dir)

        for files in [[org, user], [user, org]] {
            let policy = try HostPolicy.load(from: files)
            XCTAssertEqual(policy.networkMode, .off)
            XCTAssertEqual(policy.auditLevel, .strict)
        }
    }

    func testMissingPolicyFilesAreSkipped() throws {
        let policy = try HostPolicy.load(from: [URL(fileURLWithPath: "/nonexistent/policy.toml")])
        XCTAssertNil(policy.networkMode)
        XCTAssertNil(policy.auditLevel)
    }

    func testEveryPolicyProblemIsFatal() {
        let malformed = [
            "[network]\nmode = \"blocked\"",
            "[network]\nmdoe = \"off\"",
            "[network]\nmode \"off\"",
            "[netwrok]\nmode = \"off\"",
            "[network\nmode = \"off\"",
            "mode = \"off\"",
            "[audit]\nrebuild = \"sometimes\"",
            "[vm]\ncpus = 2",
        ]
        for toml in malformed {
            assertInvalidConfig(try HostPolicy.parse(toml: toml))
        }
    }

    // MARK: - Loading fails closed

    func testLoadAppliesPolicyFileToProjectFile() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = try write("[network]\nmode = \"off\"", to: "policy.toml", in: dir)
        _ = try write("[network]\nmode = \"on\"", to: ".fend.toml", in: dir)

        XCTAssertEqual(try FendConfig.load(from: dir, policyFiles: [policy]).network.mode, .off)
    }

    func testMalformedProjectFileFailsClosed() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let malformed = try write("[network]\nmode = \"blocked\"", to: ".fend.toml", in: dir)

        // The error has to name the file, so the user can fix it.
        assertInvalidConfig(try FendConfig.load(from: dir, policyFiles: []), mentioning: malformed.path)
    }

    func testUnreadableProjectFileFailsClosed() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let config = dir.appendingPathComponent(".fend.toml")

        try Data([0xFF, 0xFE, 0xFF]).write(to: config) // not UTF-8
        assertInvalidConfig(try FendConfig.load(from: dir, policyFiles: []))

        try FileManager.default.removeItem(at: config)
        try FileManager.default.createDirectory(at: config, withIntermediateDirectories: false)
        assertInvalidConfig(try FendConfig.load(from: dir, policyFiles: []))
    }

    func testMalformedPolicyFileFailsClosed() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = try write("[network]\nmdoe = \"off\"", to: "policy.toml", in: dir)

        assertInvalidConfig(try FendConfig.load(from: dir, policyFiles: [policy]), mentioning: policy.path)
    }

    // MARK: - Helpers

    private func assertInvalidConfig<T>(
        _ expression: @autoclosure () throws -> T,
        mentioning text: String = "",
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case FendError.invalidConfig(let message) = error else {
                XCTFail("expected .invalidConfig, got \(error)", file: file, line: line)
                return
            }
            XCTAssertTrue(text.isEmpty || message.contains(text), message, file: file, line: line)
        }
    }

    private func write(_ content: String, to name: String, in dir: URL) throws -> URL {
        let url = dir.appendingPathComponent(name)
        try content.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    private func tempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-policy-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
