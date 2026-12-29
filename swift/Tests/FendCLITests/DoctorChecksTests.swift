import Foundation
import XCTest
@testable import FendCLI
@testable import FendCommon

final class DoctorChecksTests: XCTestCase {
    private var dir: URL!
    private var paths: FendPaths!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-doctor-test-\(UUID().uuidString)")
        paths = FendPaths(home: dir.appendingPathComponent("home"))
        try paths.ensureDirectories()
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: dir)
    }

    // MARK: - Exit code

    func testOnlyFailedRequiredSectionsChangeExitCode() {
        func exitCode(required: Bool, _ status: CheckStatus) -> Int32 {
            DoctorChecks.exitCode(for: [
                DoctorSection(title: "Fine", required: true, status: .pass, fields: []),
                DoctorSection(title: "Tested", required: required, status: status, fields: []),
            ])
        }
        XCTAssertEqual(exitCode(required: true, .fail), 1)
        XCTAssertEqual(exitCode(required: true, .warn), 0)
        XCTAssertEqual(exitCode(required: true, .pass), 0)
        XCTAssertEqual(exitCode(required: false, .fail), 0)
    }

    // MARK: - Guest runtime

    func testRuntimeSectionFailsIfNotInstalled() {
        let section = DoctorChecks.runtimeSection(paths: paths)

        XCTAssertEqual(section.status, .fail)
        XCTAssertTrue(section.required)
        XCTAssertEqual(field("kernel", in: section)?.value, "missing")
        XCTAssertEqual(field("kernel", in: section)?.status, .fail)
        XCTAssertTrue(section.notes.contains { $0.contains(RuntimeBootstrap.setupCommand) })
    }

    func testRuntimeSectionPassesForSourceBuild() throws {
        try installRuntime(schema: RuntimeManifest.schemaVersion)
        try "source".write(to: paths.runtimeDir.appendingPathComponent(".origin"), atomically: true, encoding: .utf8)

        let section = DoctorChecks.runtimeSection(paths: paths)

        XCTAssertEqual(section.status, .pass)
        XCTAssertEqual(section.notes, [])
        XCTAssertEqual(field("version", in: section)?.value.hasSuffix("(built from source)"), true)
        XCTAssertEqual(field("rootfs", in: section)?.value, paths.rootfsImagePath.path)
    }

    /// Release builds replace an outdated runtime by themselves, others can't.
    func testRuntimeSectionReportsOutdatedSchema() throws {
        try installRuntime(schema: RuntimeManifest.schemaVersion - 1)

        XCTAssertEqual(DoctorChecks.runtimeSection(paths: paths, isDevBuild: false).status, .warn)
        let section = DoctorChecks.runtimeSection(paths: paths, isDevBuild: true)
        XCTAssertEqual(section.status, .fail)
        XCTAssertEqual(field("kernel", in: section)?.status, .pass)
        XCTAssertTrue(section.notes.contains { $0.contains(RuntimeBootstrap.setupCommand) })
    }

    // MARK: - Configuration

    func testConfigSectionPassesWithoutConfig() {
        let section = DoctorChecks.configSection(projectDir: dir, policyFiles: [])

        XCTAssertEqual(section.status, .pass)
        XCTAssertEqual(field("host policy", in: section)?.value, "none")
    }

    func testConfigSectionFailsOnInvalidConfig() throws {
        try "[network]\nmode = \"blocked\"".write(
            to: dir.appendingPathComponent(".fend.toml"), atomically: true, encoding: .utf8
        )

        let section = DoctorChecks.configSection(projectDir: dir, policyFiles: [])

        XCTAssertEqual(section.status, .fail)
        XCTAssertTrue(section.required)
        XCTAssertEqual(field("config", in: section)?.value, "invalid")
        XCTAssertFalse(section.notes.isEmpty)
    }

    // MARK: - Developer mode

    func testEnvironmentOverridesDevModeDetection() {
        let original = ProcessInfo.processInfo.environment["FEND_DEV"]
        defer {
            if let original {
                setenv("FEND_DEV", original, 1)
            } else {
                unsetenv("FEND_DEV")
            }
        }

        for value in ["1", "true", "TRUE"] {
            setenv("FEND_DEV", value, 1)
            XCTAssertEqual(DoctorChecks.detectDevMode(signingIdentity: "Developer ID"), .envOverride)
        }
        setenv("FEND_DEV", "0", 1)
        XCTAssertNotEqual(DoctorChecks.detectDevMode(signingIdentity: "Developer ID"), .envOverride)
    }

    // MARK: - Helpers

    private func installRuntime(schema: Int) throws {
        let files = [
            "vmlinuz": "x",
            "initrd": "x",
            "rootfs.img": "x",
            ".version": RuntimeManifest.runtimeVersion,
            ".schema": String(schema),
        ]
        for (name, content) in files {
            try content.write(to: paths.runtimeDir.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }
    }

    private func field(_ label: String, in section: DoctorSection) -> DoctorField? {
        section.fields.first { $0.label == label }
    }
}
