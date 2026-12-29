import XCTest
@testable import FendCommon

final class RuntimeResolverTests: XCTestCase {

    func testGuestRuntimePlatformArchiveNames() {
        XCTAssertEqual(
            GuestRuntimePlatform.linuxARM64.nodeArchiveName(version: "22.11.0"),
            "node-v22.11.0-linux-arm64"
        )
        XCTAssertEqual(
            GuestRuntimePlatform.linuxX64.nodeArchiveName(version: "22.11.0"),
            "node-v22.11.0-linux-x64"
        )
        XCTAssertEqual(GuestRuntimePlatform.linuxARM64.bunArchiveName(), "bun-linux-aarch64")
        XCTAssertEqual(GuestRuntimePlatform.linuxX64.bunArchiveName(), "bun-linux-x64")
    }

    func testNormalizeVersionFullSemver() {
        XCTAssertEqual(normalizeVersion("22.11.0"), "22.11.0")
    }

    func testNormalizeVersionMajorOnly() {
        XCTAssertEqual(normalizeVersion("22"), "22")
    }

    func testNormalizeVersionMajorMinor() {
        XCTAssertEqual(normalizeVersion("22.11"), "22.11")
    }

    func testNormalizeVersionWithPatch() {
        XCTAssertEqual(normalizeVersion("18.19.1"), "18.19.1")
    }

    func testNormalizeVersionStripsLeadingV() {
        XCTAssertEqual(normalizeVersion("v20.11.1"), "20.11.1")
    }

    func testResolveNodeVersionUsesExactConfigWithoutIndexLookup() throws {
        let version = try resolveNodeVersion(
            config: FendConfig(runtime: RuntimeConfig(node: "v20.11.1")),
            projectDir: FileManager.default.temporaryDirectory
        )
        XCTAssertEqual(version, "20.11.1")
    }

    func testNodeEngineRequirementReadsPackageJSON() throws {
        let dir = try tempProject(packageJSON: #"{"engines":{"node":">=20 <23"}}"#)
        defer { try? FileManager.default.removeItem(at: dir) }

        XCTAssertEqual(nodeEngineRequirement(in: dir), ">=20 <23")
    }

    func testSelectLatestNodeVersionForMajorOnly() {
        let index = nodeIndex(["v22.0.0", "v22.11.1", "v23.0.0"])
        XCTAssertEqual(selectLatestNodeVersion(matching: "22", in: index), "22.11.1")
    }

    func testSelectLatestNodeVersionForMajorMinor() {
        let index = nodeIndex(["v22.10.4", "v22.11.0", "v22.11.2", "v22.12.0"])
        XCTAssertEqual(selectLatestNodeVersion(matching: "22.11", in: index), "22.11.2")
    }

    func testSelectLatestNodeVersionForEngineRange() {
        let index = nodeIndex(["v18.20.5", "v20.11.1", "v22.14.0", "v23.0.0"])
        XCTAssertEqual(selectLatestNodeVersion(matching: ">=20 <23", in: index), "22.14.0")
    }

    func testSelectLatestNodeVersionForCaretRange() {
        let index = nodeIndex(["v20.9.0", "v20.10.0", "v20.11.1", "v21.0.0"])
        XCTAssertEqual(selectLatestNodeVersion(matching: "^20.10.0", in: index), "20.11.1")
    }

    func testSelectLatestNodeVersionForWildcardRange() {
        let index = nodeIndex(["v20.10.0", "v22.1.0", "v22.4.2", "v23.0.0"])
        XCTAssertEqual(selectLatestNodeVersion(matching: "22.x", in: index), "22.4.2")
    }

    func testSelectLatestNodeVersionCanPreferLTSForBroadEngineRange() {
        let index = [
            NodeDistVersion(version: "v22.14.0", lts: .codename("Jod")),
            NodeDistVersion(version: "v24.2.0", lts: .none),
            NodeDistVersion(version: "v25.0.0", lts: .none),
        ]

        XCTAssertEqual(
            selectLatestNodeVersion(matching: ">=20", in: index, preferLTS: true),
            "22.14.0"
        )
    }

    func testHugeVersionsInRangesDoNotOverflow() {
        let index = nodeIndex(["v20.10.0", "v22.4.2"])
        let max = Int.max
        for range in ["^\(max)", "^0.\(max)", "^0.0.\(max)", "~\(max)", "~20.\(max)", "^\(max)0"] {
            XCTAssertNil(selectLatestNodeVersion(matching: range, in: index), range)
            // Other alternatives still apply.
            XCTAssertEqual(selectLatestNodeVersion(matching: "\(range) || ^20.1.0", in: index), "20.10.0", range)
        }
    }

    // MARK: - Strict versions

    func testIsFullSemverAcceptsOnlyThreeNumericParts() {
        for version in ["22.11.0", "0.0.1", "1.3.9"] {
            XCTAssertTrue(isFullSemver(version), version)
        }
        let rejected = [
            "", "22", "22.11", "22.11.0.1", "22..0", "22.11.", "v22.11.0", "22.11.x",
            "22.11.0-rc.1", "22.11.0+build", " 22.11.0", "22.11.0\n",
            "22.11.0/../../evil", "../../evil", "٢٢.11.0",
        ]
        for version in rejected {
            XCTAssertFalse(isFullSemver(version), version)
        }
    }

    func testValidatedSemver() throws {
        XCTAssertEqual(try validatedSemver("22.11.0", runtime: "node"), "22.11.0")
        assertInvalidVersion(try validatedSemver("22.11.0/../../evil", runtime: "node"))
    }

    func testConcreteNodeVersionRejectsNonVersionsBeforeIndexLookup() {
        for requested in ["../../../evil", "22.11.0/../evil", "lts/iron", "https://example.com"] {
            assertInvalidVersion(try resolveConcreteNodeVersion(requested))
        }
    }

    func testNodeRuntimeRejectsTraversalFromProjectFiles() throws {
        let dir = try tempProject(packageJSON: "{}")
        defer { try? FileManager.default.removeItem(at: dir) }
        let paths = FendPaths(home: dir.appendingPathComponent("home"))
        try "../../evil\n".write(
            to: dir.appendingPathComponent(".node-version"), atomically: true, encoding: .utf8
        )

        assertInvalidVersion(try resolveNodeRuntime(
            config: FendConfig(), projectDir: dir, paths: paths, platform: .linuxARM64
        ))
        XCTAssertFalse(FileManager.default.fileExists(atPath: paths.toolsDir.path))
    }

    func testBunRuntimeRejectsAnythingButFullSemver() throws {
        let dir = try tempProject(packageJSON: "{}")
        defer { try? FileManager.default.removeItem(at: dir) }
        let paths = FendPaths(home: dir.appendingPathComponent("home"))

        for version in ["../../evil", "1.1", "1.1.0-canary.1"] {
            assertInvalidVersion(try resolveBunRuntime(
                config: FendConfig(runtime: RuntimeConfig(bun: version)),
                projectDir: dir,
                paths: paths,
                platform: .linuxARM64
            ))
        }
    }

    func testNodeRuntimeReusesInstalledVersion() throws {
        let dir = try tempProject(packageJSON: "{}")
        defer { try? FileManager.default.removeItem(at: dir) }
        let paths = FendPaths(home: dir.appendingPathComponent("home"))
        let bin = paths.nodeDir(version: "22.11.0", platform: .linuxARM64).appendingPathComponent("bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        try Data().write(to: bin.appendingPathComponent("node"))

        let resolved = try resolveNodeRuntime(
            config: FendConfig(runtime: RuntimeConfig(node: "v22.11.0")),
            projectDir: dir,
            paths: paths,
            platform: .linuxARM64
        )
        XCTAssertEqual(resolved.path, bin.deletingLastPathComponent().path)
    }

    private func assertInvalidVersion<T>(
        _ expression: @autoclosure () throws -> T,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case FendError.invalidVersion = error else {
                XCTFail("expected .invalidVersion, got \(error)", file: file, line: line)
                return
            }
        }
    }

    private func nodeIndex(_ versions: [String]) -> [NodeDistVersion] {
        versions.map { NodeDistVersion(version: $0) }
    }

    private func tempProject(packageJSON: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-runtime-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try packageJSON.write(to: dir.appendingPathComponent("package.json"), atomically: true, encoding: .utf8)
        return dir
    }
}
