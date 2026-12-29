import XCTest
@testable import FendCommon

final class PathsTests: XCTestCase {

    // MARK: - Directory hierarchy

    func testDirectoryHierarchy() {
        let paths = FendPaths()
        let home = FileManager.default.homeDirectoryForCurrentUser

        XCTAssertEqual(paths.home, home.appendingPathComponent(".fend"))
        XCTAssertEqual(paths.runtimeDir, paths.home.appendingPathComponent("runtime"))
        XCTAssertEqual(paths.cacheDir, paths.home.appendingPathComponent("cache"))
        XCTAssertEqual(paths.toolsDir, paths.home.appendingPathComponent("tools"))
        XCTAssertEqual(paths.stateDir, paths.home.appendingPathComponent("state"))
        XCTAssertEqual(paths.socketPath, paths.home.appendingPathComponent("fend.sock"))
        XCTAssertEqual(paths.pidPath, paths.home.appendingPathComponent("fend.pid"))
        XCTAssertEqual(paths.daemonLockPath, paths.home.appendingPathComponent("daemon.lock"))
    }

    // MARK: - projectHash deterministic + unique

    func testProjectHashDeterministic() {
        let dir = URL(fileURLWithPath: "/tmp/test-project")
        let hash1 = FendPaths.projectHash(for: dir)
        let hash2 = FendPaths.projectHash(for: dir)
        XCTAssertEqual(hash1, hash2)
    }

    func testProjectHashUnique() {
        let dir1 = URL(fileURLWithPath: "/tmp/project-a")
        let dir2 = URL(fileURLWithPath: "/tmp/project-b")
        let hash1 = FendPaths.projectHash(for: dir1)
        let hash2 = FendPaths.projectHash(for: dir2)
        XCTAssertNotEqual(hash1, hash2)
    }

    func testProjectHashFormat() {
        let hash = FendPaths.projectHash(for: URL(fileURLWithPath: "/tmp/test"))
        // Should be a 32-character hex string (16 bytes * 2 hex chars)
        XCTAssertEqual(hash.count, 32)
        XCTAssertTrue(hash.allSatisfy { "0123456789abcdef".contains($0) })
    }

    func testProjectHashIsSharedBySymlinkedSpellings() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let project = dir.appendingPathComponent("project")
        let link = dir.appendingPathComponent("link")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: project)

        XCTAssertEqual(FendPaths.canonicalPath(for: link), FendPaths.canonicalPath(for: project))
        XCTAssertEqual(FendPaths.projectHash(for: link), FendPaths.projectHash(for: project))
    }

    // MARK: - Per-project state and cache

    func testProjectStatePaths() {
        let paths = FendPaths(home: URL(fileURLWithPath: "/tmp/fend-home"))
        XCTAssertEqual(paths.projectStateDir(hash: "abc123").path, "/tmp/fend-home/state/abc123")
        XCTAssertEqual(paths.projectPathFile(hash: "abc123").path, "/tmp/fend-home/state/abc123/project-path")
    }

    func testNpmCacheIsIsolatedPerProject() {
        let paths = FendPaths(home: URL(fileURLWithPath: "/tmp/fend-home"))
        let hashA = FendPaths.projectHash(for: URL(fileURLWithPath: "/tmp/project-a"))
        let hashB = FendPaths.projectHash(for: URL(fileURLWithPath: "/tmp/project-b"))
        let cacheA = paths.npmCacheDir(hash: hashA)
        let cacheB = paths.npmCacheDir(hash: hashB)

        XCTAssertEqual(cacheA.path, "/tmp/fend-home/cache/npm/\(hashA)")
        XCTAssertEqual(cacheB.path, "/tmp/fend-home/cache/npm/\(hashB)")
        XCTAssertNotEqual(cacheA.path, cacheB.path)
        // The directory shared with a guest must not expose the audit cache.
        XCTAssertFalse(paths.auditCacheDir.path.hasPrefix(cacheA.path))
    }

    func testEnsureDirectoriesRestrictsExistingHomeToOwner() throws {
        let home = try tempDir()
        defer { try? FileManager.default.removeItem(at: home) }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: home.path)

        try FendPaths(home: home).ensureDirectories()

        let attributes = try FileManager.default.attributesOfItem(atPath: home.path)
        XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o700)
    }

    // MARK: - Tool directories

    func testNodeDir() {
        let paths = FendPaths()
        let nodeDir = paths.nodeDir(version: "22.11.0")
        XCTAssertEqual(nodeDir, paths.toolsDir.appendingPathComponent("node-22.11.0"))
    }

    func testNodeDirForLinuxX64IncludesPlatform() {
        let paths = FendPaths()
        let nodeDir = paths.nodeDir(version: "22.11.0", platform: .linuxX64)
        XCTAssertEqual(nodeDir, paths.toolsDir.appendingPathComponent("node-22.11.0-linux-x64"))
    }

    func testBunDir() {
        let paths = FendPaths()
        let bunDir = paths.bunDir(version: "1.1.0")
        XCTAssertEqual(bunDir, paths.toolsDir.appendingPathComponent("bun-1.1.0"))
    }

    func testBunDirForLinuxX64IncludesPlatform() {
        let paths = FendPaths()
        let bunDir = paths.bunDir(version: "1.1.0", platform: .linuxX64)
        XCTAssertEqual(bunDir, paths.toolsDir.appendingPathComponent("bun-1.1.0-linux-x64"))
    }

    func testRootfsImagePath() {
        let paths = FendPaths()
        XCTAssertEqual(paths.rootfsImagePath, paths.runtimeDir.appendingPathComponent("rootfs.img"))
    }

    private func tempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-paths-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
}
