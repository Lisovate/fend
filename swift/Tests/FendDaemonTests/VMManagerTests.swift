import XCTest
@testable import FendDaemon
import FendCommon

final class VMManagerTests: XCTestCase {

    func testInitStoresPathsCorrectly() {
        let paths = FendPaths()
        let manager = VMManager(paths: paths)
        // Manager should be created without errors
        XCTAssertNotNil(manager)
    }

    func testStopAllOnEmptyManagerIsSafe() {
        let paths = FendPaths()
        let manager = VMManager(paths: paths)
        // Should not crash or throw
        manager.stopAll()
    }

    func testReapIdleOnEmptyManagerIsSafe() {
        let paths = FendPaths()
        let manager = VMManager(paths: paths)
        // Should not crash or throw
        manager.reapIdle(pauseAfter: 60, stopAfter: 360)
    }

    func testStatusOnEmptyManagerReturnsEmpty() {
        let paths = FendPaths()
        let manager = VMManager(paths: paths)
        let status = manager.status()
        XCTAssertTrue(status.isEmpty)
    }

    func testStopVMOnEmptyManagerReturnsFalse() {
        let paths = FendPaths()
        let manager = VMManager(paths: paths)
        let result = manager.stopVM(forProjectDir: "/nonexistent")
        XCTAssertFalse(result)
    }

    // MARK: - VMKey

    func testVMKeySeparatesNetworkModeAndIsolation() {
        let dir = URL(fileURLWithPath: "/tmp/fend-key-test")
        let keys: Set<VMKey> = [
            VMKey(projectDir: dir, networkMode: .on, isolated: false),
            VMKey(projectDir: dir, networkMode: .off, isolated: false),
            VMKey(projectDir: dir, networkMode: .on, isolated: true),
            VMKey(projectDir: dir, networkMode: .off, isolated: true),
            VMKey(projectDir: dir, networkMode: .on, isolated: false), // duplicate
        ]
        XCTAssertEqual(keys.count, 4)
    }

    func testVMKeyIsSharedBySymlinkedSpellings() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let project = dir.appendingPathComponent("project")
        let link = dir.appendingPathComponent("link")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: project)

        XCTAssertEqual(
            VMKey(projectDir: project, networkMode: .off, isolated: false),
            VMKey(projectDir: link, networkMode: .off, isolated: false)
        )
    }

    // MARK: - VM selection and activeCommands
    //
    // These hold a boot open instead of completing it, because a real boot needs
    // the runtime artifacts and the virtualization entitlement. Each uses at most
    // two VMs: a held boot occupies one of Swift's cooperative threads.

    func testCommandsWithSameKeyShareOneVM() throws {
        let boot = try HeldBoot()
        defer { boot.finish() }

        boot.acquire(networkMode: .on, isolated: false)
        XCTAssertTrue(waitUntil { boot.manager.status().count == 1 })
        XCTAssertEqual(activeCommands(in: boot.manager), [1])

        boot.acquire(networkMode: .on, isolated: false)
        XCTAssertTrue(waitUntil { self.activeCommands(in: boot.manager) == [2] })
        XCTAssertEqual(boot.manager.status().count, 1)
    }

    func testNetworkModesGetSeparateVMs() throws {
        let boot = try HeldBoot()
        defer { boot.finish() }

        boot.acquire(networkMode: .on, isolated: false)
        boot.acquire(networkMode: .off, isolated: false)

        XCTAssertTrue(waitUntil { boot.manager.status().count == 2 })
        XCTAssertEqual(Set(boot.manager.status().map(\.networkMode)), [.on, .off])
        XCTAssertEqual(activeCommands(in: boot.manager), [1, 1])
    }

    func testIsolatedCommandDoesNotJoinSharedVM() throws {
        let boot = try HeldBoot()
        defer { boot.finish() }

        boot.acquire(networkMode: .on, isolated: false)
        boot.acquire(networkMode: .on, isolated: true)

        XCTAssertTrue(waitUntil { boot.manager.status().count == 2 })
        XCTAssertEqual(Set(boot.manager.status().map(\.isolated)), [true, false])
    }

    func testIsolatedCommandsNeverShareAVM() throws {
        let boot = try HeldBoot()
        defer { boot.finish() }

        boot.acquire(networkMode: .on, isolated: true)
        boot.acquire(networkMode: .on, isolated: true)

        XCTAssertTrue(waitUntil { boot.manager.status().count == 2 })
        XCTAssertEqual(boot.manager.status().map(\.isolated), [true, true])
    }

    func testReapIdleSparesVMWithActiveCommand() throws {
        let boot = try HeldBoot()
        defer { boot.finish() }
        boot.acquire(networkMode: .on, isolated: false)
        XCTAssertTrue(waitUntil { boot.manager.status().count == 1 })

        // Negative limits make every idle VM overdue.
        boot.manager.reapIdle(pauseAfter: -1, stopAfter: -1)

        XCTAssertEqual(boot.manager.status().map(\.state), ["booting"])
    }

    func testFailedBootIsReportedToEveryCommandAndDropped() throws {
        let boot = try HeldBoot()
        boot.acquire(networkMode: .on, isolated: false)
        boot.acquire(networkMode: .on, isolated: false)
        XCTAssertTrue(waitUntil { self.activeCommands(in: boot.manager) == [2] })

        boot.finish()

        XCTAssertEqual(boot.failures, 2)
        XCTAssertTrue(boot.manager.status().isEmpty)
    }

    // MARK: - Guest runtime

    func testBootFailsWithInstructionsUnlessRuntimeIsReady() async throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let paths = FendPaths(home: dir)
        try paths.ensureDirectories()
        try await assertBootAsksForSetup(paths: paths, projectDir: dir, mentioning: "not installed")

        // The runtime from before guest authentication.
        try installRuntime(schema: 1, in: paths)
        try await assertBootAsksForSetup(paths: paths, projectDir: dir, mentioning: "schema 1")
    }

    private func assertBootAsksForSetup(
        paths: FendPaths,
        projectDir: URL,
        mentioning text: String,
        line: UInt = #line
    ) async throws {
        let key = VMKey(projectDir: projectDir, networkMode: .off, isolated: false)
        let vm = try VMInstance(key: key, config: FendConfig(), paths: paths)
        do {
            try await vm.start()
            XCTFail("expected the boot to fail", line: line)
        } catch FendError.missingRuntime(let message) {
            XCTAssertTrue(message.contains(text), message, line: line)
            XCTAssertTrue(message.contains("fend setup"), message, line: line)
        }
        XCTAssertFalse(vm.isUsable, line: line)
    }

    // MARK: - VMLease

    func testLeaseReleasesExactlyOnce() throws {
        let dir = try tempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = VMKey(projectDir: dir, networkMode: .off, isolated: false)
        let vm = try VMInstance(key: key, config: FendConfig(), paths: FendPaths(home: dir))
        var releases = 0

        var lease: VMLease? = VMLease(vm: vm) { releases += 1 }
        lease?.release()
        lease?.release()
        XCTAssertEqual(releases, 1)
        lease = nil // must not release again from deinit
        XCTAssertEqual(releases, 1)

        lease = VMLease(vm: vm) { releases += 1 }
        XCTAssertNotNil(lease)
        lease = nil // dropping an unreleased lease releases it
        XCTAssertEqual(releases, 2)
    }

    // MARK: - npm cache

    func testIsolatedVMsUseADisposableCache() throws {
        let home = try tempDir()
        defer { try? FileManager.default.removeItem(at: home) }
        let paths = FendPaths(home: home)
        let project = URL(fileURLWithPath: "/tmp/fend-cache-test")
        let sharedCache = paths.npmCacheDir(hash: FendPaths.projectHash(for: project))
        func cache(isolated: Bool, disks: BootDirectory) -> URL {
            let key = VMKey(projectDir: project, networkMode: .on, isolated: isolated)
            return VMInstance.npmCacheDirectory(for: key, disks: disks, paths: paths)
        }

        let first = try BootDirectory.create(in: home)
        let second = try BootDirectory.create(in: home)
        XCTAssertEqual(cache(isolated: false, disks: first).path, sharedCache.path)
        XCTAssertEqual(cache(isolated: false, disks: second).path, sharedCache.path)

        let isolatedCache = cache(isolated: true, disks: first)
        XCTAssertNotEqual(isolatedCache.path, sharedCache.path)
        XCTAssertNotEqual(isolatedCache.path, cache(isolated: true, disks: second).path)

        try FileManager.default.createDirectory(at: isolatedCache, withIntermediateDirectories: true)
        first.remove()
        XCTAssertFalse(FileManager.default.fileExists(atPath: isolatedCache.path))
    }

    // MARK: - GC

    func testGCRemovesOnlyTheDeletedProjectsStateAndCache() throws {
        let home = try tempDir()
        defer { try? FileManager.default.removeItem(at: home) }
        let fm = FileManager.default
        let paths = FendPaths(home: home)
        let projects = [("gone", "/nonexistent/project"), ("kept", home.path)]
        for (hash, path) in projects {
            try fm.createDirectory(at: paths.projectStateDir(hash: hash), withIntermediateDirectories: true)
            try fm.createDirectory(at: paths.npmCacheDir(hash: hash), withIntermediateDirectories: true)
            try path.write(to: paths.projectPathFile(hash: hash), atomically: true, encoding: .utf8)
        }

        VMManager(paths: paths).gcProjectState()

        XCTAssertFalse(fm.fileExists(atPath: paths.projectStateDir(hash: "gone").path))
        XCTAssertFalse(fm.fileExists(atPath: paths.npmCacheDir(hash: "gone").path))
        XCTAssertTrue(fm.fileExists(atPath: paths.projectStateDir(hash: "kept").path))
        XCTAssertTrue(fm.fileExists(atPath: paths.npmCacheDir(hash: "kept").path))
    }

    // MARK: - Helpers

    /// Reads VMManager's private reference counts, which have no accessor. Only
    /// call it once every VM the test expects has been created.
    private func activeCommands(in manager: VMManager) -> [Int] {
        guard let entries = Mirror(reflecting: manager).descendant("entries") else { return [] }
        return Mirror(reflecting: entries).children.compactMap { entry in
            Mirror(reflecting: entry.value).descendant("activeCommands") as? Int
        }
    }
}

/// A VMManager whose VM boots block until `finish()` and then fail.
///
/// A boot runs `node --version` to pick a Node.js version, so a fake `node` on
/// PATH that waits for a file holds it, before anything is downloaded or started.
private final class HeldBoot {
    let manager: VMManager

    private let dir: URL
    private let originalPath: String
    private let failureCount = FailureCount()
    private var acquisitions: [XCTestExpectation] = []
    private var isFinished = false

    private var project: URL { dir.appendingPathComponent("project") }
    private var gate: URL { dir.appendingPathComponent("gate") }

    /// Commands whose VM failed to boot.
    var failures: Int { failureCount.value }

    init() throws {
        let fm = FileManager.default
        dir = try tempDir()
        originalPath = ProcessInfo.processInfo.environment["PATH"] ?? "/usr/bin:/bin"
        let paths = FendPaths(home: dir.appendingPathComponent("home"))
        manager = VMManager(paths: paths)

        try paths.ensureDirectories()
        try installRuntime(schema: RuntimeManifest.schemaVersion, in: paths)
        try fm.createDirectory(at: project, withIntermediateDirectories: true)

        let bin = dir.appendingPathComponent("bin")
        try fm.createDirectory(at: bin, withIntermediateDirectories: true)
        let node = bin.appendingPathComponent("node")
        // Gives up after about 30 seconds, so a crashed test leaves nothing behind.
        try """
        #!/bin/sh
        i=0
        while [ ! -e '\(gate.path)' ] && [ $i -lt 600 ]; do
          /bin/sleep 0.05
          i=$((i + 1))
        done
        exit 1
        """.write(to: node, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: node.path)
        setenv("PATH", "\(bin.path):/usr/bin:/bin", 1)
    }

    /// Request a VM in the background.
    func acquire(networkMode: NetworkMode, isolated: Bool) {
        let done = XCTestExpectation(description: "acquire returned")
        acquisitions.append(done)
        let key = VMKey(projectDir: project, networkMode: networkMode, isolated: isolated)
        let manager = self.manager
        let failureCount = self.failureCount
        Task {
            do {
                _ = try await manager.acquire(key, config: FendConfig())
            } catch {
                failureCount.increment()
            }
            done.fulfill()
        }
    }

    /// Let the boots fail and wait until every `acquire` has returned.
    func finish() {
        guard !isFinished else { return }
        isFinished = true
        try? Data().write(to: gate)
        XCTAssertEqual(XCTWaiter().wait(for: acquisitions, timeout: 20), .completed)
        setenv("PATH", originalPath, 1)
        try? FileManager.default.removeItem(at: dir)
    }
}

private final class FailureCount: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var value: Int {
        lock.lock()
        defer { lock.unlock() }
        return count
    }

    func increment() {
        lock.lock()
        defer { lock.unlock() }
        count += 1
    }
}

private func waitUntil(timeout: TimeInterval = 10, _ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while !condition() {
        guard Date() < deadline else { return false }
        Thread.sleep(forTimeInterval: 0.01)
    }
    return true
}

/// Create a runtime that passes for an installed one but can't boot.
private func installRuntime(schema: Int, in paths: FendPaths) throws {
    for name in ["vmlinuz", "initrd", "rootfs.img"] {
        try Data().write(to: paths.runtimeDir.appendingPathComponent(name))
    }
    try Data(RuntimeManifest.runtimeVersion.utf8).write(to: paths.runtimeDir.appendingPathComponent(".version"))
    try Data(String(schema).utf8).write(to: paths.runtimeDir.appendingPathComponent(".schema"))
}

private func tempDir() throws -> URL {
    let dir = FileManager.default.temporaryDirectory
        .appendingPathComponent("fend-daemon-test-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
}
