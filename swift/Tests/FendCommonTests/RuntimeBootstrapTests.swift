import CryptoKit
import XCTest
@testable import FendCommon

final class RuntimeBootstrapTests: XCTestCase {
    private var dir: URL!
    private var paths: FendPaths!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-bootstrap-test-\(UUID().uuidString)")
        paths = FendPaths(home: dir.appendingPathComponent("home"))
        try paths.ensureDirectories()
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: dir)
    }

    // MARK: - Status

    func testDevManifestRequiresAuthenticatedRuntime() {
        XCTAssertEqual(RuntimeManifest.schemaVersion, 2)
        XCTAssertTrue(RuntimeManifest.isDevBuild)
    }

    func testStatusRequiresFilesVersionAndSchema() throws {
        let spec = makeSpec()
        XCTAssertEqual(RuntimeBootstrap.status(of: paths, spec: spec), .missing)

        for name in RuntimeBootstrap.requiredFiles {
            try write("x", to: name)
        }
        XCTAssertEqual(
            RuntimeBootstrap.status(of: paths, spec: spec),
            .outdated(found: "version unknown, schema unknown")
        )

        // What an install from before guest authentication looks like.
        try write("1.2.3", to: ".version")
        XCTAssertEqual(
            RuntimeBootstrap.status(of: paths, spec: spec),
            .outdated(found: "version 1.2.3, schema unknown")
        )
        try write("1", to: ".schema")
        XCTAssertFalse(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))

        try write("2\n", to: ".schema")
        XCTAssertTrue(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))

        try write("1.2.2", to: ".version")
        XCTAssertFalse(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))

        try write("1.2.3", to: ".version")
        try FileManager.default.removeItem(at: runtimeFile("initrd"))
        XCTAssertEqual(RuntimeBootstrap.status(of: paths, spec: spec), .missing)
    }

    // MARK: - Prebuilt bundle

    func testInstallsBundle() throws {
        let (spec, steps) = try bundle(makeTar(bundleEntries()))

        XCTAssertTrue(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps))

        XCTAssertTrue(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))
        XCTAssertEqual(try read(".version"), "1.2.3")
        XCTAssertEqual(try read(".schema"), "2")
        XCTAssertEqual(RuntimeBootstrap.origin(of: paths), .prebuilt)
        for name in RuntimeBootstrap.requiredFiles {
            XCTAssertEqual(try read(name), "\(name) content")
            let attributes = try FileManager.default.attributesOfItem(atPath: runtimeFile(name).path)
            XCTAssertEqual(attributes[.posixPermissions] as? Int, 0o600)
        }
        XCTAssertEqual(try stagingDirectories(), [])
    }

    func testDoesNothingIfReadyUnlessForced() throws {
        let (spec, bundleSteps) = try bundle(makeTar(bundleEntries()))
        var downloads = 0
        let steps = RuntimeBootstrap.Steps(
            download: { url, file in
                downloads += 1
                try bundleSteps.download(url, file)
            },
            build: bundleSteps.build
        )

        XCTAssertTrue(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps))
        XCTAssertFalse(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps))
        XCTAssertEqual(downloads, 1)
        XCTAssertTrue(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, force: true, steps: steps))
        XCTAssertEqual(downloads, 2)

        // Same version, but from before a schema change.
        try write("1", to: ".schema")
        XCTAssertTrue(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps))
        XCTAssertEqual(downloads, 3)
        XCTAssertTrue(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))
    }

    func testRejectsBundleWithWrongChecksumBeforeExtracting() throws {
        let (validSpec, steps) = try bundle(makeTar(bundleEntries()))
        var spec = validSpec
        spec.bundleSHA256 = String(repeating: "a", count: 64)
        var didExtract = false

        XCTAssertThrowsError(try RuntimeBootstrap.ensureRuntime(
            paths: paths, spec: spec, steps: steps,
            progress: { if case .extracting = $0 { didExtract = true } }
        )) { error in
            guard case FendError.checksumMismatch = error else {
                return XCTFail("expected .checksumMismatch, got \(error)")
            }
        }
        XCTAssertFalse(didExtract)
        XCTAssertEqual(RuntimeBootstrap.status(of: paths, spec: spec), .missing)
        XCTAssertEqual(try stagingDirectories(), [])
    }

    func testRejectsFileNotMatchingBundleManifest() throws {
        var entries = try bundleEntries()
        entries[0].content = "tampered"
        let (spec, steps) = bundle(makeTar(entries))

        XCTAssertThrowsError(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps)) { error in
            guard case FendError.checksumMismatch(let message) = error else {
                return XCTFail("expected .checksumMismatch, got \(error)")
            }
            XCTAssertTrue(message.hasPrefix("vmlinuz:"), message)
        }
    }

    func testRejectsBundleForAnotherVersionOrSchema() throws {
        try assertInvalidBundle(bundleEntries(version: "9.9.9"), mentioning: "runtime version is 9.9.9")
        try assertInvalidBundle(bundleEntries(schema: 1), mentioning: "schema version is 1")
        try assertInvalidBundle(bundleEntries(schema: 3), mentioning: "schema version is 3")
    }

    func testRefusesAnythingButHTTPS() throws {
        var spec = makeSpec()
        let steps = RuntimeBootstrap.Steps(
            download: { _, _ in XCTFail("must not download") },
            build: { _ in XCTFail("must not build") }
        )
        for url in ["http://example.invalid/bundle.tar", "file:///tmp/bundle.tar", ""] {
            spec.bundleURL = url
            XCTAssertThrowsError(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps)) { error in
                guard case BootstrapError.insecureURL = error else {
                    return XCTFail("expected .insecureURL, got \(error)")
                }
            }
        }
    }

    func testDevBuildRefusesToDownload() throws {
        var spec = makeSpec()
        spec.isDevBuild = true
        let steps = RuntimeBootstrap.Steps(
            download: { _, _ in XCTFail("must not download") },
            build: { _ in XCTFail("must not build") }
        )

        XCTAssertThrowsError(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps)) { error in
            guard case BootstrapError.devBuildNeedsSource = error else {
                return XCTFail("expected .devBuildNeedsSource, got \(error)")
            }
            XCTAssertTrue(error.localizedDescription.contains("fend setup --build-from-source"))
        }
    }

    // MARK: - Unsafe archives

    func testCheckEntryNames() {
        XCTAssertNoThrow(try RuntimeBootstrap.checkEntryNames(in: "./\nvmlinuz\n./initrd\nfoo..bar\n"))
        for name in ["/etc/passwd", "../evil", "a/../../evil", "a/..", ".."] {
            XCTAssertThrowsError(try RuntimeBootstrap.checkEntryNames(in: "vmlinuz\n\(name)\n"), name)
        }
    }

    func testCheckEntryTypes() {
        let owner = "0 root   root        5 Jan  1  1970"
        XCTAssertNoThrow(try RuntimeBootstrap.checkEntryTypes(
            in: "-rw-r--r--  \(owner) vmlinuz\ndrwxr-xr-x  \(owner) dir/\n"
        ))
        let unsafe = [
            "lrwxr-xr-x  \(owner) vmlinuz -> /etc/passwd",
            "hrw-r--r--  \(owner) vmlinuz link to /etc/passwd",
            "-rw-r--r--  \(owner) vmlinuz link to /etc/passwd",
            "crw-r--r--  \(owner) device",
        ]
        for entry in unsafe {
            XCTAssertThrowsError(try RuntimeBootstrap.checkEntryTypes(in: entry), entry)
        }
    }

    func testRejectsArchiveWithUnsafePath() throws {
        for name in ["../evil", "/tmp/fend-evil"] {
            try assertInvalidBundle(
                bundleEntries() + [TarEntry(name: name, content: "x")], mentioning: "unsafe path"
            )
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: runtimeFile("evil").path))
    }

    func testRejectsArchiveWithLinks() throws {
        for type in [TarEntry.symbolicLink, TarEntry.hardLink] {
            try assertInvalidBundle(
                bundleEntries() + [TarEntry(name: "link", type: type, target: "../../outside")],
                mentioning: "not a file or directory"
            )
        }
    }

    // MARK: - Source build

    func testSourceBuildIsReady() throws {
        // As in a real development build.
        var spec = makeSpec()
        spec.runtimeVersion = "dev"
        spec.isDevBuild = true

        XCTAssertTrue(try RuntimeBootstrap.ensureRuntime(
            paths: paths, spec: spec, source: .fromSource, steps: buildSteps()
        ))

        XCTAssertTrue(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))
        XCTAssertEqual(try read(".version"), "dev")
        XCTAssertEqual(RuntimeBootstrap.origin(of: paths), .fromSource)
        // `fend <command>` asks for the default source and must accept it.
        XCTAssertFalse(try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: buildSteps()))
    }

    func testSourceBuildReplacesPrebuiltRuntime() throws {
        let (spec, steps) = try bundle(makeTar(bundleEntries()))
        try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps)

        XCTAssertTrue(try RuntimeBootstrap.ensureRuntime(
            paths: paths, spec: spec, source: .fromSource, steps: buildSteps()
        ))
        XCTAssertEqual(try read("rootfs.img"), "built")
        XCTAssertEqual(RuntimeBootstrap.origin(of: paths), .fromSource)
        XCTAssertFalse(try RuntimeBootstrap.ensureRuntime(
            paths: paths, spec: spec, source: .fromSource, steps: buildSteps()
        ))
    }

    /// The build must never see files of an outdated runtime, which it would keep.
    func testSourceBuildStartsInEmptyDirectory() throws {
        try write("pre-auth", to: "rootfs.img")
        var steps = buildSteps()
        let build = steps.build
        steps.build = { directory in
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), [])
            try build(directory)
        }

        try RuntimeBootstrap.ensureRuntime(paths: paths, spec: makeSpec(), source: .fromSource, steps: steps)
        XCTAssertEqual(try read("rootfs.img"), "built")
    }

    // MARK: - Staging and locking

    func testFailedInstallKeepsThePreviousRuntime() throws {
        let spec = makeSpec()
        try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, source: .fromSource, steps: buildSteps())

        var steps = buildSteps()
        steps.build = { directory in
            // Incomplete: the other files are missing.
            try Data("partial".utf8).write(to: directory.appendingPathComponent("vmlinuz"))
        }
        XCTAssertThrowsError(try RuntimeBootstrap.ensureRuntime(
            paths: paths, spec: spec, source: .fromSource, force: true, steps: steps
        ))

        XCTAssertTrue(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))
        XCTAssertEqual(try read("vmlinuz"), "built")
        XCTAssertEqual(try stagingDirectories(), [])
    }

    func testRemovesStagingDirectoriesOfInterruptedInstalls() throws {
        let abandoned = runtimeFile("\(RuntimeBootstrap.stagingPrefix)abandoned")
        try FileManager.default.createDirectory(at: abandoned, withIntermediateDirectories: true)

        try RuntimeBootstrap.ensureRuntime(
            paths: paths, spec: makeSpec(), source: .fromSource, steps: buildSteps()
        )
        XCTAssertEqual(try stagingDirectories(), [])
    }

    func testConcurrentCallsInstallOnce() throws {
        let paths = self.paths!
        let spec = makeSpec()
        let started = DispatchSemaphore(value: 0)
        let finishBuild = DispatchSemaphore(value: 0)
        let waiting = DispatchSemaphore(value: 0)
        let builds = Counter()
        let installs = Counter()

        var steps = buildSteps()
        let build = steps.build
        steps.build = { directory in
            builds.increment()
            started.signal()
            finishBuild.wait()
            try build(directory)
        }
        let blockingSteps = steps

        let group = DispatchGroup()
        func install(onWait: @escaping () -> Void) {
            DispatchQueue.global().async(group: group) {
                do {
                    let installed = try RuntimeBootstrap.ensureRuntime(
                        paths: paths, spec: spec, source: .fromSource, steps: blockingSteps,
                        progress: { if case .waitingForOtherInstall = $0 { onWait() } }
                    )
                    if installed { installs.increment() }
                } catch {
                    XCTFail("install failed: \(error)")
                }
            }
        }

        install(onWait: { XCTFail("the first install must not wait") })
        XCTAssertEqual(started.wait(timeout: .now() + 10), .success)
        install(onWait: { waiting.signal() })
        XCTAssertEqual(waiting.wait(timeout: .now() + 10), .success)
        // Once for each call, so that a second build would fail the test
        // instead of hanging it.
        finishBuild.signal()
        finishBuild.signal()

        XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
        XCTAssertEqual(builds.value, 1)
        XCTAssertEqual(installs.value, 1)
        XCTAssertTrue(RuntimeBootstrap.isRuntimeReady(paths, spec: spec))
    }

    // MARK: - Helpers

    private func makeSpec() -> BootstrapSpec {
        BootstrapSpec(
            runtimeVersion: "1.2.3",
            schemaVersion: 2,
            bundleName: "bundle.tar",
            bundleSHA256: String(repeating: "0", count: 64),
            bundleURL: "https://example.invalid/bundle.tar",
            isDevBuild: false
        )
    }

    /// Steps that build a runtime but fail the test if anything is downloaded.
    private func buildSteps() -> RuntimeBootstrap.Steps {
        RuntimeBootstrap.Steps(
            download: { _, _ in XCTFail("must not download") },
            build: { directory in
                for name in RuntimeBootstrap.requiredFiles {
                    try Data("built".utf8).write(to: directory.appendingPathComponent(name))
                }
            }
        )
    }

    /// A spec for `archive`, and steps that "download" it.
    private func bundle(_ archive: Data) -> (BootstrapSpec, RuntimeBootstrap.Steps) {
        var spec = makeSpec()
        spec.bundleSHA256 = sha256(archive)
        let steps = RuntimeBootstrap.Steps(
            download: { _, file in try archive.write(to: file) },
            build: { _ in XCTFail("must not build") }
        )
        return (spec, steps)
    }

    private func bundleEntries(version: String = "1.2.3", schema: Int = 2) throws -> [TarEntry] {
        let files = RuntimeBootstrap.requiredFiles.map { TarEntry(name: $0, content: "\($0) content") }
        let checksums = files.map { ($0.name, ["sha256": sha256(Data($0.content.utf8))]) }
        let manifest: [String: Any] = [
            "schema_version": schema,
            "runtime_version": version,
            "files": Dictionary(uniqueKeysWithValues: checksums),
        ]
        let json = try JSONSerialization.data(withJSONObject: manifest)
        return files + [TarEntry(name: "manifest.json", content: String(decoding: json, as: UTF8.self))]
    }

    private func assertInvalidBundle(
        _ entries: [TarEntry],
        mentioning text: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let (spec, steps) = bundle(makeTar(entries))
        XCTAssertThrowsError(
            try RuntimeBootstrap.ensureRuntime(paths: paths, spec: spec, steps: steps), file: file, line: line
        ) { error in
            guard case BootstrapError.invalidBundle(let message) = error else {
                XCTFail("expected .invalidBundle, got \(error)", file: file, line: line)
                return
            }
            XCTAssertTrue(message.contains(text), message, file: file, line: line)
        }
        XCTAssertEqual(
            RuntimeBootstrap.status(of: paths, spec: spec), .missing, file: file, line: line
        )
    }

    private func runtimeFile(_ name: String) -> URL {
        paths.runtimeDir.appendingPathComponent(name)
    }

    private func write(_ content: String, to name: String) throws {
        try Data(content.utf8).write(to: runtimeFile(name))
    }

    private func read(_ name: String) throws -> String {
        try String(contentsOf: runtimeFile(name), encoding: .utf8)
    }

    private func stagingDirectories() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: paths.runtimeDir.path)
            .filter { $0.hasPrefix(RuntimeBootstrap.stagingPrefix) }
    }

    private func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var value: Int { lock.withLock { count } }

    func increment() {
        lock.withLock { count += 1 }
    }
}

// MARK: - tar

private struct TarEntry {
    static let file = UInt8(ascii: "0")
    static let hardLink = UInt8(ascii: "1")
    static let symbolicLink = UInt8(ascii: "2")

    var name: String
    var content = ""
    var type = TarEntry.file
    /// Where a link leads.
    var target = ""
}

/// Build an uncompressed ustar archive. Written by hand because the tar command
/// won't create archives with unsafe paths.
private func makeTar(_ entries: [TarEntry]) -> Data {
    var archive = Data()
    for entry in entries {
        let content = Data(entry.content.utf8)
        var header = [UInt8](repeating: 0, count: 512)
        func put(_ text: String, at offset: Int) {
            for (index, byte) in text.utf8.enumerated() {
                header[offset + index] = byte
            }
        }
        put(entry.name, at: 0)
        put("0000644", at: 100)
        put("0000000", at: 108) // uid
        put("0000000", at: 116) // gid
        put(String(format: "%011lo", content.count), at: 124)
        put("00000000000", at: 136) // mtime
        put("        ", at: 148) // the checksum counts as spaces
        header[156] = entry.type
        put(entry.target, at: 157)
        put("ustar", at: 257)
        put("00", at: 263)
        let checksum = header.reduce(0) { $0 + Int($1) }
        put(String(format: "%06lo", checksum) + "\0 ", at: 148)

        archive.append(contentsOf: header)
        archive.append(content)
        let padding = (512 - content.count % 512) % 512
        archive.append(Data(count: padding))
    }
    archive.append(Data(count: 1024))
    return archive
}
