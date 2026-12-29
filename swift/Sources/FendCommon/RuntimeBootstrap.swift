import Foundation

/// Where a runtime comes from. The raw value is recorded with an installed one.
public enum RuntimeSource: String {
    /// The bundle published with this fend release.
    case prebuilt = "release"
    /// Built on this machine by swift/scripts/prepare-runtime.sh.
    case fromSource = "source"
}

public enum RuntimeStatus: Equatable {
    case ready
    /// Files the VM needs don't exist.
    case missing
    /// Installed for another version of fend. `found` describes what is there.
    case outdated(found: String)
}

/// Progress of an installation.
public enum BootstrapEvent {
    case waitingForOtherInstall
    case downloading(url: URL)
    case verifying
    case extracting
    case buildingFromSource
    case installing(directory: URL)
}

public typealias BootstrapProgress = (BootstrapEvent) -> Void

public enum BootstrapError: LocalizedError {
    case devBuildNeedsSource
    case insecureURL(String)
    case invalidBundle(String)
    case buildScriptMissing
    case buildFailed(Int32)
    case installFailed(String)

    public var errorDescription: String? {
        switch self {
        case .devBuildNeedsSource:
            return "This is a development build of fend, which has no published runtime. "
                + "Run `fend setup --build-from-source`"
        case .insecureURL(let url):
            return "Refusing to download the runtime from '\(url)': not an HTTPS URL"
        case .invalidBundle(let message):
            return "Invalid runtime bundle: \(message)"
        case .buildScriptMissing:
            return "swift/scripts/prepare-runtime.sh not found. Set FEND_REPO to a checkout of "
                + "https://github.com/Lisovate/fend"
        case .buildFailed(let status):
            return "prepare-runtime.sh failed with exit code \(status)"
        case .installFailed(let message):
            return "Failed to install the runtime: \(message)"
        }
    }
}

/// The runtime to install: `current`, except in tests.
struct BootstrapSpec {
    var runtimeVersion: String
    var schemaVersion: Int
    var bundleName: String
    var bundleSHA256: String
    var bundleURL: String
    var isDevBuild: Bool

    static var current: BootstrapSpec {
        BootstrapSpec(
            runtimeVersion: RuntimeManifest.runtimeVersion,
            schemaVersion: RuntimeManifest.schemaVersion,
            bundleName: RuntimeManifest.bundleName,
            bundleSHA256: RuntimeManifest.bundleSHA256,
            bundleURL: RuntimeManifest.bundleURL,
            isDevBuild: RuntimeManifest.isDevBuild
        )
    }
}

/// `manifest.json` inside a bundle, written by scripts/build-runtime-bundle.sh.
private struct BundleManifest: Decodable {
    struct File: Decodable {
        let sha256: String
    }

    let schemaVersion: Int
    let runtimeVersion: String
    let files: [String: File]

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case runtimeVersion = "runtime_version"
        case files
    }
}

/// Installs the guest kernel, initrd and root filesystem into `~/.fend/runtime`.
///
/// This takes minutes, so the daemon never does it: the CLI installs the runtime
/// before it asks for a VM.
public enum RuntimeBootstrap {
    static let requiredFiles = ["vmlinuz", "initrd", "rootfs.img"]
    private static let manifestFile = "manifest.json"

    // Stamps describing the installed runtime.
    static let versionFile = ".version"
    static let schemaFile = ".schema"
    static let originFile = ".origin"

    static let lockFile = ".bootstrap.lock"
    static let stagingPrefix = ".staging-"

    /// The slow external steps, which tests replace.
    struct Steps {
        /// Download the bundle to a file.
        var download: (_ url: URL, _ file: URL) throws -> Void
        /// Build every required file in an empty directory.
        var build: (_ directory: URL) throws -> Void

        static var live: Steps {
            Steps(
                download: { try downloadFile(from: $0, to: $1, showProgress: true) },
                build: { try RuntimeBootstrap.buildFromSource(into: $0) }
            )
        }
    }

    /// The command that installs a runtime this binary can use.
    public static var setupCommand: String {
        RuntimeManifest.isDevBuild ? "fend setup --build-from-source" : "fend setup"
    }

    // MARK: - Status

    public static func status(of paths: FendPaths) -> RuntimeStatus {
        status(of: paths, spec: .current)
    }

    static func status(of paths: FendPaths, spec: BootstrapSpec) -> RuntimeStatus {
        let hasEveryFile = requiredFiles.allSatisfy { name in
            FileManager.default.fileExists(atPath: paths.runtimeDir.appendingPathComponent(name).path)
        }
        guard hasEveryFile else { return .missing }

        let version = stamp(versionFile, in: paths)
        let schema = stamp(schemaFile, in: paths)
        if version == spec.runtimeVersion, schema == String(spec.schemaVersion) {
            return .ready
        }
        return .outdated(found: "version \(version ?? "unknown"), schema \(schema ?? "unknown")")
    }

    public static func isRuntimeReady(_ paths: FendPaths) -> Bool {
        isRuntimeReady(paths, spec: .current)
    }

    static func isRuntimeReady(_ paths: FendPaths, spec: BootstrapSpec) -> Bool {
        status(of: paths, spec: spec) == .ready
    }

    /// Where the installed runtime came from, if that is known.
    public static func origin(of paths: FendPaths) -> RuntimeSource? {
        stamp(originFile, in: paths).flatMap { RuntimeSource(rawValue: $0) }
    }

    private static func stamp(_ name: String, in paths: FendPaths) -> String? {
        let file = paths.runtimeDir.appendingPathComponent(name)
        guard let content = try? String(contentsOf: file, encoding: .utf8) else { return nil }
        let value = content.trimmingCharacters(in: .whitespacesAndNewlines)
        return value.isEmpty ? nil : value
    }

    // MARK: - Install

    /// Install the runtime unless it is ready. Returns whether it was installed.
    ///
    /// `.prebuilt` accepts any ready runtime. `.fromSource` replaces a prebuilt
    /// one, because whoever asks for it doesn't want a downloaded runtime.
    @discardableResult
    public static func ensureRuntime(
        paths: FendPaths,
        source: RuntimeSource = .prebuilt,
        force: Bool = false,
        progress: BootstrapProgress? = nil
    ) throws -> Bool {
        try ensureRuntime(
            paths: paths, spec: .current, source: source, force: force, steps: .live, progress: progress
        )
    }

    @discardableResult
    static func ensureRuntime(
        paths: FendPaths,
        spec: BootstrapSpec,
        source: RuntimeSource = .prebuilt,
        force: Bool = false,
        steps: Steps,
        progress: BootstrapProgress? = nil
    ) throws -> Bool {
        func isInstalled() -> Bool {
            guard !force, isRuntimeReady(paths, spec: spec) else { return false }
            return source == .prebuilt || origin(of: paths) == .fromSource
        }

        if isInstalled() { return false }
        if source == .prebuilt, spec.isDevBuild {
            throw BootstrapError.devBuildNeedsSource
        }

        try paths.ensureDirectories()
        return try withInstallLock(paths, onWait: { progress?(.waitingForOtherInstall) }) { () -> Bool in
            // Another process may have installed it while we waited.
            if isInstalled() { return false }

            removeStagingDirectories(in: paths.runtimeDir)
            // Next to its destination, so files can be renamed into place.
            let staging = paths.runtimeDir.appendingPathComponent("\(stagingPrefix)\(UUID().uuidString)")
            try FileManager.default.createDirectory(
                at: staging, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700]
            )
            defer { try? FileManager.default.removeItem(at: staging) }

            switch source {
            case .prebuilt:
                try stageBundle(spec, in: staging, download: steps.download, progress: progress)
            case .fromSource:
                progress?(.buildingFromSource)
                try steps.build(staging)
            }

            progress?(.installing(directory: paths.runtimeDir))
            try install(from: staging, to: paths.runtimeDir, spec: spec, source: source)
            return true
        }
    }

    /// Run `body` while holding a shared lock on the runtime directory so a
    /// concurrent `fend setup --force` cannot swap kernel/initrd/rootfs files
    /// mid-boot. If the runtime directory does not exist yet, runs `body`
    /// directly so callers still get a clean `.missing` check without creating
    /// directories as a side effect.
    public static func withReadLock<T>(
        _ paths: FendPaths,
        _ body: () throws -> T
    ) throws -> T {
        guard FileManager.default.fileExists(atPath: paths.runtimeDir.path) else {
            return try body()
        }
        let path = paths.runtimeDir.appendingPathComponent(lockFile).path
        let fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw BootstrapError.installFailed("open \(path): \(String(cString: strerror(errno)))")
        }
        defer { Darwin.close(fd) }

        while flock(fd, LOCK_SH) != 0 {
            let code = errno
            guard code == EINTR else {
                throw BootstrapError.installFailed("lock \(path): \(String(cString: strerror(code)))")
            }
        }
        return try body()
    }

    /// Run `body` while no other process or thread installs a runtime.
    private static func withInstallLock<T>(
        _ paths: FendPaths,
        onWait: () -> Void,
        _ body: () throws -> T
    ) throws -> T {
        let path = paths.runtimeDir.appendingPathComponent(lockFile).path
        // O_CLOEXEC: a child process must not keep the lock after we exit.
        let fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw BootstrapError.installFailed("open \(path): \(String(cString: strerror(errno)))")
        }
        // Also releases the lock.
        defer { Darwin.close(fd) }

        if flock(fd, LOCK_EX | LOCK_NB) != 0 {
            if errno == EWOULDBLOCK { onWait() }
            while flock(fd, LOCK_EX) != 0 {
                let code = errno
                guard code == EINTR else {
                    throw BootstrapError.installFailed("lock \(path): \(String(cString: strerror(code)))")
                }
            }
        }
        return try body()
    }

    /// Delete what interrupted installs left behind. Requires the install lock.
    private static func removeStagingDirectories(in runtimeDir: URL) {
        let fm = FileManager.default
        let entries = (try? fm.contentsOfDirectory(at: runtimeDir, includingPropertiesForKeys: nil)) ?? []
        for entry in entries where entry.lastPathComponent.hasPrefix(stagingPrefix) {
            try? fm.removeItem(at: entry)
        }
    }

    /// Move the staged files into place. Requires the install lock.
    private static func install(
        from staging: URL,
        to runtimeDir: URL,
        spec: BootstrapSpec,
        source: RuntimeSource
    ) throws {
        let fm = FileManager.default
        for name in requiredFiles {
            let file = staging.appendingPathComponent(name)
            // Doesn't follow symlinks.
            let attributes = try? fm.attributesOfItem(atPath: file.path)
            guard attributes?[.type] as? FileAttributeType == .typeRegular else {
                throw BootstrapError.installFailed("\(name) is missing or not a regular file")
            }
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        }

        // The runtime isn't ready without its version. Removing that first and
        // writing it last means a crash in between can't leave a runtime in use
        // that mixes old and new files.
        let version = runtimeDir.appendingPathComponent(versionFile)
        if unlink(version.path) != 0, errno != ENOENT {
            throw BootstrapError.installFailed("remove \(version.path): \(String(cString: strerror(errno)))")
        }
        for name in requiredFiles {
            let destination = runtimeDir.appendingPathComponent(name).path
            guard Darwin.rename(staging.appendingPathComponent(name).path, destination) == 0 else {
                throw BootstrapError.installFailed("replace \(destination): \(String(cString: strerror(errno)))")
            }
        }
        try String(spec.schemaVersion).write(
            to: runtimeDir.appendingPathComponent(schemaFile), atomically: true, encoding: .utf8
        )
        try source.rawValue.write(
            to: runtimeDir.appendingPathComponent(originFile), atomically: true, encoding: .utf8
        )
        try spec.runtimeVersion.write(to: version, atomically: true, encoding: .utf8)
    }

    // MARK: - Prebuilt bundle

    /// Download, verify and extract the bundle. Nothing is extracted unless its
    /// checksum matches the one built into this binary.
    private static func stageBundle(
        _ spec: BootstrapSpec,
        in staging: URL,
        download: (_ url: URL, _ file: URL) throws -> Void,
        progress: BootstrapProgress?
    ) throws {
        guard let url = URL(string: spec.bundleURL), url.scheme == "https" else {
            throw BootstrapError.insecureURL(spec.bundleURL)
        }
        let bundle = staging.appendingPathComponent("bundle.tar")
        progress?(.downloading(url: url))
        try download(url, bundle)

        progress?(.verifying)
        try verifyChecksum(of: bundle, named: spec.bundleName, expected: spec.bundleSHA256)

        progress?(.extracting)
        try extract(bundle, into: staging)
        try verifyContents(of: staging, spec: spec)
    }

    private static func extract(_ bundle: URL, into directory: URL) throws {
        let log = directory.appendingPathComponent("tar.log")
        try checkEntryNames(in: runTar(["-tf", bundle.path], log: log))
        try checkEntryTypes(in: runTar(["-tvf", bundle.path], log: log))
        _ = try runTar(
            ["-xf", bundle.path, "-C", directory.path] + requiredFiles + [manifestFile], log: log
        )
    }

    /// Reject names that lead out of the extraction directory. `listing` is the
    /// output of `tar -t`.
    static func checkEntryNames(in listing: String) throws {
        for name in listing.split(separator: "\n") {
            guard !name.hasPrefix("/"), !name.split(separator: "/").contains("..") else {
                throw BootstrapError.invalidBundle("unsafe path '\(name)'")
            }
        }
    }

    /// Reject everything but files and directories: a runtime contains no links,
    /// so there is no need to work out where one leads. `listing` is the output
    /// of `tar -tv`, whose lines start with the type of the entry.
    static func checkEntryTypes(in listing: String) throws {
        for entry in listing.split(separator: "\n") {
            let isFileOrDirectory = entry.hasPrefix("-") || entry.hasPrefix("d")
            // tar can list a hard link with the type of its target.
            guard isFileOrDirectory, !entry.contains(" -> "), !entry.contains(" link to ") else {
                throw BootstrapError.invalidBundle("not a file or directory: '\(entry)'")
            }
        }
    }

    /// Run tar and return its output. It detects the compression by itself.
    private static func runTar(_ arguments: [String], log: URL) throws -> String {
        // A file, because reading two pipes one after the other can deadlock.
        try Data().write(to: log)
        let errors = try FileHandle(forWritingTo: log)
        defer { try? errors.close() }

        let output = Pipe()
        let tar = Process()
        tar.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
        tar.arguments = arguments
        tar.standardOutput = output
        tar.standardError = errors
        try tar.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        tar.waitUntilExit()

        guard tar.terminationStatus == 0 else {
            var message = (try? String(contentsOf: log, encoding: .utf8)) ?? ""
            message = message.trimmingCharacters(in: .whitespacesAndNewlines)
            // Without built-in zstd support, tar runs the zstd command.
            if message.contains("zstd") {
                message += ". Install zstd (`brew install zstd`) and try again"
            }
            throw BootstrapError.invalidBundle(message)
        }
        return String(decoding: data, as: UTF8.self)
    }

    /// Check the extracted files against the manifest that came with them.
    private static func verifyContents(of directory: URL, spec: BootstrapSpec) throws {
        let manifest: BundleManifest
        do {
            let data = try Data(contentsOf: directory.appendingPathComponent(manifestFile))
            manifest = try JSONDecoder().decode(BundleManifest.self, from: data)
        } catch {
            throw BootstrapError.invalidBundle("\(manifestFile): \(error.localizedDescription)")
        }

        guard manifest.schemaVersion == spec.schemaVersion else {
            throw BootstrapError.invalidBundle(
                "schema version is \(manifest.schemaVersion), expected \(spec.schemaVersion)"
            )
        }
        guard manifest.runtimeVersion == spec.runtimeVersion else {
            throw BootstrapError.invalidBundle(
                "runtime version is \(manifest.runtimeVersion), expected \(spec.runtimeVersion)"
            )
        }
        for name in requiredFiles {
            guard let entry = manifest.files[name] else {
                throw BootstrapError.invalidBundle("\(manifestFile) has no entry for \(name)")
            }
            try verifyChecksum(
                of: directory.appendingPathComponent(name), named: name, expected: entry.sha256
            )
        }
    }

    // MARK: - Source build

    private static func buildFromSource(into directory: URL) throws {
        let build = Process()
        build.executableURL = URL(fileURLWithPath: "/bin/bash")
        build.arguments = [try locateBuildScript().path]
        var environment = ProcessInfo.processInfo.environment
        environment["FEND_RUNTIME_DIR"] = directory.path
        build.environment = environment
        try build.run()
        build.waitUntilExit()
        guard build.terminationStatus == 0 else {
            throw BootstrapError.buildFailed(build.terminationStatus)
        }
    }

    /// Find prepare-runtime.sh in the checkout named by FEND_REPO, or else in the
    /// one this binary was built in. Never looks in the current directory: that
    /// can be an untrusted project, and the script runs outside the sandbox.
    private static func locateBuildScript() throws -> URL {
        var candidates: [URL] = []
        if let repo = ProcessInfo.processInfo.environment["FEND_REPO"], !repo.isEmpty {
            candidates.append(URL(fileURLWithPath: repo, isDirectory: true))
        } else if let executable = Bundle.main.executableURL?.resolvingSymlinksInPath() {
            // <repo>/swift/.build/<triple>/<configuration>/fend
            var directory = executable
            for _ in 0..<5 {
                directory.deleteLastPathComponent()
                candidates.append(directory)
            }
        }

        for candidate in candidates {
            let script = candidate.appendingPathComponent("swift/scripts/prepare-runtime.sh")
            if FileManager.default.fileExists(atPath: script.path) { return script }
        }
        throw BootstrapError.buildScriptMissing
    }
}
