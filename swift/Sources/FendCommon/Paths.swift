import Foundation
import CryptoKit

/// Paths used by the fend runtime.
public struct FendPaths {
    public let home: URL
    public let runtimeDir: URL
    public let cacheDir: URL
    public let toolsDir: URL
    public let socketPath: URL
    public let pidPath: URL
    public let stateDir: URL
    public let logsDir: URL
    public let auditCacheDir: URL

    public init() {
        self.init(home: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".fend"))
    }

    /// Root every fend path at `home` instead of `~/.fend`.
    public init(home: URL) {
        self.home = home
        self.runtimeDir = home.appendingPathComponent("runtime")
        self.cacheDir = home.appendingPathComponent("cache")
        self.toolsDir = home.appendingPathComponent("tools")
        self.socketPath = home.appendingPathComponent("fend.sock")
        self.pidPath = home.appendingPathComponent("fend.pid")
        self.stateDir = home.appendingPathComponent("state")
        self.logsDir = home.appendingPathComponent("logs")
        self.auditCacheDir = cacheDir.appendingPathComponent("audit")
    }

    /// Locked by the running daemon, so there is never more than one.
    public var daemonLockPath: URL { home.appendingPathComponent("daemon.lock") }

    /// Path to the daemon's log file.
    public var daemonLogPath: URL { logsDir.appendingPathComponent("daemon.log") }

    /// Path to the structured fend activity log (JSONL).
    public var auditLogPath: URL { home.appendingPathComponent("audit.jsonl") }

    /// Per-project state: the project-path sidecar plus one directory per
    /// running VM.
    public func projectStateDir(hash: String) -> URL {
        stateDir.appendingPathComponent(hash)
    }

    /// Sidecar file that stores the original project path. Used by the GC pass
    /// to decide which per-project state to reclaim.
    public func projectPathFile(hash: String) -> URL {
        projectStateDir(hash: hash).appendingPathComponent("project-path")
    }

    /// Per-project npm cache. Never shared between projects, so one project's
    /// install cannot poison the tarballs another project resolves.
    public func npmCacheDir(hash: String) -> URL {
        cacheDir.appendingPathComponent("npm").appendingPathComponent(hash)
    }

    /// Directory containing a Node.js guest Linux installation for a given version.
    public func nodeDir(version: String, platform: GuestRuntimePlatform = .current) -> URL {
        let name = platform.usesUnsuffixedToolDirectoryName
            ? "node-\(version)"
            : "node-\(version)-\(platform.rawValue)"
        return toolsDir.appendingPathComponent(name)
    }

    /// Directory containing a Bun guest Linux installation.
    public func bunDir(version: String, platform: GuestRuntimePlatform = .current) -> URL {
        let name = platform.usesUnsuffixedToolDirectoryName
            ? "bun-\(version)"
            : "bun-\(version)-\(platform.rawValue)"
        return toolsDir.appendingPathComponent(name)
    }

    /// Path to the base rootfs.img in the runtime directory.
    public var rootfsImagePath: URL {
        runtimeDir.appendingPathComponent("rootfs.img")
    }

    /// Absolute path with every symlink resolved, so two spellings of the same
    /// directory map to the same VM, state and cache. Falls back to the
    /// standardized path when the directory doesn't exist.
    public static func canonicalPath(for url: URL) -> String {
        let path = url.standardizedFileURL.path
        guard let resolved = realpath(path, nil) else { return path }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    /// Stable identifier for a project: truncated SHA-256 of its canonical path.
    public static func projectHash(for projectDir: URL) -> String {
        let digest = SHA256.hash(data: Data(canonicalPath(for: projectDir).utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    /// Ensure all directories exist. `home` is restricted to the current user
    /// because it holds the daemon socket, auth disks and the activity log.
    public func ensureDirectories() throws {
        let fm = FileManager.default
        let ownerOnly: [FileAttributeKey: Any] = [.posixPermissions: 0o700]
        try fm.createDirectory(at: home, withIntermediateDirectories: true, attributes: ownerOnly)
        // createDirectory leaves the mode of an existing directory untouched.
        try fm.setAttributes(ownerOnly, ofItemAtPath: home.path)
        for dir in [runtimeDir, cacheDir, toolsDir, stateDir, logsDir, auditCacheDir] {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
    }
}
