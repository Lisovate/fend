import Foundation

/// Limits set by whoever owns the host, read from outside the project.
///
/// Unset fields fall back to fend's defaults. A project can only tighten the
/// result, so this is also the only place those defaults can be relaxed.
public struct HostPolicy {
    /// The machine-wide policy, then the current user's.
    public static var defaultFiles: [URL] {
        [
            URL(fileURLWithPath: "/etc/fend/policy.toml"),
            FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent(".config/fend/policy.toml"),
        ]
    }

    var networkMode: NetworkMode?
    var auditLevel: AuditLevel?
    var auditRebuild: Bool?
    var auditAutoApproveInCI: Bool?
    var auditBlock: [String]?
    var auditPrompt: [String]?
    var auditFixOnInstall: Bool?
    var auditIncludePrerelease: Bool?

    init() {}

    /// Load and combine `files`, skipping ones that don't exist. Where both set
    /// the same limit, the stricter value applies.
    static func load(from files: [URL]) throws -> HostPolicy {
        var policy = HostPolicy()
        for file in files {
            guard let content = try readConfigFile(file) else { continue }
            let next = try withConfigPath(file) { try parse(toml: content) }
            policy = policy.combined(with: next)
        }
        return policy
    }

    /// Parse a policy file. Supports [network] and [audit]. Every problem is
    /// fatal: a typo must not quietly drop a limit.
    static func parse(toml content: String) throws -> HostPolicy {
        let values = try ConfigValues.parse(toml: content, sections: ["network", "audit"])
        var policy = HostPolicy()
        policy.networkMode = values.networkMode
        policy.auditLevel = values.auditLevel
        policy.auditRebuild = values.auditRebuild
        policy.auditAutoApproveInCI = values.auditAutoApproveInCI
        policy.auditBlock = values.auditBlock
        policy.auditPrompt = values.auditPrompt
        policy.auditFixOnInstall = values.auditFixOnInstall
        policy.auditIncludePrerelease = values.auditIncludePrerelease
        return policy
    }

    /// `base` followed by the entries of `extra` it doesn't already contain.
    static func union(_ base: [String], _ extra: [String]) -> [String] {
        base + extra.filter { !base.contains($0) }
    }

    private func combined(with other: HostPolicy) -> HostPolicy {
        func merge<T>(_ lhs: T?, _ rhs: T?, _ stricter: (T, T) -> T) -> T? {
            guard let lhs, let rhs else { return lhs ?? rhs }
            return stricter(lhs, rhs)
        }
        var result = HostPolicy()
        result.networkMode = merge(networkMode, other.networkMode) { NetworkMode.stricter($0, $1) }
        result.auditLevel = merge(auditLevel, other.auditLevel) { AuditLevel.stricter($0, $1) }
        result.auditRebuild = merge(auditRebuild, other.auditRebuild) { $0 && $1 }
        result.auditAutoApproveInCI = merge(auditAutoApproveInCI, other.auditAutoApproveInCI) { $0 && $1 }
        result.auditBlock = merge(auditBlock, other.auditBlock) { HostPolicy.union($0, $1) }
        result.auditPrompt = merge(auditPrompt, other.auditPrompt) { HostPolicy.union($0, $1) }
        // Preferences rather than limits, so the user's file wins.
        result.auditFixOnInstall = other.auditFixOnInstall ?? auditFixOnInstall
        result.auditIncludePrerelease = other.auditIncludePrerelease ?? auditIncludePrerelease
        return result
    }
}

/// Read a config file. Returns nil only if it doesn't exist: one that is present
/// but unreadable must not behave as if it were missing.
func readConfigFile(_ url: URL) throws -> String? {
    let data: Data
    do {
        data = try Data(contentsOf: url)
    } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
        return nil
    } catch {
        throw FendError.invalidConfig("cannot read \(url.path): \(error.localizedDescription)")
    }
    guard let content = String(data: data, encoding: .utf8) else {
        throw FendError.invalidConfig("\(url.path) is not valid UTF-8")
    }
    return content
}

/// Run `body`, prefixing any invalid-config error with the file it came from.
func withConfigPath<T>(_ url: URL, _ body: () throws -> T) throws -> T {
    do {
        return try body()
    } catch FendError.invalidConfig(let message) {
        throw FendError.invalidConfig("\(url.path): \(message)")
    }
}
