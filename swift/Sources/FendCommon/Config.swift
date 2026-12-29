import Foundation

/// Parsed .fend.toml configuration.
public struct FendConfig {
    public let runtime: RuntimeConfig
    public let vm: VMConfig
    public let audit: AuditConfig
    public let network: NetworkConfig
    public let watch: WatchConfig

    public init(
        runtime: RuntimeConfig = .init(),
        vm: VMConfig = .init(),
        audit: AuditConfig = .init(),
        network: NetworkConfig = .init(),
        watch: WatchConfig = .init()
    ) {
        self.runtime = runtime
        self.vm = vm
        self.audit = audit
        self.network = network
        self.watch = watch
    }

    /// Load a project's `.fend.toml` (defaults if absent) under the host policy.
    ///
    /// The project file belongs to the repository being sandboxed, so it can
    /// only tighten what `policyFiles` allow. Throws if either is unreadable or
    /// malformed, rather than falling back to defaults.
    public static func load(
        from projectDir: URL,
        policyFiles: [URL] = HostPolicy.defaultFiles
    ) throws -> FendConfig {
        let policy = try HostPolicy.load(from: policyFiles)
        let configPath = projectDir.appendingPathComponent(".fend.toml")
        let content = try readConfigFile(configPath) ?? ""
        let result = try withConfigPath(configPath) {
            try parseWithDiagnostics(toml: content, policy: policy)
        }
        emitDiagnostics(result.diagnostics, path: configPath.path)
        return result.config
    }

    /// Network mode for one run. The user's explicit choice overrides the
    /// project's, but not the host policy.
    public func networkMode(override: NetworkMode?) throws -> NetworkMode {
        guard let override else { return network.mode }
        if override == .on, network.ceiling == .off {
            throw FendError.policyViolation("network access is turned off by the host policy")
        }
        return override
    }

    /// Parse minimal TOML config. Supports [runtime], [vm], [audit],
    /// [network], and [watch] sections.
    static func parse(toml content: String, policy: HostPolicy = HostPolicy()) throws -> FendConfig {
        try parseWithDiagnostics(toml: content, policy: policy).config
    }

    static func parseWithDiagnostics(
        toml content: String,
        policy: HostPolicy = HostPolicy()
    ) throws -> ConfigParseResult {
        let values = try ConfigValues.parse(
            toml: content,
            sections: ["runtime", "vm", "network", "watch", "audit"]
        )
        return resolve(values, policy: policy)
    }

    /// Combine a project's values with the host policy, keeping the stricter
    /// one where they disagree and reporting each value that was overruled.
    private static func resolve(_ project: ConfigValues, policy: HostPolicy) -> ConfigParseResult {
        let defaults = FendConfig()
        var diagnostics: [ConfigDiagnostic] = []

        func reportOverruled(_ key: String, requested: String, enforced: String) {
            diagnostics.append(ConfigDiagnostic(
                line: project.lines[key] ?? 0,
                message: "\(key) '\(requested)' ignored: a project can only tighten the host policy ('\(enforced)')"
            ))
        }

        let networkCeiling = policy.networkMode ?? defaults.network.ceiling
        let networkMode = NetworkMode.stricter(networkCeiling, project.networkMode ?? networkCeiling)
        if let requested = project.networkMode, requested != networkMode {
            reportOverruled("network.mode", requested: requested.rawValue, enforced: networkMode.rawValue)
        }

        let levelFloor = policy.auditLevel ?? defaults.audit.level
        let level = AuditLevel.stricter(levelFloor, project.auditLevel ?? levelFloor)
        if let requested = project.auditLevel, requested != level {
            reportOverruled("audit.level", requested: requested.rawValue, enforced: level.rawValue)
        }

        let mayRebuild = policy.auditRebuild ?? defaults.audit.rebuild
        if project.auditRebuild == true, !mayRebuild {
            reportOverruled("audit.rebuild", requested: "true", enforced: "false")
        }

        let mayAutoApprove = policy.auditAutoApproveInCI ?? defaults.audit.autoApproveInCI
        if project.auditAutoApproveInCI == true, !mayAutoApprove {
            reportOverruled("audit.auto_approve_in_ci", requested: "true", enforced: "false")
        }

        let config = FendConfig(
            runtime: RuntimeConfig(node: project.node, bun: project.bun),
            vm: VMConfig(
                cpus: project.cpus ?? defaults.vm.cpus,
                memoryMB: project.memoryMB ?? defaults.vm.memoryMB
            ),
            audit: AuditConfig(
                level: level,
                rebuild: mayRebuild && (project.auditRebuild ?? true),
                autoApproveInCI: mayAutoApprove && (project.auditAutoApproveInCI ?? true),
                block: HostPolicy.union(policy.auditBlock ?? defaults.audit.block, project.auditBlock ?? []),
                prompt: HostPolicy.union(policy.auditPrompt ?? defaults.audit.prompt, project.auditPrompt ?? []),
                fixOnInstall: project.auditFixOnInstall
                    ?? policy.auditFixOnInstall
                    ?? defaults.audit.fixOnInstall,
                includePrerelease: project.auditIncludePrerelease
                    ?? policy.auditIncludePrerelease
                    ?? defaults.audit.includePrerelease
            ),
            network: NetworkConfig(mode: networkMode, ceiling: networkCeiling),
            watch: WatchConfig(
                mode: project.watchMode ?? defaults.watch.mode,
                pollIntervalMs: project.watchPollIntervalMs ?? defaults.watch.pollIntervalMs
            )
        )
        return ConfigParseResult(config: config, diagnostics: diagnostics)
    }

    private static func emitDiagnostics(_ diagnostics: [ConfigDiagnostic], path: String) {
        for diagnostic in diagnostics {
            let line = "fend: config warning: \(path):\(diagnostic.line): \(diagnostic.message)\n"
            FileHandle.standardError.write(Data(line.utf8))
        }
    }
}

struct ConfigParseResult {
    let config: FendConfig
    let diagnostics: [ConfigDiagnostic]
}

struct ConfigDiagnostic: Equatable {
    let line: Int
    let message: String
}

public struct RuntimeConfig {
    public let node: String?
    public let bun: String?

    public init(node: String? = nil, bun: String? = nil) {
        self.node = node
        self.bun = bun
    }
}

public struct VMConfig {
    /// Memory a VM may be given.
    public static let memoryRangeMB: ClosedRange<UInt64> = 256...65536

    public let cpus: Int
    public let memoryMB: UInt64

    public init(cpus: Int = 2, memoryMB: UInt64 = 2048) {
        self.cpus = cpus
        self.memoryMB = memoryMB
    }
}

public enum NetworkMode: String, Codable {
    case on
    case off

    public static func parse(_ value: String?) -> NetworkMode? {
        guard let value else { return nil }
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "on", "allow", "allowed", "enabled", "true": return .on
        case "off", "deny", "denied", "disabled", "false", "none": return .off
        default: return nil
        }
    }

    static func stricter(_ lhs: NetworkMode, _ rhs: NetworkMode) -> NetworkMode {
        lhs == .off || rhs == .off ? .off : .on
    }
}

public struct NetworkConfig {
    public let mode: NetworkMode
    /// The most permissive mode the host policy allows for any run.
    public let ceiling: NetworkMode

    public init(mode: NetworkMode = .on, ceiling: NetworkMode = .on) {
        self.mode = mode
        self.ceiling = ceiling
    }
}

public enum WatchMode: String, Codable {
    case auto
    case native
    case polling
    case mirror

    public static func parse(_ value: String?) -> WatchMode? {
        guard let value else { return nil }
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "auto": return .auto
        case "native", "inotify", "fsnotify": return .native
        case "polling", "poll": return .polling
        case "mirror", "sync": return .mirror
        default: return nil
        }
    }
}

public struct WatchConfig {
    public let mode: WatchMode
    public let pollIntervalMs: Int

    public init(mode: WatchMode = .auto, pollIntervalMs: Int = 500) {
        self.mode = mode
        self.pollIntervalMs = pollIntervalMs
    }
}
