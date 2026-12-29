import ArgumentParser
import Foundation
import FendCommon

struct Run: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "run",
        abstract: "Run a command in the sandbox (default subcommand)",
        discussion: "When invoked as `fend npm install`, ArgumentParser routes to this subcommand."
    )

    @Option(name: .shortAndLong, parsing: .singleValue,
            help: "Additional env var to inject (KEY=VALUE). Repeatable.")
    var env: [String] = []

    @Option(name: .long, parsing: .singleValue,
            help: "Load env vars from a .env-style file. Repeatable; later files win on conflict.")
    var envFile: [String] = []

    @Option(name: .shortAndLong, parsing: .singleValue,
            help: "Forward a port from the sandbox to localhost while the command runs. Repeatable.")
    var port: [UInt16] = []

    @Flag(name: .long,
          help: "Use a fresh VM that no other command shares. Recommended when passing secrets.")
    var isolated: Bool = false

    @Option(name: .long,
            help: "Network policy for this command: on or off. Overrides [network].mode.")
    var network: String?

    @Option(name: .long,
            help: "File watching policy: auto, native, or polling. Overrides [watch].mode.")
    var watch: String?

    @Argument(parsing: .captureForPassthrough, help: "Command and arguments to run in the sandbox")
    var command: [String] = []

    func run() async throws {
        guard !command.isEmpty else {
            throw ValidationError("No command specified. Usage: fend <command> [args...]")
        }
        guard !port.contains(0) else {
            throw ValidationError("--port must be between 1 and 65535")
        }
        try await Run.execute(
            command: command,
            extraEnv: try parseExtraEnv(pairs: env, files: envFile),
            claudeMode: false,
            isolated: isolated,
            ports: port,
            networkOverride: try parseNetworkOverride(network),
            watchOverride: try parseWatchOverride(watch)
        )
    }

    /// Execute a command in the sandbox. Shared by `fend <cmd>` and `fend claude <cmd>`.
    /// Returns if the command succeeds; otherwise throws its exit code.
    static func execute(
        command: [String],
        extraEnv: [String: String],
        claudeMode: Bool,
        isolated: Bool,
        ports: [UInt16] = [],
        networkOverride: NetworkMode? = nil,
        watchOverride: WatchMode? = nil
    ) async throws {
        // Bail out early on obvious argparse mistakes (e.g. `fend --update-db`
        // where the user meant `fend audit --update-db`). Without this we'd
        // boot a VM just to have fendd fail with ENOENT on `--update-db`.
        if let first = command.first, first.hasPrefix("-"), first != "-" {
            TerminalUI.error("'\(first)' looks like a flag, not a command")
            TerminalUI.hint("top-level flags go before the subcommand")
            TerminalUI.hint("try `fend <subcommand> \(first)` or run `fend --help`")
            throw ExitCode(2)
        }

        let projectDir = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
        let paths = FendPaths()
        try paths.ensureDirectories()
        let config = try FendConfig.load(from: projectDir)
        let networkMode = try config.networkMode(override: networkOverride)
        let watchPlan = try WatchPolicy.resolve(
            requestedMode: watchOverride ?? config.watch.mode,
            command: command,
            pollIntervalMs: config.watch.pollIntervalMs
        )

        var env = hostEnvironment()
        env.merge(extraEnv) { _, new in new }
        env["FEND_PROJECT"] = projectDir.lastPathComponent
        env["FEND_NETWORK_MODE"] = networkMode.rawValue
        WatchPolicy.apply(watchPlan, to: &env)
        if claudeMode, let token = extractClaudeOAuthToken() {
            env["CLAUDE_CODE_OAUTH_TOKEN"] = token
        }

        if ports.isEmpty, WatchPolicy.isLikelyDevCommand(command) {
            TerminalUI.hint("no ports are forwarded", detail: "use `fend --port <port> …` to reach a dev server")
        }

        // Before contacting the daemon, whose VM boots have a time limit, and
        // before taking over Ctrl+C, so that it can interrupt the download.
        try installGuestRuntime(paths: paths)

        let isTTY = isatty(STDIN_FILENO) != 0
        SignalState.shared.startForwarding(isTTY: isTTY)

        let session = SandboxSession(
            options: SandboxSession.Options(
                projectDir: projectDir,
                config: config,
                networkMode: networkMode,
                isolated: isolated,
                ports: ports,
                env: env,
                watchPlan: watchPlan,
                isTTY: isTTY
            ),
            paths: paths
        )
        defer { session.close() }

        let started = Date()
        let intent = InstallIntent.detect(command)
        let exitCode: Int32
        let auditSummary: AuditSummary?
        do {
            if let intent {
                let outcome = try await install(
                    intent, command: command, in: session,
                    projectDir: projectDir, policy: config.audit, paths: paths
                )
                exitCode = outcome.exitCode
                auditSummary = outcome.audit
            } else {
                exitCode = try await session.run(command)
                auditSummary = nil
            }
        } catch {
            TerminalUI.error("sandbox failed", detail: TerminalUI.describe(error))
            throw ExitCode(1)
        }

        var fsDiff: FsDiffSummary?
        if intent != nil, exitCode == 0 {
            let diff = FsDiff.changes(in: projectDir, after: started)
            FsDiff.report(diff)
            fsDiff = diff
        }

        AuditLog.append(AuditEntry(
            timestamp: AuditLog.now(),
            project: projectDir.path,
            cmd: command[0],
            args: redactAuditArgs(Array(command.dropFirst())),
            envKeys: env.keys.sorted(),
            durationMs: Int(Date().timeIntervalSince(started) * 1000),
            exitCode: exitCode,
            audit: auditSummary,
            networkMode: networkMode.rawValue,
            networkEvents: session.networkEvents.isEmpty ? nil : Array(session.networkEvents.prefix(100)),
            watchMode: watchPlan.auditValue,
            fsDiff: fsDiff
        ), paths: paths)

        guard exitCode == 0 else {
            if networkMode == .off {
                TerminalUI.blank()
                TerminalUI.hint("network is off", detail: "DNS and outbound connections are blocked inside the sandbox")
            }
            throw ExitCode(exitCode)
        }
    }

    /// Run an install command, auditing it if the policy and the package
    /// manager allow.
    private static func install(
        _ intent: InstallIntent,
        command: [String],
        in session: SandboxSession,
        projectDir: URL,
        policy: AuditConfig,
        paths: FendPaths
    ) async throws -> AuditedInstall.Outcome {
        guard policy.level != .off, intent.supportsAudit else {
            if policy.level != .off {
                TerminalUI.warning("install not audited", detail: "\(intent.packageManager) isn't supported yet, only npm is")
            }
            let exitCode = try await session.run(command)
            let summary = AuditEngine.summary(
                for: AuditReport(totalPackages: 0, findings: []), decision: .skipped
            )
            return AuditedInstall.Outcome(exitCode: exitCode, audit: summary)
        }

        return try await AuditedInstall(
            intent: intent,
            policy: policy,
            projectDir: projectDir,
            inCI: ProcessInfo.processInfo.environment["CI"] != nil,
            runInSandbox: { try await session.run($0) },
            audit: {
                guard !intent.targetsOtherDirectory else { throw LockfileError.outsideProject }
                return try await AuditEngine.scan(NPMLockfile.loadInstalled(from: projectDir), paths: paths)
            },
            chooseFix: { AuditPrompt.askFixBeforeInstall(plan: $0) },
            confirmScripts: { AuditPrompt.confirmScripts() }
        ).run()
    }

    /// Host variables every command gets. Explicitly excludes ANTHROPIC_*,
    /// CLAUDE_*, HTTP(S)_PROXY, AWS_*, GITHUB_TOKEN, NPM_CONFIG_* — these
    /// commonly carry auth or can be abused by malicious installs. Use --env /
    /// `fend claude` to opt in when actually needed.
    private static func hostEnvironment() -> [String: String] {
        let passthrough: Set<String> = [
            "TERM", "LANG", "LC_ALL", "LC_CTYPE", "COLORTERM", "NO_COLOR", "FORCE_COLOR",
            "EDITOR", "VISUAL",
            "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL",
            "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
        ]
        return ProcessInfo.processInfo.environment.filter { passthrough.contains($0.key) }
    }

    private func parseNetworkOverride(_ raw: String?) throws -> NetworkMode? {
        guard let raw else { return nil }
        guard let mode = NetworkMode.parse(raw) else {
            throw ValidationError("--network must be 'on' or 'off'")
        }
        return mode
    }

    private func parseWatchOverride(_ raw: String?) throws -> WatchMode? {
        guard let raw else { return nil }
        guard let mode = WatchMode.parse(raw) else {
            throw ValidationError("--watch must be 'auto', 'native', or 'polling'")
        }
        return mode
    }
}
