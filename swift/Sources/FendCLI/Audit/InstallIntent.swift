import Foundation

/// Detected install-class invocation. Lets us route npm installs through
/// `AuditedInstall` while passing everything else straight through.
struct InstallIntent {
    private enum Argument {
        /// An option, followed by its value if that is a separate argument.
        case option([String])
        case package(String)
        /// `--`, after which everything is a package.
        case separator
    }

    /// Passed explicitly as `=true`, so npm can't take the next argument for
    /// its value.
    private static let ignoreScripts = "--ignore-scripts=true"

    let packageManager: String     // "npm" | "bun" | "pnpm" | "yarn"
    let subcommand: String         // "install" | "ci" | "add" | "update" | …
    /// Everything after the subcommand, in the order given.
    private let arguments: [Argument]

    init(packageManager: String, subcommand: String, arguments: [String]) {
        self.packageManager = packageManager
        self.subcommand = subcommand
        self.arguments = Self.parse(arguments)
    }

    /// Detect an install intent from argv. Returns nil for non-install commands.
    static func detect(_ argv: [String]) -> InstallIntent? {
        guard let executable = argv.first else { return nil }
        let tool = URL(fileURLWithPath: executable).lastPathComponent
        let rest = Array(argv.dropFirst())

        // yarn installs if it isn't given a command.
        if tool == "yarn", rest.allSatisfy({ $0.hasPrefix("-") }) {
            let informational: Set<String> = ["--version", "-v", "--help", "-h"]
            guard informational.isDisjoint(with: rest) else { return nil }
            return InstallIntent(packageManager: tool, subcommand: "install", arguments: rest)
        }

        guard let subcommand = rest.first,
              let subcommands = installSubcommands[tool],
              subcommands.contains(subcommand) else { return nil }
        return InstallIntent(
            packageManager: tool, subcommand: subcommand, arguments: Array(rest.dropFirst())
        )
    }

    /// Package specs given on the command line. Empty for a plain
    /// `npm install` / `npm ci`.
    var packagesGiven: [String] {
        arguments.compactMap { argument in
            guard case .package(let spec) = argument else { return nil }
            return spec
        }
    }

    /// Options given on the command line, including their values.
    var extraFlags: [String] { options.flatMap { $0 } }

    /// Only npm installs can be audited. Other managers' commands run in the
    /// sandbox unchanged, with a warning.
    var supportsAudit: Bool { packageManager == "npm" }

    // MARK: - Commands

    /// Installs the requested packages without running any of their code.
    ///
    /// Our `--ignore-scripts` directly follows the subcommand, where no option
    /// can consume it as a value. npm uses the last occurrence, so the user's
    /// own ones are replaced too. Everything else is passed on unchanged.
    var fetchCommand: [String] {
        var command = [packageManager, fetchSubcommand, Self.ignoreScripts]
        for argument in arguments {
            switch argument {
            case .option(let option):
                command += Self.isIgnoreScripts(Self.name(of: option)) ? [Self.ignoreScripts] : option
            case .package(let spec):
                command.append(spec)
            case .separator:
                command.append("--")
            }
        }
        return command
    }

    /// Applies `plan` on top of a finished fetch, again without running scripts.
    func fixCommand(for plan: FixPlan) -> [String] {
        // These would move already declared dependencies to another section.
        let saveOptions: Set<String> = [
            "D", "save-dev", "O", "save-optional", "P", "save-prod", "save-peer",
        ]
        let kept = options.filter { option in
            let name = Self.name(of: option)
            return !saveOptions.contains(name) && !Self.isIgnoreScripts(name)
        }
        var command = FixApplier.installArgv(for: plan)
        command.insert(Self.ignoreScripts, at: 2) // after `npm install`
        return command + kept.flatMap { $0 }
    }

    /// Runs the scripts the fetch skipped. Covers the whole tree, because
    /// dependencies of the requested packages can have scripts too.
    var rebuildCommand: [String] { [packageManager, "rebuild"] }

    /// Runs the tests of `npm install-test` and `npm install-ci-test`, which
    /// have to wait for the audit. Nil for other installs.
    var testCommand: [String]? {
        guard Self.installTestSubcommands.contains(subcommand)
            || Self.ciTestSubcommands.contains(subcommand) else { return nil }
        return [packageManager, "test"] + extraFlags
    }

    // MARK: - Options that change the audited flow

    /// False if the user asked for an install that doesn't run scripts.
    var wantsScripts: Bool {
        let optOuts = [
            isEnabled(Self.isIgnoreScripts),
            isEnabled { $0 == "dry-run" },
            isEnabled { $0 == "package-lock-only" },
        ]
        return !optOuts.contains(true)
    }

    /// True if npm installs somewhere other than the current project, where the
    /// audit wouldn't see it.
    var targetsOtherDirectory: Bool {
        let locationOptions: Set<String> = ["prefix", "C", "global", "g", "location", "L"]
        return options.contains { locationOptions.contains(Self.name(of: $0)) }
    }

    // MARK: - Private

    private static let installTestSubcommands: Set<String> = ["install-test", "it"]
    private static let ciTestSubcommands: Set<String> = [
        "install-ci-test", "cit", "clean-install-test", "sit",
    ]

    private static let installSubcommands: [String: Set<String>] = [
        "npm": Set([
            "install", "i", "in", "ins", "inst", "insta", "instal", "add",
            "isnt", "isnta", "isntal", "isntall",
            "ci", "ic", "clean-install", "install-clean", "isntall-clean",
            "update", "upgrade", "up", "u", "udpate",
        ]).union(installTestSubcommands).union(ciTestSubcommands),
        "bun": ["install", "i", "add", "ci", "update", "upgrade", "up"],
        "pnpm": ["install", "i", "add", "ci", "update", "upgrade", "up"],
        "yarn": ["install", "i", "add", "ci", "update", "upgrade", "up"],
    ]

    /// npm options that take a value. npm treats all others, including ones it
    /// doesn't know, as booleans.
    private static let valueOptions: Set<String> = [
        "_auth", "access", "also", "audit-level", "auth-type", "before", "ca", "cache", "cache-max",
        "cache-min", "cafile", "call", "cert", "cidr", "cpu", "depth", "diff", "diff-dst-prefix",
        "diff-src-prefix", "diff-unified", "editor", "expect-result-count", "expires",
        "fetch-retries", "fetch-retry-factor", "fetch-retry-maxtimeout", "fetch-retry-mintimeout",
        "fetch-timeout", "git", "globalconfig", "heading", "https-proxy", "include",
        "init-author-email", "init-author-name", "init-author-url", "init-license", "init-module",
        "init-type", "init-version", "install-strategy", "key", "libc", "local-address", "location",
        "lockfile-version", "loglevel", "logs-dir", "logs-max", "maxsockets", "message",
        "min-release-age", "node-gyp", "node-options", "noproxy", "omit", "only", "os", "otp",
        "pack-destination", "package", "prefix", "preid", "provenance-file", "proxy", "reg",
        "registry", "replace-registry-host", "save-prefix", "sbom-format", "sbom-type", "scope",
        "script-shell", "searchexclude", "searchlimit", "searchopts", "searchstaleness", "shell",
        "tag", "tag-version-prefix", "umask", "user-agent", "userconfig", "viewer", "which",
        "workspace",
        // Shorthands
        "C", "L", "c", "m", "w",
    ]

    private var options: [[String]] {
        arguments.compactMap { argument in
            guard case .option(let option) = argument else { return nil }
            return option
        }
    }

    /// The command to fetch with: the user's own, unless that also runs tests.
    private var fetchSubcommand: String {
        if Self.installTestSubcommands.contains(subcommand) { return "install" }
        if Self.ciTestSubcommands.contains(subcommand) { return "ci" }
        return subcommand
    }

    /// Whether a boolean option is on; nil if it isn't given. The last
    /// occurrence counts.
    private func isEnabled(_ matches: (String) -> Bool) -> Bool? {
        guard let option = options.last(where: { matches(Self.name(of: $0)) }) else { return nil }
        let inlineValue = String(option[0].drop(while: { $0 != "=" }).dropFirst())
        let value = option.count > 1 ? option[1] : inlineValue
        return (value != "false") != Self.parseName(option[0]).isNegated
    }

    private static func parse(_ arguments: [String]) -> [Argument] {
        var parsed: [Argument] = []
        var i = 0
        while i < arguments.count {
            let token = arguments[i]
            i += 1
            if token == "--" {
                parsed.append(.separator)
                parsed += arguments[i...].map { Argument.package($0) }
                break
            }
            guard token.hasPrefix("-"), token != "-" else {
                parsed.append(.package(token))
                continue
            }
            if i < arguments.count, option(token, takesValue: arguments[i]) {
                parsed.append(.option([token, arguments[i]]))
                i += 1
            } else {
                parsed.append(.option([token]))
            }
        }
        return parsed
    }

    private static func option(_ token: String, takesValue next: String) -> Bool {
        // npm might take an option as the value of the one before it, but that
        // depends on the type of the latter. Always look at it as an option, so
        // an `--ignore-scripts=false` can't hide there.
        guard !token.contains("="), !next.hasPrefix("-") else { return false }
        // Booleans accept only these as a separate value.
        if next == "true" || next == "false" { return true }
        let (name, isNegated) = parseName(token)
        return !isNegated && valueOptions.contains(name)
    }

    private static func name(of option: [String]) -> String {
        parseName(option[0]).name
    }

    /// Read an option's name the way npm does: after any number of dashes, and
    /// `no-` prefixes that each negate it.
    private static func parseName(_ token: String) -> (name: String, isNegated: Bool) {
        var name = String(token.drop(while: { $0 == "-" }).prefix(while: { $0 != "=" }))
        var isNegated = false
        while name.lowercased().hasPrefix("no-") {
            name.removeFirst(3)
            isNegated.toggle()
        }
        return (name, isNegated)
    }

    /// npm accepts unambiguous abbreviations of option names. No other option
    /// starts with "ig".
    private static func isIgnoreScripts(_ name: String) -> Bool {
        name.count >= 2 && "ignore-scripts".hasPrefix(name)
    }
}
