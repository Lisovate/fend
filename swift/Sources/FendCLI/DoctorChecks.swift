import Foundation
import FendCommon

enum CheckStatus {
    case pass
    case warn
    case fail

    var bracket: String {
        switch self {
        case .pass: return "[✓]"
        case .warn: return "[!]"
        case .fail: return "[✗]"
        }
    }

    var color: TerminalUI.ANSIColor {
        switch self {
        case .pass: return .green
        case .warn: return .yellow
        case .fail: return .red
        }
    }
}

struct DoctorField {
    let label: String
    let value: String
    /// Nil if the field is only informative.
    var status: CheckStatus?
}

/// A group of related checks.
struct DoctorSection {
    let title: String
    /// Whether fend can't work if this section fails.
    let required: Bool
    let status: CheckStatus
    let fields: [DoctorField]
    var notes: [String] = []
}

/// Why this looks like the machine of a fend contributor.
enum DevMode: Equatable {
    case envOverride
    case repoCheckout(String)
    case unsignedBinary
    case none
}

enum DoctorChecks {
    static func sections(paths: FendPaths, projectDir: URL) -> [DoctorSection] {
        let identity = signingIdentity()
        return [
            systemSection(),
            runtimeSection(paths: paths),
            configSection(projectDir: projectDir),
            signatureSection(identity: identity),
            contributorSection(devMode: detectDevMode(signingIdentity: identity)),
        ]
    }

    /// 1 if a required section failed, otherwise 0.
    static func exitCode(for sections: [DoctorSection]) -> Int32 {
        sections.contains { $0.required && $0.status == .fail } ? 1 : 0
    }

    // MARK: - Sections

    private static func systemSection() -> DoctorSection {
        DoctorSection(
            title: "System",
            required: true,
            status: .pass,
            fields: [
                DoctorField(label: "macOS", value: ProcessInfo.processInfo.operatingSystemVersionString),
                DoctorField(label: "architecture", value: currentArchitecture()),
            ]
        )
    }

    static func runtimeSection(
        paths: FendPaths,
        isDevBuild: Bool = RuntimeManifest.isDevBuild
    ) -> DoctorSection {
        let expected = "version \(RuntimeManifest.runtimeVersion), schema \(RuntimeManifest.schemaVersion)"
        let status: CheckStatus
        let version: String
        var notes: [String] = []
        switch RuntimeBootstrap.status(of: paths) {
        case .ready:
            status = .pass
            version = RuntimeBootstrap.origin(of: paths) == .fromSource ? "\(expected) (built from source)" : expected
        case .outdated(let found):
            // Release builds replace it before the next command.
            status = isDevBuild ? .fail : .warn
            version = "\(found) (expected \(expected))"
            notes.append("Run `\(RuntimeBootstrap.setupCommand)` to replace the outdated runtime.")
        case .missing:
            status = .fail
            version = "not installed (expected \(expected))"
            notes.append("Run `\(RuntimeBootstrap.setupCommand)` to install the runtime.")
        }

        return DoctorSection(
            title: "Guest runtime",
            required: true,
            status: status,
            fields: [
                DoctorField(label: "version", value: version, status: status),
                fileField("kernel", paths.runtimeDir.appendingPathComponent("vmlinuz")),
                fileField("initrd", paths.runtimeDir.appendingPathComponent("initrd")),
                fileField("rootfs", paths.rootfsImagePath),
            ],
            notes: notes
        )
    }

    /// Fails if the project config or the host policy can't be loaded, which
    /// prevents every sandboxed command from running.
    static func configSection(
        projectDir: URL,
        policyFiles: [URL] = HostPolicy.defaultFiles
    ) -> DoctorSection {
        let status: CheckStatus
        let config: String
        var notes: [String] = []
        do {
            config = summary(of: try FendConfig.load(from: projectDir, policyFiles: policyFiles))
            status = .pass
        } catch {
            config = "invalid"
            status = .fail
            notes.append(TerminalUI.describe(error))
        }

        let policies = policyFiles.map(\.path).filter { FileManager.default.fileExists(atPath: $0) }
        return DoctorSection(
            title: "Configuration",
            required: true,
            status: status,
            fields: [
                DoctorField(label: "config", value: config, status: status),
                DoctorField(label: "host policy", value: policies.isEmpty ? "none" : policies.joined(separator: ", ")),
            ],
            notes: notes
        )
    }

    private static func signatureSection(identity: String?) -> DoctorSection {
        let status: CheckStatus = identity == nil ? .warn : .pass
        return DoctorSection(
            title: "Binary signature",
            required: false,
            status: status,
            fields: [DoctorField(label: "identity", value: identity ?? "no Developer ID", status: status)],
            notes: identity == nil ? ["Release builds are signed, so this fend was probably built locally."] : []
        )
    }

    private static func contributorSection(devMode: DevMode) -> DoctorSection {
        let mode: String
        switch devMode {
        case .envOverride: mode = "developer (FEND_DEV)"
        case .repoCheckout(let path): mode = "developer (.git at \(path))"
        case .unsignedBinary: mode = "developer (unsigned binary)"
        case .none: mode = "end user"
        }

        let hasDocker = processSucceeds("docker", arguments: ["info"])
        let docker: String
        if hasDocker {
            docker = "running"
        } else if processSucceeds("which", arguments: ["docker"]) {
            docker = "installed but not running"
        } else {
            docker = "not installed"
        }
        let hasRust = processSucceeds("which", arguments: ["cargo"])

        return DoctorSection(
            title: "Contributor tools (optional)",
            required: false,
            status: hasDocker && hasRust ? .pass : .warn,
            fields: [
                DoctorField(label: "mode", value: mode),
                DoctorField(label: "docker", value: docker, status: hasDocker ? .pass : .warn),
                DoctorField(
                    label: "rust toolchain",
                    value: hasRust ? "installed" : "not installed",
                    status: hasRust ? .pass : .warn
                ),
            ],
            notes: hasDocker && hasRust ? [] : ["Only needed for `fend setup --build-from-source`."]
        )
    }

    // MARK: - Developer mode

    /// Strongest signal first: FEND_DEV, a binary inside a git checkout, and a
    /// binary without the signature every release has.
    static func detectDevMode(signingIdentity: String?) -> DevMode {
        let override = ProcessInfo.processInfo.environment["FEND_DEV"]?.lowercased()
        if override == "1" || override == "true" {
            return .envOverride
        }

        if var directory = Bundle.main.executableURL?.deletingLastPathComponent() {
            for _ in 0..<8 where directory.path != "/" {
                if FileManager.default.fileExists(atPath: directory.appendingPathComponent(".git").path) {
                    return .repoCheckout(directory.path)
                }
                directory.deleteLastPathComponent()
            }
        }

        return signingIdentity == nil ? .unsignedBinary : .none
    }

    /// The Developer ID that signed this binary, if any.
    private static func signingIdentity() -> String? {
        guard let executable = Bundle.main.executableURL else { return nil }
        // codesign reports on stderr.
        let output = Pipe()
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        task.arguments = ["-d", "--verbose=2", executable.path]
        task.standardOutput = FileHandle.nullDevice
        task.standardError = output
        do {
            try task.run()
        } catch {
            return nil
        }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()

        let prefix = "Authority="
        return String(decoding: data, as: UTF8.self)
            .split(separator: "\n")
            .first { $0.hasPrefix("\(prefix)Developer ID Application:") }
            .map { String($0.dropFirst(prefix.count)) }
    }

    // MARK: - Helpers

    private static func summary(of config: FendConfig) -> String {
        [
            "node=\(config.runtime.node ?? "auto")",
            "bun=\(config.runtime.bun ?? "auto")",
            "cpus=\(config.vm.cpus)",
            "mem=\(config.vm.memoryMB)MB",
            "network=\(config.network.mode.rawValue)",
            "audit=\(config.audit.level.rawValue)",
        ].joined(separator: " ")
    }

    private static func fileField(_ label: String, _ file: URL) -> DoctorField {
        let exists = FileManager.default.fileExists(atPath: file.path)
        return DoctorField(label: label, value: exists ? file.path : "missing", status: exists ? .pass : .fail)
    }

    private static func currentArchitecture() -> String {
        #if arch(x86_64)
        return "x86_64"
        #elseif arch(arm64)
        return "arm64"
        #else
        return "unknown"
        #endif
    }

    private static func processSucceeds(_ executable: String, arguments: [String]) -> Bool {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        task.arguments = [executable] + arguments
        task.standardOutput = FileHandle.nullDevice
        task.standardError = FileHandle.nullDevice
        do {
            try task.run()
            task.waitUntilExit()
            return task.terminationStatus == 0
        } catch {
            return false
        }
    }
}
