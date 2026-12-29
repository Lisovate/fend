import ArgumentParser
import Foundation
import FendCommon
import FendDaemon

// MARK: - fend status

struct Status: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Show running VMs and their state"
    )

    func run() {
        let paths = FendPaths()
        let daemonFd = connectToDaemon(socketPath: paths.socketPath)
        guard daemonFd >= 0 else {
            TerminalUI.info("daemon not running")
            return
        }
        defer { Darwin.close(daemonFd) }

        do {
            try FramedMessage(type: .daemonStatus, payload: Data()).write(to: daemonFd)
            let response = try FramedMessage.read(from: daemonFd)

            if response.type == .daemonError {
                let err = try JSONDecoder().decode(DaemonErrorMsg.self, from: response.payload)
                TerminalUI.error(err.message)
                return
            }

            guard response.type == .daemonStatusResponse else {
                TerminalUI.error("unexpected daemon response")
                return
            }

            try requireDaemonProtocolVersion(in: response.payload)
            let status = try JSONDecoder().decode(DaemonStatusResponse.self, from: response.payload)
            if status.vms.isEmpty {
                TerminalUI.info("no running VMs", stream: .stdout)
            } else {
                TerminalUI.section("Running VMs")
                let rows = status.vms.map { vm in
                    let name = URL(fileURLWithPath: vm.projectDir).lastPathComponent
                    let uptime = formatUptime(vm.uptimeSeconds)
                    let ports = vm.forwardedPorts.isEmpty ? "-" : vm.forwardedPorts.map(String.init).joined(separator: ",")
                    return [name, vm.state, uptime, ports, vm.networkMode.rawValue, vm.isolated ? "yes" : "no"]
                }
                TerminalUI.table(
                    headers: ["Project", "State", "Uptime", "Ports", "Network", "Isolated"], rows: rows
                )
            }
        } catch {
            TerminalUI.error(TerminalUI.describe(error))
        }
    }
}

// MARK: - fend stop

struct Stop: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Stop all VMs for the current project"
    )

    func run() {
        let paths = FendPaths()
        let projectDir = FileManager.default.currentDirectoryPath

        let daemonFd = connectToDaemon(socketPath: paths.socketPath)
        guard daemonFd >= 0 else {
            TerminalUI.info("daemon not running")
            return
        }
        defer { Darwin.close(daemonFd) }

        do {
            let response = try requestStop(projectDir: projectDir, daemon: daemonFd)
            if response.type == .daemonError {
                let err = try JSONDecoder().decode(DaemonErrorMsg.self, from: response.payload)
                TerminalUI.error(err.message)
            } else if response.type == .ready {
                TerminalUI.success("VM stopped", detail: URL(fileURLWithPath: projectDir).lastPathComponent)
            }
        } catch {
            TerminalUI.error(TerminalUI.describe(error))
        }
    }
}

// MARK: - fend clean

struct Clean: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Destroy VM and caches for the current project"
    )

    func run() {
        let projectDir = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        let paths = FendPaths()
        let hash = FendPaths.projectHash(for: projectDir)

        TerminalUI.step("cleaning project", detail: projectDir.lastPathComponent)

        // A running VM still uses the disks in the state directory.
        let daemonFd = connectToDaemon(socketPath: paths.socketPath)
        if daemonFd >= 0 {
            defer { Darwin.close(daemonFd) }
            do {
                // The daemon replies with an error if there was nothing to stop.
                _ = try requestStop(projectDir: projectDir.path, daemon: daemonFd)
            } catch {
                TerminalUI.error("failed to stop the project's VMs", detail: TerminalUI.describe(error))
                return
            }
        }

        remove(paths.projectStateDir(hash: hash), name: "project state")
        remove(paths.npmCacheDir(hash: hash), name: "npm cache")
    }

    private func remove(_ directory: URL, name: String) {
        guard FileManager.default.fileExists(atPath: directory.path) else {
            TerminalUI.info("no \(name) found")
            return
        }
        do {
            try FileManager.default.removeItem(at: directory)
            TerminalUI.success("removed \(name)", detail: directory.path)
        } catch {
            TerminalUI.error("failed to remove \(name)", detail: error.localizedDescription)
        }
    }
}

// MARK: - fend doctor

struct Doctor: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Check prerequisites and system compatibility"
    )

    func run() throws {
        let projectDir = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        let sections = DoctorChecks.sections(paths: FendPaths(), projectDir: projectDir)

        TerminalUI.section(
            RuntimeManifest.isDevBuild
                ? "fend doctor (development build)"
                : "fend doctor (fend \(RuntimeManifest.runtimeVersion))"
        )
        TerminalUI.blank(.stdout)
        for section in sections {
            TerminalUI.doctorSection(section)
            TerminalUI.blank(.stdout)
        }

        let exitCode = DoctorChecks.exitCode(for: sections)
        guard exitCode == 0 else {
            let failed = sections.filter { $0.required && $0.status == .fail }
            TerminalUI.error(
                "required checks failed",
                detail: failed.map(\.title).joined(separator: ", "),
                stream: .stdout
            )
            throw ExitCode(exitCode)
        }
        TerminalUI.success("all required checks passed", stream: .stdout)
    }
}

// MARK: - fend daemon

struct DaemonCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "daemon",
        abstract: "Manage the fend daemon",
        subcommands: [DaemonStart.self, DaemonStop.self]
    )
}

struct DaemonStart: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "start",
        abstract: "Start the fend daemon"
    )

    @Flag(name: .long, help: "Run in the foreground (don't detach). Useful for debugging.")
    var foreground: Bool = false

    func run() throws {
        let paths = FendPaths()
        try paths.ensureDirectories()

        if !foreground {
            // Must detach BEFORE any Dispatch queue or Task is created.
            daemonize(logPath: paths.daemonLogPath)
        }

        let daemon = Daemon(paths: paths)
        try daemon.start()
    }
}

struct DaemonStop: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "stop",
        abstract: "Stop the fend daemon"
    )

    func run() {
        let paths = FendPaths()
        guard let pidStr = try? String(contentsOf: paths.pidPath, encoding: .utf8),
              let pid = Int32(pidStr.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            TerminalUI.info("daemon not running")
            return
        }
        if kill(pid, SIGTERM) == 0 {
            TerminalUI.success("daemon stopped", detail: "pid \(pid)")
        } else {
            TerminalUI.warning("daemon not running", detail: "removed stale pid/socket files")
            try? FileManager.default.removeItem(at: paths.pidPath)
            try? FileManager.default.removeItem(at: paths.socketPath)
        }
    }
}

// MARK: - Helpers

/// Ask the daemon to stop every VM of a project. Returns its reply.
private func requestStop(projectDir: String, daemon: Int32) throws -> FramedMessage {
    let payload = try JSONEncoder().encode(DaemonStopRequest(projectDir: projectDir))
    try FramedMessage(type: .daemonStopVM, payload: payload).write(to: daemon)
    return try FramedMessage.read(from: daemon)
}

private func formatUptime(_ seconds: Int) -> String {
    if seconds < 60 { return "\(seconds)s" }
    if seconds < 3600 { return "\(seconds / 60)m \(seconds % 60)s" }
    return "\(seconds / 3600)h \((seconds % 3600) / 60)m"
}
