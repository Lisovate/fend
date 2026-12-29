import Foundation
import FendCommon
import FendDaemon

/// Runs the commands of one `fend` invocation in the project's sandbox: through
/// the daemon, or in a VM owned by this process if there is no daemon.
final class SandboxSession {
    struct Options {
        let projectDir: URL
        let config: FendConfig
        let networkMode: NetworkMode
        /// Use a VM that no other run shares.
        let isolated: Bool
        /// Guest ports to forward to localhost while a command runs.
        let ports: [UInt16]
        let env: [String: String]
        let watchPlan: WatchPlan
        let isTTY: Bool
    }

    private let options: Options
    private let paths: FendPaths
    private let vmManager: VMManager
    /// The VM of this process, kept for the remaining commands.
    private var lease: VMLease?
    private var didReportReady = false

    /// Outbound connections made by the commands so far.
    private(set) var networkEvents: [NetworkEvent] = []

    init(options: Options, paths: FendPaths) {
        self.options = options
        self.paths = paths
        self.vmManager = VMManager(paths: paths)
    }

    /// Run a command and return its exit code.
    ///
    /// The command is sent at most once. If the daemon accepts the connection
    /// and then fails, the error is final: the command may already have run, so
    /// it must not be repeated elsewhere.
    func run(_ command: [String]) async throws -> Int32 {
        if lease == nil {
            var daemon = connectToDaemon(socketPath: paths.socketPath)
            if daemon < 0 {
                daemon = autoStartDaemon(socketPath: paths.socketPath)
            }
            if daemon >= 0 {
                return try runViaDaemon(command, socket: daemon)
            }
        }
        return try await runDirect(command)
    }

    /// Stop the VM if this process owns one.
    func close() {
        lease?.release()
        lease = nil
        vmManager.stopAll()
    }

    // MARK: - Private

    private func runViaDaemon(_ command: [String], socket: Int32) throws -> Int32 {
        defer { Darwin.close(socket) }
        try checkDaemonVersion()

        let started = Date()
        let request = DaemonRunRequest(
            projectDir: options.projectDir.path,
            cmd: command[0],
            args: Array(command.dropFirst()),
            env: options.env,
            tty: options.isTTY,
            networkMode: options.networkMode,
            isolated: options.isolated,
            allowedPorts: options.ports
        )
        let payload = try JSONEncoder().encode(request)
        try FramedMessage(type: .daemonRun, payload: payload).write(to: socket)

        let reply = try FramedMessage.read(from: socket)
        switch reply.type {
        case .ready:
            break
        case .daemonError:
            let error = try JSONDecoder().decode(DaemonErrorMsg.self, from: reply.payload)
            throw FendError.connectionError(error.message)
        default:
            throw FendError.protocolError("expected Ready from daemon, got type \(reply.type.rawValue)")
        }

        reportReady(since: started)
        return try relay(over: socket) { self.networkEvents.append($0) }
    }

    /// Make sure the daemon speaks our protocol before it gets a command: an older
    /// one would run it while ignoring isolation, network mode and ports. Needs
    /// its own connection, because the daemon answers one request on each.
    private func checkDaemonVersion() throws {
        let socket = connectToDaemon(socketPath: paths.socketPath)
        guard socket >= 0 else { throw FendError.connectionError("lost the connection to the daemon") }
        defer { Darwin.close(socket) }

        try FramedMessage(type: .daemonStatus, payload: Data()).write(to: socket)
        let reply = try FramedMessage.read(from: socket)
        guard reply.type == .daemonStatusResponse else {
            throw FendError.protocolError("expected a status from daemon, got type \(reply.type.rawValue)")
        }
        try requireDaemonProtocolVersion(in: reply.payload)
    }

    private func runDirect(_ command: [String]) async throws -> Int32 {
        let started = Date()
        let vm = try await ownVM()
        let guest = try await GuestConnection.open(to: vm)
        defer { guest.close() }

        let forwarder = vm.startForwarding(ports: options.ports)
        defer { vm.stopForwarding(forwarder) }

        let collector = NetworkEventCollector(vm: vm)
        collector.start()
        defer {
            collector.stop()
            networkEvents += collector.snapshot
        }

        reportReady(since: started)
        // The guest mounts the workspace at the canonical project path.
        try guest.sendCommand(
            cmd: command[0],
            args: Array(command.dropFirst()),
            env: options.env,
            cwd: vm.projectDir.path,
            tty: options.isTTY
        )
        // The collector is the only source of events; ignore any the guest
        // sends on the command's own connection.
        return try relay(over: guest.fd) { _ in }
    }

    private func ownVM() async throws -> VMInstance {
        if let lease { return lease.vm }
        let key = VMKey(
            projectDir: options.projectDir,
            networkMode: options.networkMode,
            isolated: options.isolated
        )
        let acquired = try await vmManager.acquire(key, config: options.config)
        lease = acquired
        return acquired.vm
    }

    /// Connect the terminal to a running command until it exits.
    private func relay(over fd: Int32, onNetworkEvent: (NetworkEvent) -> Void) throws -> Int32 {
        if options.isTTY {
            enableRawMode()
            sendWindowSize(to: fd)
        }
        SignalState.shared.fd = fd
        let stdin = StdinForwarder(to: fd)
        defer {
            SignalState.shared.fd = -1
            // Fails a pending write, which would otherwise block the forwarder.
            Darwin.shutdown(fd, SHUT_RDWR)
            stdin.stop()
            restoreTerminal()
        }
        return try relayOutput(from: fd, onNetworkEvent: onNetworkEvent)
    }

    private func reportReady(since started: Date) {
        guard !didReportReady else { return }
        didReportReady = true
        let elapsed = String(format: "%.1fs", Date().timeIntervalSince(started))
        TerminalUI.success("sandbox ready", detail: elapsed)
        if options.watchPlan.usesPolling {
            TerminalUI.info("watch polling", detail: "file changes detected by polling for VirtioFS compatibility")
        }
    }
}
