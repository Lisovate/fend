import Foundation
import FendCommon

/// Written once by the task in `runBlocking` before it signals completion, and
/// read only after that signal.
private final class Outcome<T>: @unchecked Sendable {
    var result: Result<T, Error>?
}

/// Run `operation` from a thread that can't await, and wait for its result.
/// Must not be called on Swift's cooperative thread pool.
///
/// A timeout doesn't cancel the operation; a result that arrives later is
/// released unused.
func runBlocking<T>(
    _ description: String,
    timeout: TimeInterval,
    operation: @escaping @Sendable () async throws -> T
) throws -> T {
    let outcome = Outcome<T>()
    let finished = DispatchSemaphore(value: 0)
    Task {
        do {
            outcome.result = .success(try await operation())
        } catch {
            outcome.result = .failure(error)
        }
        finished.signal()
    }
    guard finished.wait(timeout: .now() + timeout) == .success, let result = outcome.result else {
        throw FendError.timeout("\(description) timed out after \(Int(timeout))s")
    }
    return try result.get()
}

/// How long to wait before accepting again after running out of descriptors.
let descriptorRetryDelay: TimeInterval = 0.1

/// The fend daemon keeps project VMs warm between commands. It listens on a
/// Unix domain socket for CLI requests from the user it runs as, and relays
/// commands to fendd inside the VM.
public final class Daemon {
    /// Generous because the first boot may download Node.js or Bun.
    private static let bootTimeout: TimeInterval = 300
    private static let connectTimeout: TimeInterval = 15

    private let paths: FendPaths
    private let vmManager: VMManager
    /// Open for as long as the daemon runs. Exiting in any way releases the lock.
    private var lockFd: Int32 = -1
    private var listenFd: Int32 = -1
    /// Signal handlers and timers, retained for the daemon's lifetime.
    private var sources: [DispatchSourceProtocol] = []

    /// How long a VM stays warm before we pause it (seconds).
    private let pauseAfter: TimeInterval = 300 // 5 minutes
    /// How long a paused VM sits idle before we stop it entirely.
    private let stopAfter: TimeInterval = 1800 // 30 minutes

    public init(paths: FendPaths = FendPaths()) {
        self.paths = paths
        self.vmManager = VMManager(paths: paths)
    }

    /// Start the daemon, listening on the Unix socket.
    public func start() throws {
        // Also restricts the socket's directory to the current user (0700).
        try paths.ensureDirectories()
        try acquireLock()

        // Whoever created an existing socket is gone, or we wouldn't have the lock.
        unlink(paths.socketPath.path)

        // Create Unix domain socket
        listenFd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFd >= 0 else {
            throw FendError.connectionError("socket: \(String(cString: strerror(errno)))")
        }

        // Bind
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = paths.socketPath.path.utf8CString
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            throw FendError.connectionError("Socket path too long")
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPath in
            pathBytes.withUnsafeBufferPointer { src in
                let dst = UnsafeMutableRawPointer(sunPath).assumingMemoryBound(to: CChar.self)
                dst.update(from: src.baseAddress!, count: src.count)
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(listenFd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            throw FendError.connectionError("bind: \(String(cString: strerror(errno)))")
        }

        // Nobody can connect before listen(), so there is no window in which the
        // socket is reachable with looser permissions.
        guard chmod(paths.socketPath.path, 0o600) == 0 else {
            throw FendError.connectionError("chmod: \(String(cString: strerror(errno)))")
        }

        guard listen(listenFd, 8) == 0 else {
            throw FendError.connectionError("listen: \(String(cString: strerror(errno)))")
        }

        // Write PID file
        try "\(ProcessInfo.processInfo.processIdentifier)".write(
            to: paths.pidPath, atomically: true, encoding: .utf8
        )

        // Handle SIGINT/SIGTERM for clean shutdown. Use .global() — the accept
        // loop blocks the main thread, so handlers on .main would never fire.
        signal(SIGINT, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        let sigintSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
        let sigtermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
        sigintSource.setEventHandler { [weak self] in
            self?.shutdown()
        }
        sigtermSource.setEventHandler { [weak self] in
            self?.shutdown()
        }
        sigintSource.resume()
        sigtermSource.resume()

        // Start idle VM reaper — pauses warm VMs after pauseAfter and
        // stops paused VMs after stopAfter.
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + 60, repeating: 60)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.vmManager.reapIdle(pauseAfter: self.pauseAfter, stopAfter: self.stopAfter)
        }
        timer.resume()

        // GC stale per-project state on startup and hourly thereafter.
        vmManager.gcProjectState()
        let gcTimer = DispatchSource.makeTimerSource(queue: .global())
        gcTimer.schedule(deadline: .now() + 3600, repeating: 3600)
        gcTimer.setEventHandler { [weak self] in
            self?.vmManager.gcProjectState()
        }
        gcTimer.resume()
        self.sources = [sigintSource, sigtermSource, timer, gcTimer]

        fputs("fend: daemon started (pid \(ProcessInfo.processInfo.processIdentifier))\n", stderr)
        fputs("fend: listening on \(paths.socketPath.path)\n", stderr)

        // Accept loop (runs forever on main thread)
        var isOutOfDescriptors = false
        while true {
            let clientFd = Darwin.accept(listenFd, nil, nil)
            if clientFd < 0 {
                let code = errno
                // ECONNABORTED: the client hung up before we got to it.
                if code == EINTR || code == ECONNABORTED { continue }
                if code == EMFILE || code == ENFILE {
                    if !isOutOfDescriptors {
                        fputs("fend: daemon: out of file descriptors, waiting for clients to finish\n", stderr)
                    }
                    isOutOfDescriptors = true
                    // The connection stays pending, so retrying at once would spin.
                    Thread.sleep(forTimeInterval: descriptorRetryDelay)
                    continue
                }
                fputs("fend: daemon: accept: \(String(cString: strerror(code)))\n", stderr)
                break
            }
            isOutOfDescriptors = false
            guard isCurrentUser(peerOf: clientFd) else {
                fputs("fend: daemon: rejected connection from another user\n", stderr)
                Darwin.close(clientFd)
                continue
            }
            ignoreSIGPIPE(on: clientFd)
            DispatchQueue.global().async {
                self.handleClient(fd: clientFd)
            }
        }
    }

    /// Become the only daemon, or throw if another one is running. Without this,
    /// two daemons starting together would delete each other's socket.
    private func acquireLock() throws {
        let path = paths.daemonLockPath.path
        // O_CLOEXEC: a child process must not keep the lock after we exit.
        let fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw FendError.connectionError("open \(path): \(String(cString: strerror(errno)))")
        }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            let code = errno
            Darwin.close(fd)
            throw FendError.connectionError(
                code == EWOULDBLOCK
                    ? "another fend daemon is already running"
                    : "lock \(path): \(String(cString: strerror(code)))"
            )
        }
        lockFd = fd
    }

    /// Whether the process at the other end of a Unix socket runs as our user.
    private func isCurrentUser(peerOf socket: Int32) -> Bool {
        var uid: uid_t = 0
        var gid: gid_t = 0
        return getpeereid(socket, &uid, &gid) == 0 && uid == geteuid()
    }

    // MARK: - Client handling (dispatch on message type)

    private func handleClient(fd clientFd: Int32) {
        defer { Darwin.close(clientFd) }

        let frame: FramedMessage
        do {
            frame = try FramedMessage.read(from: clientFd)
        } catch {
            fputs("fend: daemon: read error: \(error)\n", stderr)
            return
        }

        switch frame.type {
        case .daemonRun:
            do {
                try handleRun(fd: clientFd, frame: frame)
            } catch {
                sendDaemonError(fd: clientFd, message: error.localizedDescription)
            }
        case .daemonStatus:
            handleStatus(fd: clientFd)
        case .daemonStopVM:
            handleStopVM(fd: clientFd, frame: frame)
        default:
            sendDaemonError(fd: clientFd, message: "Unknown request type \(frame.type.rawValue)")
        }
    }

    // MARK: - Run handler

    /// Run one command. Errors thrown from here are reported to the client.
    private func handleRun(fd clientFd: Int32, frame: FramedMessage) throws {
        try requireDaemonProtocolVersion(in: frame.payload)
        let request = try JSONDecoder().decode(DaemonRunRequest.self, from: frame.payload)
        let projectDir = URL(fileURLWithPath: request.projectDir, isDirectory: true)
        let config = try FendConfig.load(from: projectDir)
        let key = VMKey(
            projectDir: projectDir,
            networkMode: try config.networkMode(override: request.networkMode),
            isolated: request.isolated
        )

        let manager = vmManager
        let lease = try runBlocking("VM boot", timeout: Self.bootTimeout) {
            try await manager.acquire(key, config: config)
        }
        defer { lease.release() }
        let vm = lease.vm

        let guest = try runBlocking("connecting to the guest agent", timeout: Self.connectTimeout) {
            try await GuestConnection.open(to: vm)
        }
        defer { guest.close() }
        let guestFd = guest.fd

        let forwarder = vm.startForwarding(ports: request.allowedPorts)
        defer { vm.stopForwarding(forwarder) }

        let networkCollector = NetworkEventCollector(vm: vm)
        networkCollector.start()
        defer { networkCollector.stop() }

        try FramedMessage(type: .ready, payload: Data()).write(to: clientFd)
        // The guest mounts the workspace at the canonical project path.
        try guest.sendCommand(
            cmd: request.cmd,
            args: request.args,
            env: request.env,
            cwd: vm.projectDir.path,
            tty: request.tty
        )

        let inputDone = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            self.forwardInput(from: clientFd, to: guestFd)
            // Reached early only if the client hung up. Dropping the guest
            // connection then makes fendd kill the command.
            Darwin.shutdown(guestFd, SHUT_RDWR)
            inputDone.signal()
        }
        defer {
            // Unblock the input thread before the descriptors are closed.
            Darwin.shutdown(clientFd, SHUT_RD)
            Darwin.shutdown(guestFd, SHUT_RDWR)
            inputDone.wait()
        }

        let exitStatus = try forwardOutput(from: guestFd, to: clientFd)
        networkCollector.stop()
        for event in networkCollector.snapshot {
            let payload = try JSONEncoder().encode(event)
            try FramedMessage(type: .networkEvent, payload: payload).write(to: clientFd)
        }
        try exitStatus.write(to: clientFd)
    }

    /// Relay stdin, signals and window sizes until either side disconnects.
    private func forwardInput(from clientFd: Int32, to guestFd: Int32) {
        while let frame = try? FramedMessage.read(from: clientFd) {
            switch frame.type {
            case .inputData, .forwardSignal, .windowSize:
                do {
                    try frame.write(to: guestFd)
                } catch {
                    return
                }
            default:
                continue
            }
        }
    }

    /// Relay command output until the command exits. Returns its exit status.
    private func forwardOutput(from guestFd: Int32, to clientFd: Int32) throws -> FramedMessage {
        while true {
            let frame: FramedMessage
            do {
                frame = try FramedMessage.read(from: guestFd)
            } catch {
                throw FendError.connectionError(
                    "lost the sandbox before the command finished: \(error.localizedDescription)"
                )
            }
            switch frame.type {
            case .exitStatus:
                return frame
            case .outputData:
                try frame.write(to: clientFd)
            default:
                // Anything else would let the guest impersonate the daemon.
                continue
            }
        }
    }

    // MARK: - Status handler

    private func handleStatus(fd clientFd: Int32) {
        let vmInfos = vmManager.status()
        do {
            let response = DaemonStatusResponse(vms: vmInfos)
            let payload = try JSONEncoder().encode(response)
            try FramedMessage(type: .daemonStatusResponse, payload: payload).write(to: clientFd)
        } catch {
            sendDaemonError(fd: clientFd, message: "Status failed: \(error)")
        }
    }

    // MARK: - Stop VM handler

    private func handleStopVM(fd clientFd: Int32, frame: FramedMessage) {
        do {
            try requireDaemonProtocolVersion(in: frame.payload)
            let request = try JSONDecoder().decode(DaemonStopRequest.self, from: frame.payload)
            let stopped = vmManager.stopVM(forProjectDir: request.projectDir)
            if stopped {
                try FramedMessage(type: .ready, payload: Data()).write(to: clientFd)
            } else {
                sendDaemonError(fd: clientFd, message: "No VM running for \(URL(fileURLWithPath: request.projectDir).lastPathComponent)")
            }
        } catch {
            sendDaemonError(fd: clientFd, message: "Stop failed: \(error.localizedDescription)")
        }
    }

    private func sendDaemonError(fd: Int32, message: String) {
        fputs("fend: daemon: \(message)\n", stderr)
        let msg = DaemonErrorMsg(message: message)
        if let payload = try? JSONEncoder().encode(msg) {
            let frame = FramedMessage(type: .daemonError, payload: payload)
            try? frame.write(to: fd)
        }
    }

    // MARK: - Shutdown

    private func shutdown() {
        fputs("\nfend: daemon stopping...\n", stderr)
        vmManager.stopAll()
        if listenFd >= 0 {
            Darwin.close(listenFd)
        }
        // Still ours: no other daemon can replace them before the lock is released.
        unlink(paths.socketPath.path)
        unlink(paths.pidPath.path)
        Foundation.exit(0)
    }
}

// MARK: - Daemon utilities

/// Try to connect to the daemon Unix socket. Returns fd on success, -1 on failure.
public func connectToDaemon(socketPath: URL) -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = socketPath.path.utf8CString
    guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
        Darwin.close(fd)
        return -1
    }
    withUnsafeMutablePointer(to: &addr.sun_path) { sunPath in
        pathBytes.withUnsafeBufferPointer { src in
            let dst = UnsafeMutableRawPointer(sunPath).assumingMemoryBound(to: CChar.self)
            dst.update(from: src.baseAddress!, count: src.count)
        }
    }

    let result = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }

    if result < 0 {
        Darwin.close(fd)
        return -1
    }

    ignoreSIGPIPE(on: fd)
    return fd
}

/// Start the daemon in the background and connect to it. Returns the socket, or
/// -1 if the daemon didn't come up.
public func autoStartDaemon(socketPath: URL) -> Int32 {
    // Not argv[0]: that can be a bare name, which would resolve to a file in the
    // current directory, i.e. in the untrusted project.
    guard let executable = Bundle.main.executableURL else { return -1 }
    let task = Process()
    task.executableURL = executable
    task.arguments = ["daemon", "start"]
    task.standardOutput = FileHandle.nullDevice
    task.standardError = FileHandle.nullDevice

    do {
        try task.run()
    } catch {
        return -1
    }

    // The socket file exists before the daemon accepts connections (and may be
    // left over from an earlier one), so wait for a connection instead.
    for _ in 0..<50 {
        Thread.sleep(forTimeInterval: 0.1)
        let fd = connectToDaemon(socketPath: socketPath)
        if fd >= 0 { return fd }
    }
    return -1
}

// Foundation marks fork() unavailable on Darwin — call it through a raw
// @_silgen_name binding. We only call fork() here, very early in daemon startup,
// before any Dispatch/Task work starts, so the usual fork-after-threads hazards
// don't apply.
@_silgen_name("fork") private func c_fork() -> Int32

/// Detach the current process from the controlling terminal and redirect
/// stdio to the daemon log file. Must be called before any Dispatch work
/// or other threads are spawned in this process.
public func daemonize(logPath: URL) {
    // Pre-open the log fd (happens in both parent and child; parent closes).
    let logFd = open(logPath.path, O_WRONLY | O_CREAT | O_APPEND, 0o644)

    let pid = c_fork()
    if pid < 0 {
        fputs("fend: fork failed: \(String(cString: strerror(errno)))\n", stderr)
        if logFd >= 0 { close(logFd) }
        Foundation.exit(1)
    }
    if pid > 0 {
        // Parent — exit so the caller's wait returns quickly. The child lives on.
        if logFd >= 0 { close(logFd) }
        Foundation.exit(0)
    }

    // Child: become session leader, detach from controlling terminal.
    _ = setsid()

    // Redirect stdin ← /dev/null
    let devNull = open("/dev/null", O_RDONLY)
    if devNull >= 0 {
        dup2(devNull, STDIN_FILENO)
        close(devNull)
    }

    // Redirect stdout + stderr → log file
    if logFd >= 0 {
        dup2(logFd, STDOUT_FILENO)
        dup2(logFd, STDERR_FILENO)
        close(logFd)
    }

    // Don't let a closed pipe kill the daemon.
    signal(SIGPIPE, SIG_IGN)
}
