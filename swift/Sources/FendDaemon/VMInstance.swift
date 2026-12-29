import Foundation
@preconcurrency import Virtualization
import FendCommon

/// A single boot of a Linux guest, backed by Apple Virtualization.framework.
///
/// An instance is never restarted: its auth token and rootfs clone exist for
/// one boot only and are destroyed when the VM stops.
public final class VMInstance: NSObject, VZVirtualMachineDelegate, @unchecked Sendable {
    public enum State: String {
        case booting
        case running
        case paused
        case stopped
        case error
    }

    public let key: VMKey
    /// Canonical project path; the guest mounts the workspace at the same path.
    public let projectDir: URL
    public let startTime = Date()

    private let config: FendConfig
    private let paths: FendPaths
    /// Must not leave this class: whoever holds it can run commands in the guest.
    private let authToken: AuthToken
    private let vmQueue = DispatchQueue(label: "sh.fend.vm")

    // Pipes for serial console I/O. Must be retained for the VM's lifetime.
    private let consoleInput = Pipe()
    private let consoleOutput = Pipe()

    /// Guards the mutable properties below.
    private let lock = NSLock()
    private var _state: State = .booting
    private var machine: VZVirtualMachine?
    private var bootDirectory: BootDirectory?
    private var forwarders: [PortForwarder] = []

    public init(key: VMKey, config: FendConfig, paths: FendPaths) throws {
        self.key = key
        self.projectDir = URL(fileURLWithPath: key.canonicalPath, isDirectory: true)
        self.config = config
        self.paths = paths
        self.authToken = try AuthToken.generate()
        super.init()
    }

    deinit {
        consoleOutput.fileHandleForReading.readabilityHandler = nil
        bootDirectory?.remove()
        if let machine {
            // Can't wait here: the last reference may be dropped on vmQueue.
            vmQueue.async { machine.stop { _ in } }
        }
    }

    public var state: State {
        lock.withLock { _state }
    }

    /// False once the VM has stopped or failed; it can't be used again.
    public var isUsable: Bool {
        switch state {
        case .booting, .running, .paused: return true
        case .stopped, .error: return false
        }
    }

    // MARK: - Lifecycle

    /// Boot the VM. Anything created for the boot is removed if it fails.
    public func start() async throws {
        do {
            try await boot()
        } catch {
            shutDown(finalState: .error)
            throw error
        }
    }

    /// Wait until fendd accepts our token and reports that it can run commands.
    public func waitForReady(timeout: TimeInterval = 15) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            do {
                try await GuestConnection.open(to: self).close()
                return
            } catch {
                guard state == .running else {
                    throw FendError.connectionError("VM stopped while booting; see \(consoleLogURL.path)")
                }
                guard Date() < deadline else {
                    throw FendError.timeout(
                        "guest agent not ready after \(Int(timeout))s: \(error.localizedDescription). "
                            + "If this keeps happening, reinstall the runtime with "
                            + "`\(RuntimeBootstrap.setupCommand) --force`"
                    )
                }
                try await Task.sleep(nanoseconds: 200_000_000)
            }
        }
    }

    public func pause() async throws {
        guard let machine = lock.withLock({ _state == .running ? self.machine : nil }) else { return }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            vmQueue.async {
                machine.pause { result in
                    if case .success = result {
                        self.transition(from: .running, to: .paused)
                    }
                    continuation.resume(with: result)
                }
            }
        }
    }

    /// Resume a paused VM. Does nothing if it is already running.
    public func resume() async throws {
        let (state, current) = lock.withLock { (_state, self.machine) }
        if state == .running { return }
        guard state == .paused, let machine = current else {
            throw FendError.vmNotRunning
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            vmQueue.async {
                machine.resume { result in
                    if case .success = result {
                        self.transition(from: .paused, to: .running)
                    }
                    continuation.resume(with: result)
                }
            }
        }
    }

    /// Stop the VM immediately and delete its disks. Safe to call repeatedly.
    /// Must not be called on `vmQueue`.
    public func forceStop() {
        shutDown(finalState: .stopped)
    }

    // MARK: - Guest connections

    /// Open an authenticated connection to one of fendd's framed ports.
    func openStream(port: UInt32) async throws -> VZVirtioSocketConnection {
        let payload = try JSONEncoder().encode(AuthMessage(token: authToken.hex))
        return try await connect(toPort: port, sending: FramedMessage(type: .auth, payload: payload).encode())
    }

    /// Open a raw byte stream to a TCP port inside the guest.
    func openPortForward(guestPort: UInt16) async throws -> VZVirtioSocketConnection {
        try await connect(toPort: vsockPortForward, sending: authToken.portForwardPreamble(port: guestPort))
    }

    // MARK: - Port forwarding

    /// Forward `ports` to localhost whenever the guest listens on them, until
    /// `stopForwarding` is called or the VM stops.
    public func startForwarding(ports: [UInt16]) -> PortForwarder {
        let forwarder = PortForwarder(vm: self, allowedPorts: Set(ports))
        lock.withLock { forwarders.append(forwarder) }
        forwarder.start()
        return forwarder
    }

    public func stopForwarding(_ forwarder: PortForwarder) {
        lock.withLock { forwarders.removeAll { $0 === forwarder } }
        forwarder.stop()
    }

    /// Guest ports currently reachable on localhost.
    public var forwardedPorts: [UInt16] {
        let active = lock.withLock { forwarders }
        return Set(active.flatMap(\.forwardedPorts)).sorted()
    }

    // MARK: - VZVirtualMachineDelegate

    public func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        machineDidStop(finalState: .stopped)
    }

    public func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        fputs("fend: vm error: \(error.localizedDescription)\n", stderr)
        machineDidStop(finalState: .error)
    }

    // MARK: - Boot

    private var projectHash: String { FendPaths.projectHash(for: projectDir) }

    private var consoleLogURL: URL {
        paths.logsDir.appendingPathComponent(projectHash).appendingPathComponent("vm.log")
    }

    private func boot() async throws {
        // Fail fast before downloading Node/Bun if runtime isn't installed.
        try requireRuntime()

        // Both install into the shared tools directory if needed.
        _ = try resolveNodeRuntime(config: config, projectDir: projectDir, paths: paths)
        _ = try resolveBunRuntime(config: config, projectDir: projectDir, paths: paths)

        // Hold the shared runtime lock across readiness re-check, APFS rootfs
        // clone, and VZ configuration so a concurrent `fend setup --force`
        // cannot pair a new kernel with an old rootfs.
        let configuration = try RuntimeBootstrap.withReadLock(paths) {
            try requireRuntime()
            let disks = try createBootDirectory()
            try disks.populate(baseRootfs: paths.rootfsImagePath, token: authToken)
            return try makeConfiguration(
                kernel: paths.runtimeDir.appendingPathComponent("vmlinuz"),
                initrd: paths.runtimeDir.appendingPathComponent("initrd"),
                disks: disks
            )
        }
        try startConsoleLog()

        let machine = VZVirtualMachine(configuration: configuration, queue: vmQueue)
        let shouldStart = lock.withLock { () -> Bool in
            guard _state == .booting else { return false }
            self.machine = machine
            return true
        }
        guard shouldStart else { throw FendError.vmNotRunning }

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            vmQueue.async {
                machine.delegate = self
                machine.start { result in
                    switch result {
                    case .success where self.transition(from: .booting, to: .running):
                        continuation.resume()
                    case .success:
                        // Stopped while starting, when the machine can't be
                        // stopped yet.
                        machine.stop { _ in }
                        continuation.resume(throwing: FendError.vmNotRunning)
                    case .failure(let error):
                        continuation.resume(throwing: error)
                    }
                }
            }
        }
    }

    /// Throw unless the guest runtime is ready. It is never installed here: that
    /// takes minutes, while a client is waiting for the VM. The CLI does it.
    private func requireRuntime() throws {
        switch RuntimeBootstrap.status(of: paths) {
        case .ready:
            return
        case .missing:
            throw FendError.missingRuntime(
                "The guest runtime is not installed. Run `\(RuntimeBootstrap.setupCommand)`"
            )
        case .outdated(let found):
            // A daemon started before an upgrade still expects the old runtime.
            throw FendError.missingRuntime(
                "The guest runtime (\(found)) doesn't match this fend "
                    + "(version \(RuntimeManifest.runtimeVersion), schema \(RuntimeManifest.schemaVersion)). "
                    + "Run `\(RuntimeBootstrap.setupCommand)`, or `fend daemon stop` if you just upgraded fend"
            )
        }
    }

    private func createBootDirectory() throws -> BootDirectory {
        let directory = try BootDirectory.create(in: paths.projectStateDir(hash: projectHash))
        lock.withLock { bootDirectory = directory }

        // Lets the GC pass map the project hash back to a path.
        try key.canonicalPath.write(
            to: paths.projectPathFile(hash: projectHash), atomically: true, encoding: .utf8
        )
        return directory
    }

    private func makeConfiguration(
        kernel: URL,
        initrd: URL,
        disks: BootDirectory
    ) throws -> VZVirtualMachineConfiguration {
        let bootLoader = VZLinuxBootLoader(kernelURL: kernel)
        bootLoader.initialRamdiskURL = initrd
        // Every guest process can read the command line, so it only says that
        // authentication is required. The token itself is on the auth disk.
        bootLoader.commandLine = [
            "console=hvc0",
            "quiet",
            "fend.auth=1",
            "fend.epoch=\(Int(Date().timeIntervalSince1970))",
            "fend.cwd=\(Data(key.canonicalPath.utf8).base64EncodedString())",
        ].joined(separator: " ")

        let serialPort = VZVirtioConsoleDeviceSerialPortConfiguration()
        serialPort.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: consoleInput.fileHandleForReading,
            fileHandleForWriting: consoleOutput.fileHandleForWriting
        )

        let npmCache = Self.npmCacheDirectory(for: key, disks: disks, paths: paths)
        try FileManager.default.createDirectory(at: npmCache, withIntermediateDirectories: true)

        let configuration = VZVirtualMachineConfiguration()
        configuration.bootLoader = bootLoader
        configuration.cpuCount = max(config.vm.cpus, VZVirtualMachineConfiguration.minimumAllowedCPUCount)
        configuration.memorySize = max(
            try memoryBytes(), VZVirtualMachineConfiguration.minimumAllowedMemorySize
        )
        configuration.serialPorts = [serialPort]
        // The guest names disks in this order: /dev/vda, then /dev/vdb.
        configuration.storageDevices = [
            try blockDevice(disks.rootfs, readOnly: false),
            try blockDevice(disks.authDisk, readOnly: true),
        ]
        // Host credentials are never shared as files; `fend claude` passes its
        // token through the command's environment.
        configuration.directorySharingDevices = [
            sharedDirectory(projectDir, tag: "workspace", readOnly: false),
            sharedDirectory(npmCache, tag: "cache", readOnly: false),
            sharedDirectory(paths.toolsDir, tag: "tools", readOnly: true),
        ]
        configuration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
        configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        configuration.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]

        // With networking off the VM has no NIC at all, so not even guest root
        // can reach the network.
        if key.networkMode == .on {
            let network = VZVirtioNetworkDeviceConfiguration()
            network.attachment = VZNATNetworkDeviceAttachment()
            configuration.networkDevices = [network]
        }

        try configuration.validate()
        return configuration
    }

    /// Where the guest's npm cache lives on the host. The VMs of a project share
    /// one, except isolated VMs: theirs starts empty and is deleted with the boot
    /// directory, so they can neither pick up a poisoned cache nor leave secrets
    /// in the shared one.
    static func npmCacheDirectory(for key: VMKey, disks: BootDirectory, paths: FendPaths) -> URL {
        if key.isolated { return disks.npmCache }
        let project = URL(fileURLWithPath: key.canonicalPath, isDirectory: true)
        return paths.npmCacheDir(hash: FendPaths.projectHash(for: project))
    }

    /// Checked again here because the size comes from the project's config, and
    /// an overflow would crash the daemon together with every other VM.
    private func memoryBytes() throws -> UInt64 {
        let megabytes = config.vm.memoryMB
        let (bytes, overflow) = megabytes.multipliedReportingOverflow(by: 1024 * 1024)
        guard !overflow, VMConfig.memoryRangeMB.contains(megabytes) else {
            throw FendError.invalidConfig("vm.memory of \(megabytes)MB is out of range")
        }
        return bytes
    }

    private func blockDevice(_ url: URL, readOnly: Bool) throws -> VZVirtioBlockDeviceConfiguration {
        VZVirtioBlockDeviceConfiguration(
            attachment: try VZDiskImageStorageDeviceAttachment(url: url, readOnly: readOnly)
        )
    }

    private func sharedDirectory(_ url: URL, tag: String, readOnly: Bool) -> VZVirtioFileSystemDeviceConfiguration {
        let device = VZVirtioFileSystemDeviceConfiguration(tag: tag)
        device.share = VZSingleDirectoryShare(directory: VZSharedDirectory(url: url, readOnly: readOnly))
        return device
    }

    /// Append console output to a per-project log, so fendd diagnostics are
    /// available without mixing them into command output.
    private func startConsoleLog() throws {
        try FileManager.default.createDirectory(
            at: consoleLogURL.deletingLastPathComponent(), withIntermediateDirectories: true
        )
        let fd = open(consoleLogURL.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw FendError.connectionError(
                "could not open \(consoleLogURL.path): \(String(cString: strerror(errno)))"
            )
        }

        // Owned by the handler, so clearing the handler closes the log.
        let log = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        consoleOutput.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            guard !data.isEmpty else {
                handle.readabilityHandler = nil
                return
            }
            try? log.write(contentsOf: data)
        }
    }

    // MARK: - Shutdown

    private func shutDown(finalState: State) {
        if let machine = detachMachine(finalState: finalState) {
            let stopped = DispatchSemaphore(value: 0)
            vmQueue.async {
                machine.stop { _ in stopped.signal() }
            }
            if stopped.wait(timeout: .now() + .seconds(5)) == .timedOut {
                fputs("fend: VM for \(projectDir.lastPathComponent) did not stop within 5s\n", stderr)
            }
        }
        removeBootResources()
    }

    /// The machine stopped by itself. Called on `vmQueue`.
    private func machineDidStop(finalState: State) {
        _ = detachMachine(finalState: finalState)
        removeBootResources()
    }

    /// Mark the VM unusable, stop its forwarders and hand over the machine.
    private func detachMachine(finalState: State) -> VZVirtualMachine? {
        let (machine, forwarders) = lock.withLock { () -> (VZVirtualMachine?, [PortForwarder]) in
            defer {
                self.machine = nil
                self.forwarders = []
            }
            // Keep the state of an earlier stop or failure.
            switch _state {
            case .booting, .running, .paused: _state = finalState
            case .stopped, .error: break
            }
            return (self.machine, self.forwarders)
        }
        for forwarder in forwarders {
            forwarder.stop()
        }
        return machine
    }

    private func removeBootResources() {
        consoleOutput.fileHandleForReading.readabilityHandler = nil
        let directory = lock.withLock { () -> BootDirectory? in
            defer { bootDirectory = nil }
            return bootDirectory
        }
        directory?.remove()
    }

    @discardableResult
    private func transition(from old: State, to new: State) -> Bool {
        lock.withLock {
            guard _state == old else { return false }
            _state = new
            return true
        }
    }

    // MARK: - Vsock

    /// Connect to a guest port and send `preamble`, which must authenticate us.
    private func connect(toPort port: UInt32, sending preamble: Data) async throws -> VZVirtioSocketConnection {
        guard let machine = lock.withLock({ _state == .running ? self.machine : nil }) else {
            throw FendError.vmNotRunning
        }

        let connection: VZVirtioSocketConnection = try await withCheckedThrowingContinuation { continuation in
            vmQueue.async {
                guard let device = machine.socketDevices.first as? VZVirtioSocketDevice else {
                    continuation.resume(throwing: FendError.vmNotRunning)
                    return
                }
                device.connect(toPort: port) { result in
                    continuation.resume(with: result)
                }
            }
        }

        do {
            ignoreSIGPIPE(on: connection.fileDescriptor)
            try writeAllData(fd: connection.fileDescriptor, data: preamble)
        } catch {
            connection.close()
            throw error
        }
        return connection
    }
}

/// Make writes to a closed peer fail with EPIPE instead of killing the process.
func ignoreSIGPIPE(on socket: Int32) {
    var enabled: Int32 = 1
    setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
}
