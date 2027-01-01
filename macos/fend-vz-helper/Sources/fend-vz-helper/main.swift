import Darwin
import FendVzCore
import Foundation
@preconcurrency import Virtualization

// Runs one Linux VM until it stops, a signal arrives or standard input closes.
// Standard output carries only the "ready" event; everything else goes to stderr.

private func logError(_ message: String) {
    try? writeAll(STDERR_FILENO, Data("fend-vz-helper: \(message)\n".utf8))
}

/// Carries a framework object to another thread. The user must make sure that
/// this is safe for the object in question.
private struct UncheckedBox<Value>: @unchecked Sendable {
    let value: Value
}

// MARK: - VM configuration

private func makeConfiguration(
    _ config: HelperConfig, consoleLog: ConsoleLog?
) throws -> VZVirtualMachineConfiguration {
    let bootLoader = VZLinuxBootLoader(kernelURL: URL(fileURLWithPath: config.kernelPath))
    bootLoader.initialRamdiskURL = URL(fileURLWithPath: config.initrdPath)
    bootLoader.commandLine = config.cmdline

    let configuration = VZVirtualMachineConfiguration()
    configuration.bootLoader = bootLoader
    configuration.cpuCount = config.cpus
    configuration.memorySize = config.memoryBytes
    // The guest names disks in this order and boots from /dev/vda. It finds the
    // other disks by their identifiers.
    var disks = [
        try blockDevice(config.rootfsPath, identifier: "fend-root", readOnly: false),
        try blockDevice(config.authImgPath, identifier: "fend-auth", readOnly: true),
    ]
    if let dataDiskPath = config.dataDiskPath {
        disks.append(try blockDevice(dataDiskPath, identifier: "fend-data", readOnly: false))
    }
    configuration.storageDevices = disks
    configuration.directorySharingDevices = config.shares.map { share in
        let device = VZVirtioFileSystemDeviceConfiguration(tag: share.tag)
        let directory = VZSharedDirectory(url: URL(fileURLWithPath: share.hostPath), readOnly: share.readOnly)
        device.share = VZSingleDirectoryShare(directory: directory)
        return device
    }
    configuration.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    configuration.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    if let consoleLog {
        let port = VZVirtioConsoleDeviceSerialPortConfiguration()
        port.attachment = VZFileHandleSerialPortAttachment(
            fileHandleForReading: nil, fileHandleForWriting: consoleLog.input
        )
        configuration.serialPorts = [port]
    }

    // In every other mode the VM has no NIC at all, so not even guest root can
    // reach the network.
    if config.attachesNetworkDevice {
        let network = VZVirtioNetworkDeviceConfiguration()
        network.attachment = VZNATNetworkDeviceAttachment()
        configuration.networkDevices = [network]
    }

    try configuration.validate()
    return configuration
}

/// The guest sees `identifier` as the disk's serial.
private func blockDevice(
    _ path: String, identifier: String, readOnly: Bool
) throws -> VZVirtioBlockDeviceConfiguration {
    let device = VZVirtioBlockDeviceConfiguration(
        attachment: try VZDiskImageStorageDeviceAttachment(url: URL(fileURLWithPath: path), readOnly: readOnly)
    )
    if #available(macOS 14.0, *) {
        device.blockDeviceIdentifier = identifier
    }
    return device
}

// MARK: - Guest to host

/// Relays every guest connection to one vsock port to a Unix socket.
private final class GuestBridge: NSObject, VZVirtioSocketListenerDelegate, @unchecked Sendable {
    private let hostSocket: String
    // The guest is untrusted and must not be able to use up our threads.
    private let slots = ConnectionSlots(limit: 128)

    init(hostSocket: String) {
        self.hostSocket = hostSocket
    }

    func listener(
        _ listener: VZVirtioSocketListener,
        shouldAcceptNewConnection connection: VZVirtioSocketConnection,
        from socketDevice: VZVirtioSocketDevice
    ) -> Bool {
        guard slots.acquire() else { return false }
        let guest = UncheckedBox(value: connection)
        Thread.detachNewThread {
            self.serve(guest.value)
            self.slots.release()
        }
        return true
    }

    private func serve(_ guest: VZVirtioSocketConnection) {
        defer { guest.close() }
        do {
            let host = try connectUnixSocket(path: hostSocket)
            defer { close(host) }
            relay(host, guest.fileDescriptor, retaining: guest)
        } catch {
            logError("guest connection dropped: \(error.localizedDescription)")
        }
    }
}

// MARK: - Host to guest

/// Hands the result of a connection attempt from the VM's queue to a waiting thread.
private final class PendingConnection: @unchecked Sendable {
    private let lock = NSLock()
    private let completed = DispatchSemaphore(value: 0)
    private var result: Result<VZVirtioSocketConnection, Error>?
    private var isAbandoned = false

    func complete(_ result: Result<VZVirtioSocketConnection, Error>) {
        let isLate = lock.withLock { () -> Bool in
            if !isAbandoned { self.result = result }
            return isAbandoned
        }
        if isLate { (try? result.get())?.close() }
        completed.signal()
    }

    func wait(seconds: Int) throws -> VZVirtioSocketConnection {
        _ = completed.wait(timeout: .now() + .seconds(seconds))
        let result = lock.withLock { () -> Result<VZVirtioSocketConnection, Error>? in
            isAbandoned = true
            return self.result
        }
        guard let result else { throw HelperError("guest did not answer within \(seconds)s") }
        return try result.get()
    }
}

// MARK: - VM

/// Owns the VM. Everything mutable is only used on `queue`.
private final class VirtualMachine: NSObject, VZVirtualMachineDelegate, @unchecked Sendable {
    private let config: HelperConfig
    private let queue: DispatchQueue
    private let machine: VZVirtualMachine
    private let consoleLog: ConsoleLog?
    private var signalSources: [DispatchSourceSignal] = []
    /// Listeners don't retain their delegates, so both are kept here.
    private var bridges: [(listener: VZVirtioSocketListener, delegate: GuestBridge)] = []
    private var server: UnixSocketServer?
    /// Set once the VM is being stopped.
    private var exitCode: Int32?

    init(_ config: HelperConfig) throws {
        let queue = DispatchQueue(label: "sh.fend.vz-helper.vm")
        let consoleLog = try config.consoleLogPath.map { try ConsoleLog(path: $0) }
        let configuration = try makeConfiguration(config, consoleLog: consoleLog)
        self.config = config
        self.queue = queue
        self.consoleLog = consoleLog
        self.machine = VZVirtualMachine(configuration: configuration, queue: queue)
        super.init()
    }

    /// Exit without losing the last output of the guest.
    private func exitProcess(_ code: Int32) -> Never {
        consoleLog?.flush()
        exit(code)
    }

    /// Start the VM. The process exits when it stops.
    func start(stopWhenInputCloses: Bool) {
        for number in [SIGINT, SIGTERM] {
            Darwin.signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler { self.stop(exitCode: 0, reason: "received signal \(number)") }
            source.resume()
            signalSources.append(source)
        }
        if stopWhenInputCloses {
            Thread.detachNewThread {
                var buffer = [UInt8](repeating: 0, count: 4096)
                while true {
                    let count = read(STDIN_FILENO, &buffer, buffer.count)
                    if count == 0 || (count < 0 && errno != EINTR) { break }
                }
                self.queue.async { self.stop(exitCode: 0, reason: "standard input closed") }
            }
        }
        queue.async {
            // Already stopped by a signal or a closed standard input.
            guard self.exitCode == nil else { return }
            self.machine.delegate = self
            self.machine.start { self.didStart($0) }
        }
    }

    func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        stop(exitCode: 0, reason: "guest stopped")
    }

    func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: Error) {
        stop(exitCode: 1, reason: "VM failed: \(error.localizedDescription)")
    }

    private func didStart(_ result: Result<Void, Error>) {
        if let exitCode {
            // Asked to stop while starting, when the machine can't be stopped yet.
            guard case .success = result else { exitProcess(exitCode) }
            machine.stop { _ in self.exitProcess(exitCode) }
            return
        }
        do {
            try result.get()
            try openSockets()
            try writeAll(STDOUT_FILENO, Data("{\"event\":\"ready\"}\n".utf8))
        } catch {
            stop(exitCode: 1, reason: "could not start: \(error.localizedDescription)")
        }
    }

    private func openSockets() throws {
        guard let device = machine.socketDevices.first as? VZVirtioSocketDevice else {
            throw HelperError("VM has no vsock device")
        }
        for spec in config.bridges {
            let bridge = GuestBridge(hostSocket: spec.hostUnixSock)
            let listener = VZVirtioSocketListener()
            listener.delegate = bridge
            device.setSocketListener(listener, forPort: spec.vsockPort)
            bridges.append((listener, bridge))
        }
        server = try UnixSocketServer(path: config.vsockConnectSock) { self.serve($0) }
    }

    /// Stop the VM and exit. Only the first call counts.
    private func stop(exitCode: Int32, reason: String) {
        guard self.exitCode == nil else { return }
        self.exitCode = exitCode
        logError(reason)
        server?.stop()

        // Exiting ends the VM too, so don't wait forever for it to stop.
        DispatchQueue.global().asyncAfter(deadline: .now() + 5) { self.exitProcess(exitCode) }
        if machine.canStop {
            machine.stop { _ in self.exitProcess(exitCode) }
        } else if machine.state != .starting {
            exitProcess(exitCode)
        }
        // Otherwise `didStart` finishes the job.
    }

    // MARK: vsock_connect_sock

    /// Serve one client. Runs on the connection's own thread.
    private func serve(_ client: Int32) {
        let guest: VZVirtioSocketConnection
        do {
            // A silent client must not hold its slot forever.
            try setReceiveTimeout(client, seconds: 5)
            let port = try ConnectFrame.decodeRequest(readExactly(client, count: ConnectFrame.requestSize))
            try setReceiveTimeout(client, seconds: 0)
            guest = try connectToGuest(port: port)
        } catch {
            try? writeAll(client, ConnectFrame.encodeFailure(error.localizedDescription))
            return
        }
        defer { guest.close() }
        guard (try? writeAll(client, ConnectFrame.success)) != nil else { return }
        relay(client, guest.fileDescriptor, retaining: guest)
    }

    private func connectToGuest(port: UInt32) throws -> VZVirtioSocketConnection {
        let pending = PendingConnection()
        queue.async {
            guard self.machine.state == .running,
                  let device = self.machine.socketDevices.first as? VZVirtioSocketDevice
            else {
                pending.complete(.failure(HelperError("VM is not running")))
                return
            }
            device.connect(toPort: port) { pending.complete($0) }
        }
        return try pending.wait(seconds: 10)
    }
}

// MARK: - Entry point

/// Every relayed connection takes two descriptors; the default limit is 256.
private func raiseDescriptorLimit() {
    var limit = rlimit()
    guard getrlimit(RLIMIT_NOFILE, &limit) == 0 else { return }
    limit.rlim_cur = max(limit.rlim_cur, min(limit.rlim_max, 8192))
    setrlimit(RLIMIT_NOFILE, &limit)
}

private func loadConfig(_ arguments: [String]) throws -> (config: HelperConfig, watchInput: Bool) {
    switch arguments.count {
    case 0:
        let input = try HelperConfig.load(standardInput: STDIN_FILENO)
        return (input.config, input.staysOpen)
    case 2 where arguments[0] == "--config":
        return (try HelperConfig.load(path: arguments[1]), isPipe(STDIN_FILENO))
    default:
        throw HelperError("usage: fend-vz-helper [--config <path>]  (default: JSON on standard input)")
    }
}

signal(SIGPIPE, SIG_IGN)
raiseDescriptorLimit()
do {
    let (config, watchInput) = try loadConfig(Array(CommandLine.arguments.dropFirst()))
    // Kept alive by the event handlers it installs.
    try VirtualMachine(config).start(stopWhenInputCloses: watchInput)
} catch {
    logError(error.localizedDescription)
    exit(1)
}
dispatchMain()
