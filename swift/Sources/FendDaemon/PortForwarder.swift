import Foundation
@preconcurrency import Virtualization
import FendCommon

private let guestConnectTimeout: TimeInterval = 15

/// Makes the ports a user asked for reachable on localhost while the guest
/// listens on them. Learns about listening ports from fendd's event stream
/// (vsock 1025) and relays each TCP connection through vsock 1026.
public final class PortForwarder: @unchecked Sendable {
    private static let reconnectDelay: TimeInterval = 1

    private let vm: VMInstance
    private let allowedPorts: Set<UInt16>

    /// Guards the mutable properties below.
    private let lock = NSLock()
    private var isStopped = false
    private var eventStream: VZVirtioSocketConnection?
    private var proxies: [UInt16: PortProxy] = [:]

    init(vm: VMInstance, allowedPorts: Set<UInt16>) {
        self.vm = vm
        self.allowedPorts = allowedPorts
    }

    /// Start forwarding in the background. Call at most once.
    func start() {
        guard !allowedPorts.isEmpty else { return }
        Thread.detachNewThread {
            self.monitorPorts()
        }
    }

    /// Close every listener and forwarded connection. Doesn't block, because it
    /// may run on the VM's queue.
    func stop() {
        let stopping = lock.withLock { () -> [PortProxy] in
            isStopped = true
            // Unblocks the read in `handleEvents`.
            if let eventStream {
                Darwin.shutdown(eventStream.fileDescriptor, SHUT_RDWR)
            }
            defer { proxies = [:] }
            return Array(proxies.values)
        }
        for proxy in stopping {
            proxy.stop()
        }
    }

    /// Guest ports currently reachable on localhost.
    var forwardedPorts: [UInt16] {
        lock.withLock { proxies.keys.sorted() }
    }

    // MARK: - Private

    private var shouldRun: Bool {
        vm.isUsable && !lock.withLock { isStopped }
    }

    private func monitorPorts() {
        let vm = self.vm
        while shouldRun {
            do {
                let stream = try runBlocking("port monitor", timeout: guestConnectTimeout) {
                    try await vm.openStream(port: vsockPortEvents)
                }
                try handleEvents(from: stream)
            } catch {
                logDebug("port monitor disconnected: \(error.localizedDescription)")
            }
            guard shouldRun else { return }
            Thread.sleep(forTimeInterval: Self.reconnectDelay)
        }
    }

    /// Handle events until `stop` is called or the stream fails. The guest
    /// starts by reporting the ports that are already open.
    private func handleEvents(from stream: VZVirtioSocketConnection) throws {
        lock.withLock { eventStream = stream }
        defer {
            // Forget the stream first, so `stop` can't touch a closed descriptor.
            lock.withLock { eventStream = nil }
            stream.close()
        }

        while shouldRun {
            let frame = try FramedMessage.read(from: stream.fileDescriptor)
            guard frame.type == .portEvent else { continue }
            let event = try JSONDecoder().decode(PortEvent.self, from: frame.payload)
            switch event.event {
            case .opened: openProxy(port: event.port)
            case .closed: closeProxy(port: event.port)
            }
        }
    }

    private func openProxy(port: UInt16) {
        guard allowedPorts.contains(port) else {
            logDebug("not forwarding vm:\(port)")
            return
        }
        lock.withLock {
            guard !isStopped, proxies[port] == nil else { return }
            do {
                proxies[port] = try PortProxy(port: port, vm: vm)
                logDebug("forwarding localhost:\(port) → vm:\(port)")
            } catch {
                logLine("fend: can't forward port \(port): \(error.localizedDescription)")
            }
        }
    }

    private func closeProxy(port: UInt16) {
        guard let proxy = lock.withLock({ proxies.removeValue(forKey: port) }) else { return }
        logDebug("stopped forwarding localhost:\(port)")
        proxy.stop()
    }
}

// MARK: - Logging

private func logLine(_ line: String) {
    // The terminal may be in raw mode when the VM runs inside the CLI.
    let newline = isatty(STDERR_FILENO) != 0 ? "\r\n" : "\n"
    fputs(line + newline, stderr)
}

private func logDebug(_ line: String) {
    guard isVerbose() else { return }
    logLine("debug \(line)")
}

private func isVerbose() -> Bool {
    let env = ProcessInfo.processInfo.environment
    return truthy(env["FEND_VERBOSE"]) || truthy(env["DEBUG"])
}

private func truthy(_ value: String?) -> Bool {
    guard let raw = value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
          !raw.isEmpty else {
        return false
    }
    return raw != "0" && raw != "false" && raw != "no" && raw != "off"
}

// MARK: - PortProxy

/// Listens on localhost:<port> and relays each connection to the same port in
/// the VM, until stopped.
private final class PortProxy: @unchecked Sendable {
    /// Every connection uses two sockets: the TCP client and the guest stream.
    private static let maxOpenSockets = 512

    private let port: UInt16
    private let vm: VMInstance
    private let listener: Int32
    private let acceptSource: DispatchSourceRead

    /// Guards the mutable properties below.
    private let lock = NSLock()
    private var isStopped = false
    /// Sockets `stop` has to shut down.
    private var openSockets: Set<Int32> = []

    init(port: UInt16, vm: VMInstance) throws {
        self.port = port
        self.vm = vm
        let listener = try listenOnLocalhost(port: port)
        self.listener = listener
        self.acceptSource = DispatchSource.makeReadSource(
            fileDescriptor: listener,
            queue: DispatchQueue(label: "sh.fend.port-proxy")
        )

        acceptSource.setEventHandler { [weak self] in
            self?.acceptClient()
        }
        // The descriptor must stay open until the source has let go of it.
        acceptSource.setCancelHandler {
            Darwin.close(listener)
        }
        acceptSource.resume()
    }

    func stop() {
        acceptSource.cancel()
        lock.withLock {
            isStopped = true
            for socket in openSockets {
                Darwin.shutdown(socket, SHUT_RDWR)
            }
        }
    }

    private func acceptClient() {
        let client = Darwin.accept(listener, nil, nil)
        guard client >= 0 else { return }
        // Accepted sockets inherit O_NONBLOCK from the listener.
        _ = fcntl(client, F_SETFL, 0)
        ignoreSIGPIPE(on: client)
        Thread.detachNewThread {
            self.serve(client)
        }
    }

    private func serve(_ client: Int32) {
        defer { Darwin.close(client) }
        guard track(client) else { return }
        defer { untrack(client) }

        let vm = self.vm
        let port = self.port
        do {
            let guest = try runBlocking("connecting to vm:\(port)", timeout: guestConnectTimeout) {
                try await vm.openPortForward(guestPort: port)
            }
            defer { guest.close() }
            let guestFd = guest.fileDescriptor
            guard track(guestFd) else { return }
            defer { untrack(guestFd) }

            relay(client, guestFd)
        } catch {
            logDebug("forwarding a connection to vm:\(port) failed: \(error.localizedDescription)")
        }
    }

    /// Register a socket for `stop`. Returns false if it must not be used.
    private func track(_ socket: Int32) -> Bool {
        lock.withLock {
            guard !isStopped, openSockets.count < Self.maxOpenSockets else { return false }
            openSockets.insert(socket)
            return true
        }
    }

    /// Must be called before closing the socket: the descriptor may be reused.
    private func untrack(_ socket: Int32) {
        lock.withLock { _ = openSockets.remove(socket) }
    }
}

/// Create a non-blocking listener that only this machine can reach.
private func listenOnLocalhost(port: UInt16) throws -> Int32 {
    func failure(_ operation: String) -> FendError {
        FendError.connectionError("\(operation): \(String(cString: strerror(errno)))")
    }

    let listener = socket(AF_INET, SOCK_STREAM, 0)
    guard listener >= 0 else { throw failure("socket") }

    var reuse: Int32 = 1
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))

    var address = sockaddr_in()
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = inet_addr("127.0.0.1")
    let bound = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }

    guard bound == 0, listen(listener, 16) == 0, fcntl(listener, F_SETFL, O_NONBLOCK) == 0 else {
        let error = failure("listen on localhost:\(port)")
        Darwin.close(listener)
        throw error
    }
    return listener
}

// MARK: - Bidirectional relay

/// Copy data both ways until both directions have finished.
private func relay(_ first: Int32, _ second: Int32) {
    let finished = DispatchSemaphore(value: 0)
    // A dedicated thread: relays block for as long as a connection is open and
    // would exhaust the global queue's thread pool.
    Thread.detachNewThread {
        copyData(from: first, to: second)
        finished.signal()
    }
    copyData(from: second, to: first)
    finished.wait()
}

/// Copy until end of file or an error, then pass the end of file on.
private func copyData(from source: Int32, to destination: Int32) {
    defer { Darwin.shutdown(destination, SHUT_WR) }
    var buffer = [UInt8](repeating: 0, count: 16384)
    while true {
        let count = Darwin.read(source, &buffer, buffer.count)
        if count < 0, errno == EINTR { continue }
        guard count > 0 else { return }
        do {
            try writeAllData(fd: destination, data: Data(buffer[..<count]))
        } catch {
            return
        }
    }
}
