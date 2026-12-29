import Darwin
import Foundation

/// `sun_path` holds 104 bytes including the terminating zero.
let maxSocketPathLength = 103

// MARK: - Server

/// Listens on a Unix socket that only the current user can connect to.
public final class UnixSocketServer: @unchecked Sendable {
    public static let defaultMaxConnections = 64

    private let path: String
    /// Identifies the socket file we created, so `stop` never removes another one.
    private let file: stat
    private let acceptSource: DispatchSourceRead

    /// Start listening. `handler` runs on its own thread for each connection,
    /// and the connection is closed when it returns.
    public init(
        path: String,
        maxConnections: Int = UnixSocketServer.defaultMaxConnections,
        handler: @escaping @Sendable (Int32) -> Void
    ) throws {
        try UnixSocketServer.removeStaleSocket(at: path)
        let listener = try makeUnixSocket()
        var file = stat()
        do {
            let bound = try withSocketAddress(path) { bind(listener, $0, $1) }
            guard bound == 0 else { throw HelperError.posix("bind \(path)") }
            // Nobody can connect before listen(), so there is no window in which
            // the socket is reachable with looser permissions.
            guard chmod(path, 0o600) == 0, lstat(path, &file) == 0,
                  listen(listener, 16) == 0, fcntl(listener, F_SETFL, O_NONBLOCK) == 0
            else {
                let error = HelperError.posix("listen on \(path)")
                unlink(path)
                throw error
            }
        } catch {
            close(listener)
            throw error
        }
        self.path = path
        self.file = file

        let slots = ConnectionSlots(limit: maxConnections)
        let source = DispatchSource.makeReadSource(
            fileDescriptor: listener, queue: DispatchQueue(label: "sh.fend.vz-helper.accept")
        )
        source.setEventHandler {
            UnixSocketServer.acceptClient(from: listener, slots: slots, handler: handler)
        }
        // The descriptor must stay open until the source has let go of it.
        source.setCancelHandler { close(listener) }
        source.resume()
        acceptSource = source
    }

    deinit { stop() }

    /// Stop accepting connections and remove the socket file. Established
    /// connections continue. Safe to call repeatedly.
    public func stop() {
        acceptSource.cancel()
        var current = stat()
        if lstat(path, &current) == 0, current.st_dev == file.st_dev, current.st_ino == file.st_ino {
            unlink(path)
        }
    }

    private static func acceptClient(
        from listener: Int32, slots: ConnectionSlots, handler: @escaping @Sendable (Int32) -> Void
    ) {
        let client = accept(listener, nil, nil)
        guard client >= 0 else {
            // The connection stays pending, so retrying at once would spin.
            if errno == EMFILE || errno == ENFILE { usleep(100_000) }
            return
        }
        guard isCurrentUser(peerOf: client), slots.acquire() else {
            close(client)
            return
        }
        configureForRelay(client)
        Thread.detachNewThread {
            handler(client)
            close(client)
            slots.release()
        }
    }

    /// Remove what a crashed helper left behind, but nothing else.
    private static func removeStaleSocket(at path: String) throws {
        var info = stat()
        guard lstat(path, &info) == 0 else { return }
        guard info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == geteuid() else {
            throw HelperError("refusing to replace \(path): not a socket of this user")
        }
        if let fd = try? connectUnixSocket(path: path) {
            close(fd)
            throw HelperError("\(path) is in use by another process")
        }
        unlink(path)
    }
}

/// Bounds the number of simultaneous connections.
public final class ConnectionSlots: @unchecked Sendable {
    private let lock = NSLock()
    private var available: Int

    public init(limit: Int) {
        available = limit
    }

    /// Returns false if every slot is taken.
    public func acquire() -> Bool {
        lock.withLock {
            guard available > 0 else { return false }
            available -= 1
            return true
        }
    }

    public func release() {
        lock.withLock { available += 1 }
    }
}

// MARK: - Sockets

/// Connect to a Unix socket. The caller must close the returned descriptor.
public func connectUnixSocket(path: String) throws -> Int32 {
    let fd = try makeUnixSocket()
    do {
        let connected = try withSocketAddress(path) { connect(fd, $0, $1) }
        guard connected == 0 else { throw HelperError.posix("connect to \(path)") }
    } catch {
        close(fd)
        throw error
    }
    return fd
}

/// Whether the process at the other end of a Unix socket runs as our user.
public func isCurrentUser(peerOf socket: Int32) -> Bool {
    var uid: uid_t = 0
    var gid: gid_t = 0
    return getpeereid(socket, &uid, &gid) == 0 && uid == geteuid()
}

/// Make reads fail after `seconds` without data. Zero waits forever.
public func setReceiveTimeout(_ socket: Int32, seconds: Int) throws {
    var timeout = timeval(tv_sec: seconds, tv_usec: 0)
    let size = socklen_t(MemoryLayout<timeval>.size)
    guard setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, size) == 0 else {
        throw HelperError.posix("setsockopt")
    }
}

private func makeUnixSocket() throws -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw HelperError.posix("socket") }
    configureForRelay(fd)
    return fd
}

/// Close on exec, block, and report a closed peer as EPIPE instead of SIGPIPE.
private func configureForRelay(_ socket: Int32) {
    _ = fcntl(socket, F_SETFD, FD_CLOEXEC)
    _ = fcntl(socket, F_SETFL, fcntl(socket, F_GETFL) & ~O_NONBLOCK)
    var enabled: Int32 = 1
    setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
}

private func withSocketAddress(
    _ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32
) throws -> Int32 {
    let bytes = Array(path.utf8)
    guard !bytes.isEmpty, bytes.count <= maxSocketPathLength else {
        throw HelperError("invalid socket path '\(path)'")
    }
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    return withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
}

// MARK: - Reading and writing

public func writeAll(_ fd: Int32, _ data: Data) throws {
    try data.withUnsafeBytes { try writeBytes(fd, $0) }
}

private func writeBytes(_ fd: Int32, _ bytes: UnsafeRawBufferPointer) throws {
    var remaining = bytes[...]
    while !remaining.isEmpty {
        let count = write(fd, UnsafeRawBufferPointer(rebasing: remaining).baseAddress, remaining.count)
        if count < 0, errno == EINTR { continue }
        guard count > 0 else { throw HelperError.posix("write") }
        remaining = remaining.dropFirst(count)
    }
}

public func readExactly(_ fd: Int32, count: Int) throws -> Data {
    var data = Data()
    var buffer = [UInt8](repeating: 0, count: count)
    while data.count < count {
        let received = read(fd, &buffer, count - data.count)
        if received < 0, errno == EINTR { continue }
        guard received >= 0 else { throw HelperError.posix("read") }
        guard received > 0 else { throw HelperError("connection closed early") }
        data.append(contentsOf: buffer[..<received])
    }
    return data
}

// MARK: - Relay

/// Copy data both ways until both directions have finished. Blocks the caller,
/// and doesn't close either socket.
///
/// `owner` is kept alive meanwhile: a `VZVirtioSocketConnection` closes its
/// descriptor when it is deallocated.
public func relay(_ first: Int32, _ second: Int32, retaining owner: AnyObject? = nil) {
    configureForRelay(first)
    configureForRelay(second)
    withExtendedLifetime(owner) {
        let finished = DispatchSemaphore(value: 0)
        // A dedicated thread: relays block for as long as a connection is open
        // and would exhaust the global queue's thread pool.
        Thread.detachNewThread {
            copyBytes(from: first, to: second)
            finished.signal()
        }
        copyBytes(from: second, to: first)
        finished.wait()
    }
}

/// Copy until end of file or an error, then pass the end of file on.
private func copyBytes(from source: Int32, to destination: Int32) {
    let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: 65536, alignment: 1)
    defer {
        buffer.deallocate()
        shutdown(destination, SHUT_WR)
    }
    while true {
        let count = read(source, buffer.baseAddress, buffer.count)
        if count < 0, errno == EINTR { continue }
        guard count > 0 else { return }
        do {
            try writeBytes(destination, UnsafeRawBufferPointer(rebasing: buffer[..<count]))
        } catch {
            // Nobody will read the rest, so don't leave the sender blocked.
            shutdown(source, SHUT_RD)
            return
        }
    }
}
