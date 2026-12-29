import Darwin
import Foundation

/// Appends the guest's console output to a file of limited size.
///
/// The guest decides how much it prints, so its output goes through a pipe
/// instead of straight to the file. Once the file is full, output is still read,
/// so that the console never blocks, but dropped.
public final class ConsoleLog: @unchecked Sendable {
    /// Largest size of the file, including the notice.
    public static let defaultLimit = 4 * 1024 * 1024
    /// The most that a pipe holds.
    private static let bufferSize = 65536
    static let notice = Data("\n[fend: log size limit reached, further output is dropped]\n".utf8)

    /// Where the console has to write to.
    public let input: FileHandle

    private let file: Int32
    private let pipeOutput: Int32
    /// Guards everything below, and reading from the pipe.
    private let lock = NSLock()
    /// What may still be written, not counting the notice.
    private var remaining: Int
    private var isFull: Bool
    private var buffer = [UInt8](repeating: 0, count: ConsoleLog.bufferSize)

    public init(path: String, limit: Int = ConsoleLog.defaultLimit) throws {
        // Create the file ourselves, so that only this user can read it.
        let file = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { throw HelperError.posix("open \(path)") }
        var info = stat()
        var ends: [Int32] = [-1, -1]
        guard fstat(file, &info) == 0, pipe(&ends) == 0 else {
            let error = HelperError.posix("prepare \(path)")
            close(file)
            throw error
        }
        for end in ends { _ = fcntl(end, F_SETFD, FD_CLOEXEC) }
        // Only affects our end. `flush` must not wait for more output.
        _ = fcntl(ends[0], F_SETFL, O_NONBLOCK)

        self.file = file
        pipeOutput = ends[0]
        input = FileHandle(fileDescriptor: ends[1], closeOnDealloc: true)
        remaining = limit - Int(info.st_size) - ConsoleLog.notice.count
        // Filled up by an earlier run, which has left the notice.
        isFull = remaining < 0

        // Keeps `self`, and with it the console, open until `input` is closed
        // or the process exits.
        Thread.detachNewThread { self.copyUntilClosed() }
    }

    deinit {
        close(pipeOutput)
        close(file)
    }

    /// Save what the console has written so far. Call it before exiting.
    public func flush() {
        // The buffer holds as much as a pipe does, so one read is enough, and a
        // guest that keeps printing can't delay the exit.
        _ = copyAvailable()
    }

    private func copyUntilClosed() {
        var descriptor = pollfd(fd: pipeOutput, events: Int16(POLLIN), revents: 0)
        while true {
            if poll(&descriptor, 1, -1) < 0, errno != EINTR { return }
            guard copyAvailable() else { return }
        }
    }

    /// Copy one buffer of output, if there is any. Returns false once the
    /// console is closed.
    private func copyAvailable() -> Bool {
        lock.withLock {
            let count = read(pipeOutput, &buffer, ConsoleLog.bufferSize)
            if count < 0 { return errno == EAGAIN || errno == EINTR }
            guard count > 0 else { return false }
            append(Data(buffer[..<count]))
            return true
        }
    }

    private func append(_ data: Data) {
        guard !isFull else { return }
        let kept = data.prefix(remaining)
        remaining -= kept.count
        isFull = kept.count < data.count
        do {
            try writeAll(file, kept)
            if isFull { try writeAll(file, ConsoleLog.notice) }
        } catch {
            // For example because the disk is full. Don't make that any worse.
            isFull = true
        }
    }
}
