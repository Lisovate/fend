import Foundation
import FendCommon

// MARK: - Signal forwarding

/// Holds the active connection fd so signal handlers can reach the running
/// command.
final class SignalState: @unchecked Sendable {
    static let shared = SignalState()

    private let lock = NSLock()
    private var _fd: Int32 = -1
    /// Retained because a released source stops delivering signals.
    private var sources: [DispatchSourceSignal] = []

    var fd: Int32 {
        get { lock.withLock { _fd } }
        set { lock.withLock { _fd = newValue } }
    }

    /// Forward Ctrl+C and, on a terminal, window size changes for the rest of
    /// the process. Ctrl+C exits if no command is running. Call at most once.
    func startForwarding(isTTY: Bool) {
        handle(SIGINT) { fd in
            guard fd >= 0 else { Foundation.exit(130) }
            sendSignal(SIGINT, to: fd)
        }
        if isTTY {
            handle(SIGWINCH) { fd in
                if fd >= 0 { sendWindowSize(to: fd) }
            }
        }
    }

    private func handle(_ number: Int32, _ action: @escaping (Int32) -> Void) {
        signal(number, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
        source.setEventHandler { action(self.fd) }
        source.resume()
        lock.withLock { sources.append(source) }
    }
}

// MARK: - Terminal helpers

/// Save and restore terminal state for raw mode.
var savedTermios = termios()
private var rawModeEnabled = false
private var fatalSignalHandlersInstalled = false

private let atexitRestore: @convention(c) () -> Void = {
    if rawModeEnabled {
        tcsetattr(STDIN_FILENO, TCSANOW, &savedTermios)
        rawModeEnabled = false
    }
}

private let fatalSignalRestore: @convention(c) (Int32) -> Void = { sig in
    if rawModeEnabled {
        tcsetattr(STDIN_FILENO, TCSANOW, &savedTermios)
        rawModeEnabled = false
    }
    // Re-raise so the process dies with the original signal, not exit(0).
    signal(sig, SIG_DFL)
    raise(sig)
}

func enableRawMode() {
    tcgetattr(STDIN_FILENO, &savedTermios)
    var raw = savedTermios
    cfmakeraw(&raw)
    tcsetattr(STDIN_FILENO, TCSANOW, &raw)
    rawModeEnabled = true

    if !fatalSignalHandlersInstalled {
        atexit(atexitRestore)
        for sig in [SIGTERM, SIGHUP, SIGQUIT, SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGPIPE] {
            signal(sig, fatalSignalRestore)
        }
        fatalSignalHandlersInstalled = true
    }
}

func restoreTerminal() {
    if rawModeEnabled {
        tcsetattr(STDIN_FILENO, TCSANOW, &savedTermios)
        rawModeEnabled = false
    }
}

/// Write a host-side status line while respecting raw terminal mode.
/// In raw mode `\n` does not imply carriage return, which makes status output
/// staircase across the terminal. Guest stdout/stderr is relayed unchanged.
func writeStatusLine(_ line: String) {
    let newline = rawModeEnabled ? "\r\n" : "\n"
    fputs(line + newline, stderr)
}

/// Get the current terminal window size.
func getWindowSize() -> (rows: UInt16, cols: UInt16) {
    var ws = winsize()
    if ioctl(STDOUT_FILENO, UInt(TIOCGWINSZ), &ws) == 0 {
        return (ws.ws_row, ws.ws_col)
    }
    return (24, 80)
}

/// Send a WindowSize frame to the given fd.
func sendWindowSize(to fd: Int32) {
    let (rows, cols) = getWindowSize()
    let msg = WindowSize(id: 1, rows: rows, cols: cols)
    if let payload = try? JSONEncoder().encode(msg) {
        try? FramedMessage(type: .windowSize, payload: payload).write(to: fd)
    }
}

// MARK: - Stdin/Signal helpers

/// Sends stdin to a running command on a background thread.
///
/// Stops promptly even while no input is available. A thread left blocked in
/// read() would swallow the answer to the next prompt or the next command's
/// input.
final class StdinForwarder: @unchecked Sendable {
    private let input: Int32
    private let output: Int32
    /// Closing the write end wakes the thread.
    private let wakeup = Pipe()
    private let finished = DispatchSemaphore(value: 0)

    init(to output: Int32, from input: Int32 = STDIN_FILENO) {
        self.input = input
        self.output = output
        Thread.detachNewThread {
            self.forward()
            self.finished.signal()
        }
    }

    /// Stop and wait for the thread to let go of both descriptors. Call once.
    func stop() {
        try? wakeup.fileHandleForWriting.close()
        finished.wait()
    }

    private func forward() {
        var buffer = [UInt8](repeating: 0, count: 8192)
        while waitForInput() {
            let count = Darwin.read(input, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            // Empty data tells the guest that stdin has ended.
            let chunk = Data(buffer[..<max(count, 0)])
            guard send(chunk), count > 0 else { return }
        }
    }

    /// Returns false once `stop` was called. Uses select() because poll()
    /// doesn't support terminals on macOS.
    private func waitForInput() -> Bool {
        let wakeupFd = wakeup.fileHandleForReading.fileDescriptor
        while true {
            var readable = fd_set()
            readable.insert(input)
            readable.insert(wakeupFd)
            if select(max(input, wakeupFd) + 1, &readable, nil, nil, nil) >= 0 {
                return !readable.contains(wakeupFd)
            }
            // read() reports any error other than an interruption.
            if errno != EINTR { return true }
        }
    }

    private func send(_ data: Data) -> Bool {
        do {
            let payload = try JSONEncoder().encode(InputData(id: 1, data: data))
            try FramedMessage(type: .inputData, payload: payload).write(to: output)
            return true
        } catch {
            return false
        }
    }
}

/// Swift doesn't import the FD_SET and FD_ISSET macros. Descriptors must be
/// below FD_SETSIZE (1024).
private extension fd_set {
    mutating func insert(_ fd: Int32) {
        withUnsafeMutableBytes(of: &self) { bytes in
            bytes[Int(fd / 8)] |= UInt8(1) << UInt8(fd % 8)
        }
    }

    func contains(_ fd: Int32) -> Bool {
        withUnsafeBytes(of: self) { bytes in
            bytes[Int(fd / 8)] & (UInt8(1) << UInt8(fd % 8)) != 0
        }
    }
}

/// Send a ForwardSignal frame to the given fd.
func sendSignal(_ sig: Int32, to fd: Int32) {
    let msg = ForwardSignal(id: 1, signal: sig)
    if let payload = try? JSONEncoder().encode(msg) {
        try? FramedMessage(type: .forwardSignal, payload: payload).write(to: fd)
    }
}

/// Read output frames from fd and write to stdout/stderr. Returns exit code.
func relayOutput(
    from fd: Int32,
    onNetworkEvent: (NetworkEvent) -> Void = { _ in }
) throws -> Int32 {
    while true {
        let frame = try FramedMessage.read(from: fd)
        switch frame.type {
        case .outputData:
            let output = try JSONDecoder().decode(OutputData.self, from: frame.payload)
            switch output.stream {
            case .stdout: FileHandle.standardOutput.write(output.data)
            case .stderr: FileHandle.standardError.write(output.data)
            }
        case .exitStatus:
            let status = try JSONDecoder().decode(ExitStatus.self, from: frame.payload)
            return status.code
        case .networkEvent:
            let event = try JSONDecoder().decode(NetworkEvent.self, from: frame.payload)
            onNetworkEvent(event)
        case .daemonError:
            let err = try JSONDecoder().decode(DaemonErrorMsg.self, from: frame.payload)
            TerminalUI.error(err.message)
            return 1
        default:
            break
        }
    }
}
