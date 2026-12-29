import Foundation
@preconcurrency import Virtualization
import FendCommon

/// Authenticated connection to fendd's command port. Runs one command; closing
/// it before the command exits makes fendd kill the command.
public final class GuestConnection {
    private static let readyTimeoutMs: Int32 = 10_000

    private let connection: VZVirtioSocketConnection

    public var fd: Int32 { connection.fileDescriptor }

    private init(connection: VZVirtioSocketConnection) {
        self.connection = connection
    }

    /// Connect, authenticate and wait until fendd is ready for a command.
    public static func open(to vm: VMInstance) async throws -> GuestConnection {
        let guest = GuestConnection(connection: try await vm.openStream(port: vsockPort))
        do {
            try guest.waitForReady()
            return guest
        } catch {
            guest.close()
            throw error
        }
    }

    public func sendCommand(
        cmd: String,
        args: [String],
        env: [String: String],
        cwd: String,
        tty: Bool
    ) throws {
        let command = ExecuteCommand(id: 1, cmd: cmd, args: args, env: env, cwd: cwd, tty: tty)
        let payload = try JSONEncoder().encode(command)
        try FramedMessage(type: .executeCommand, payload: payload).write(to: fd)
    }

    public func close() {
        connection.close()
    }

    /// fendd replies as soon as it accepts the token, and hangs up otherwise.
    private func waitForReady() throws {
        var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        var ready: Int32
        repeat {
            ready = poll(&descriptor, 1, Self.readyTimeoutMs)
        } while ready < 0 && errno == EINTR
        guard ready > 0 else {
            throw FendError.timeout("no reply from the guest agent")
        }

        let frame = try FramedMessage.read(from: fd)
        guard frame.type == .ready else {
            throw FendError.protocolError("expected Ready from the guest agent, got type \(frame.type.rawValue)")
        }
    }
}
