import Darwin
import Foundation

public struct HelperError: LocalizedError, Equatable, Sendable {
    public let message: String

    public init(_ message: String) {
        self.message = message
    }

    /// Describe a failed system call. Call it before anything can change `errno`.
    static func posix(_ operation: String) -> HelperError {
        HelperError("\(operation): \(String(cString: strerror(errno)))")
    }

    public var errorDescription: String? { message }
}

public enum NetworkMode: String, Codable, Sendable {
    /// No network device.
    case off
    /// No network device; the guest reaches the host's proxy over vsock.
    case proxy
    /// A NAT network device.
    case direct
}

public struct ShareSpec: Codable, Equatable, Sendable {
    public var tag: String
    public var hostPath: String
    public var readOnly: Bool

    enum CodingKeys: String, CodingKey {
        case tag
        case hostPath = "host_path"
        case readOnly = "read_only"
    }
}

/// Connections the guest makes to `vsockPort` are relayed to `hostUnixSock`.
public struct BridgeSpec: Codable, Equatable, Sendable {
    public var vsockPort: UInt32
    public var hostUnixSock: String

    enum CodingKeys: String, CodingKey {
        case vsockPort = "vsock_port"
        case hostUnixSock = "host_unix_sock"
    }
}

public struct HelperConfig: Codable, Equatable, Sendable {
    public var kernelPath: String
    public var initrdPath: String
    public var rootfsPath: String
    public var authImgPath: String
    /// A writable disk for the workspace or for staged changes.
    public var dataDiskPath: String?
    public var cmdline: String
    public var cpus: Int
    public var memoryMiB: Int
    public var shares: [ShareSpec]
    public var network: NetworkMode
    public var vsockConnectSock: String
    public var egressPort: UInt32?
    public var egressBridgeSock: String?
    public var extraBridges: [BridgeSpec]
    public var consoleLogPath: String?

    enum CodingKeys: String, CodingKey {
        case kernelPath = "kernel_path"
        case initrdPath = "initrd_path"
        case rootfsPath = "rootfs_path"
        case authImgPath = "auth_img_path"
        case dataDiskPath = "data_disk_path"
        case cmdline
        case cpus
        case memoryMiB = "memory_mib"
        case shares
        case network
        case vsockConnectSock = "vsock_connect_sock"
        case egressPort = "egress_port"
        case egressBridgeSock = "egress_bridge_sock"
        case extraBridges = "extra_bridges"
        case consoleLogPath = "console_log_path"
    }

    /// The only place that decides whether the VM gets a network device.
    public var attachesNetworkDevice: Bool { network == .direct }

    public var memoryBytes: UInt64 { UInt64(memoryMiB) * 1024 * 1024 }

    /// Every guest-to-host bridge, including the egress bridge.
    public var bridges: [BridgeSpec] {
        guard let egressPort, let egressBridgeSock else { return extraBridges }
        return [BridgeSpec(vsockPort: egressPort, hostUnixSock: egressBridgeSock)] + extraBridges
    }
}

// MARK: - Validation

extension HelperConfig {
    public static let maxShares = 16

    public func validate() throws {
        guard (1...64).contains(cpus) else {
            throw HelperError("cpus must be between 1 and 64, got \(cpus)")
        }
        guard (256...65536).contains(memoryMiB) else {
            throw HelperError("memory_mib must be between 256 and 65536, got \(memoryMiB)")
        }

        try Self.checkPath(kernelPath, "kernel_path")
        try Self.checkPath(initrdPath, "initrd_path")
        try Self.checkPath(rootfsPath, "rootfs_path")
        try Self.checkPath(authImgPath, "auth_img_path")
        if let dataDiskPath {
            try Self.checkPath(dataDiskPath, "data_disk_path")
        }
        try Self.checkSocketPath(vsockConnectSock, "vsock_connect_sock")
        if let consoleLogPath {
            try Self.checkPath(consoleLogPath, "console_log_path")
        }

        // No share is required: with `fend.storage=persistent-disk` the workspace
        // is on the data disk. In other modes the guest itself refuses to boot
        // without a workspace share.
        guard shares.count <= Self.maxShares else {
            throw HelperError("at most \(Self.maxShares) shares are allowed, got \(shares.count)")
        }
        var tags = Set<String>()
        for share in shares {
            guard Self.isValidTag(share.tag) else {
                throw HelperError("share tag '\(share.tag)' must be 1 to 32 characters of [a-zA-Z0-9_-]")
            }
            guard tags.insert(share.tag).inserted else {
                throw HelperError("duplicate share tag '\(share.tag)'")
            }
            try Self.checkPath(share.hostPath, "host_path of share '\(share.tag)'")
        }

        guard (egressPort == nil) == (egressBridgeSock == nil) else {
            throw HelperError("egress_port and egress_bridge_sock must be set together")
        }
        switch network {
        case .off where egressPort != nil:
            throw HelperError("network 'off' does not allow an egress bridge")
        case .proxy where egressPort == nil:
            throw HelperError("network 'proxy' requires egress_port and egress_bridge_sock")
        case .off, .proxy, .direct:
            break
        }

        var ports = Set<UInt32>()
        for bridge in bridges {
            try checkVsockPort(bridge.vsockPort)
            guard ports.insert(bridge.vsockPort).inserted else {
                throw HelperError("duplicate bridge vsock port \(bridge.vsockPort)")
            }
            try Self.checkSocketPath(bridge.hostUnixSock, "host socket of vsock port \(bridge.vsockPort)")
        }
    }

    /// The guest applies the same rule, as it turns tags into directory names.
    private static func isValidTag(_ tag: String) -> Bool {
        (1...32).contains(tag.utf8.count) && tag.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "A")...UInt8(ascii: "Z"),
                 UInt8(ascii: "0")...UInt8(ascii: "9"),
                 UInt8(ascii: "_"), UInt8(ascii: "-"):
                return true
            default:
                return false
            }
        }
    }

    private static func checkPath(_ path: String, _ name: String) throws {
        guard path.hasPrefix("/"), !path.utf8.contains(0) else {
            throw HelperError("\(name) must be an absolute path, got '\(path)'")
        }
    }

    private static func checkSocketPath(_ path: String, _ name: String) throws {
        try checkPath(path, name)
        guard path.utf8.count <= maxSocketPathLength else {
            throw HelperError("\(name) is longer than \(maxSocketPathLength) bytes: '\(path)'")
        }
    }
}

private func checkVsockPort(_ port: UInt32) throws {
    // UInt32.max is VMADDR_PORT_ANY.
    guard port != 0, port != .max else {
        throw HelperError("invalid vsock port \(port)")
    }
}

// MARK: - Loading

extension HelperConfig {
    public static let maxEncodedSize = 1 << 20

    public static func decode(_ data: Data) throws -> HelperConfig {
        let config: HelperConfig
        do {
            config = try JSONDecoder().decode(HelperConfig.self, from: data)
        } catch {
            // `localizedDescription` doesn't say which field is wrong.
            throw HelperError("cannot decode config: \(error)")
        }
        try config.validate()
        return config
    }

    public static func load(path: String) throws -> HelperConfig {
        let fd = open(path, O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw HelperError.posix("open \(path)") }
        defer { close(fd) }
        return try decode(readEncoded(from: fd, stopAtNewline: false).data)
    }

    /// Read the config from standard input.
    ///
    /// On a pipe the config is a single line. The writer then keeps the pipe
    /// open, and closing it later (or dying) means the VM must stop; `staysOpen`
    /// tells the caller to watch for that. A config that ends without a newline
    /// has already used up the end of file, so there is nothing left to watch.
    public static func load(standardInput fd: Int32) throws -> (config: HelperConfig, staysOpen: Bool) {
        let input = try readEncoded(from: fd, stopAtNewline: isPipe(fd))
        return (try decode(input.data), input.foundNewline)
    }

    private static func readEncoded(
        from fd: Int32, stopAtNewline: Bool
    ) throws -> (data: Data, foundNewline: Bool) {
        var data = Data()
        var chunk = [UInt8](repeating: 0, count: 65536)
        while true {
            let count = read(fd, &chunk, chunk.count)
            if count < 0, errno == EINTR { continue }
            guard count >= 0 else { throw HelperError.posix("read config") }
            if count == 0 { return (data, false) }

            let newline = stopAtNewline ? chunk[..<count].firstIndex(of: 0x0A) : nil
            data.append(contentsOf: chunk[..<(newline ?? count)])
            guard data.count <= maxEncodedSize else {
                throw HelperError("config is larger than \(maxEncodedSize) bytes")
            }
            if newline != nil { return (data, true) }
        }
    }
}

/// Whether something at the other end can close `fd`.
public func isPipe(_ fd: Int32) -> Bool {
    var info = stat()
    guard fstat(fd, &info) == 0 else { return false }
    let type = info.st_mode & S_IFMT
    return type == S_IFIFO || type == S_IFSOCK
}

// MARK: - vsock_connect_sock framing

/// Opens every connection to `vsock_connect_sock`.
///
/// The client sends the guest port as a big-endian UInt32. The helper answers
/// `0x00`, after which the socket is a raw byte stream to the guest, or `0x01`
/// with a UInt16 big-endian length and a UTF-8 message, and hangs up.
public enum ConnectFrame {
    public static let requestSize = 4
    public static let success = Data([0x00])

    public static func encodeRequest(port: UInt32) -> Data {
        withUnsafeBytes(of: port.bigEndian) { Data($0) }
    }

    public static func decodeRequest(_ data: Data) throws -> UInt32 {
        guard data.count == requestSize else {
            throw HelperError("connect request must be \(requestSize) bytes, got \(data.count)")
        }
        let port = data.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        try checkVsockPort(port)
        return port
    }

    public static func encodeFailure(_ message: String) -> Data {
        var text = Data(message.utf8.prefix(Int(UInt16.max)))
        // Don't cut a character in half.
        while String(data: text, encoding: .utf8) == nil { text.removeLast() }
        let length = withUnsafeBytes(of: UInt16(text.count).bigEndian) { Data($0) }
        return Data([0x01]) + length + text
    }
}
