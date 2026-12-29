import Foundation
import Security

/// Per-boot secret shared between the host and fendd.
///
/// The guest reads it from a read-only raw disk rather than the kernel command
/// line, because /proc/cmdline is readable by every process in the VM.
public struct AuthToken: Equatable, Sendable {
    /// Size of the raw disk image that carries the token (8 × 512-byte sectors).
    public static let diskImageSize = 4096

    private static let byteCount = 32
    private static let diskImagePrefix = "FEND-AUTH-V1:"

    /// 64 lowercase hex characters.
    public let hex: String

    /// Generate a fresh token from the system CSPRNG.
    public static func generate() throws -> AuthToken {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        let status = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        guard status == errSecSuccess else {
            throw FendError.authenticationFailed("could not generate a token (OSStatus \(status))")
        }
        return AuthToken(hex: bytes.map { String(format: "%02x", $0) }.joined())
    }

    private init(hex: String) {
        self.hex = hex
    }

    /// `FEND-AUTH-V1:<64-hex>\n`, zero-padded to `diskImageSize` bytes.
    public var diskImage: Data {
        let header = Data("\(Self.diskImagePrefix)\(hex)\n".utf8)
        return header + Data(count: Self.diskImageSize - header.count)
    }

    /// Write the raw disk image, readable only by the current user. Refuses to
    /// reuse an existing file or follow a symlink.
    public func writeDiskImage(to url: URL) throws {
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw FendError.authenticationFailed(
                "could not create \(url.path): \(String(cString: strerror(errno)))"
            )
        }
        defer { close(fd) }
        try writeAllData(fd: fd, data: diskImage)
    }

    /// Header for a port-forward connection (vsock 1026): the 64 ASCII hex
    /// bytes of the token followed by the big-endian guest port.
    public func portForwardPreamble(port: UInt16) -> Data {
        var preamble = Data(hex.utf8)
        preamble.append(UInt8(port >> 8))
        preamble.append(UInt8(port & 0xFF))
        return preamble
    }
}
