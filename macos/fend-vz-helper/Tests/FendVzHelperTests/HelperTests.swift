import Darwin
import FendVzCore
import Foundation
import XCTest

private let sampleJSON = """
    {"kernel_path": "/run/vmlinuz", "initrd_path": "/run/initrd", "rootfs_path": "/run/rootfs.img",
     "auth_img_path": "/run/auth.img", "cmdline": "console=hvc0 quiet", "cpus": 4, "memory_mib": 2048,
     "shares": [{"tag": "workspace", "host_path": "/Users/me/project", "read_only": false},
                {"tag": "tools", "host_path": "/Users/me/.fend/tools", "read_only": true}],
     "network": "proxy", "vsock_connect_sock": "/run/connect.sock",
     "egress_port": 1028, "egress_bridge_sock": "/run/egress.sock",
     "extra_bridges": [{"vsock_port": 1030, "host_unix_sock": "/run/extra.sock"}],
     "console_log_path": "/run/console.log"}
    """

private func sampleConfig(_ change: (inout HelperConfig) -> Void = { _ in }) throws -> HelperConfig {
    var config = try JSONDecoder().decode(HelperConfig.self, from: Data(sampleJSON.utf8))
    change(&config)
    return config
}

// MARK: - Config

final class HelperConfigTests: XCTestCase {
    private func assertInvalid(
        _ expected: String, line: UInt = #line, _ change: (inout HelperConfig) -> Void
    ) throws {
        let config = try sampleConfig(change)
        XCTAssertThrowsError(try config.validate(), line: line) { error in
            let message = error.localizedDescription
            XCTAssertTrue(message.contains(expected), "unexpected error: \(message)", line: line)
        }
    }

    func testDecodesEveryField() throws {
        let config = try HelperConfig.decode(Data(sampleJSON.utf8))
        XCTAssertEqual(config.kernelPath, "/run/vmlinuz")
        XCTAssertEqual(config.initrdPath, "/run/initrd")
        XCTAssertEqual(config.rootfsPath, "/run/rootfs.img")
        XCTAssertEqual(config.authImgPath, "/run/auth.img")
        XCTAssertEqual(config.cmdline, "console=hvc0 quiet")
        XCTAssertEqual(config.cpus, 4)
        XCTAssertEqual(config.memoryBytes, 2 << 30)
        XCTAssertEqual(config.shares.map(\.tag), ["workspace", "tools"])
        XCTAssertEqual(config.shares.map(\.hostPath), ["/Users/me/project", "/Users/me/.fend/tools"])
        XCTAssertEqual(config.shares.map(\.readOnly), [false, true])
        XCTAssertEqual(config.network, .proxy)
        XCTAssertEqual(config.vsockConnectSock, "/run/connect.sock")
        XCTAssertEqual(config.bridges.map(\.vsockPort), [1028, 1030])
        XCTAssertEqual(config.bridges.map(\.hostUnixSock), ["/run/egress.sock", "/run/extra.sock"])
        XCTAssertEqual(config.consoleLogPath, "/run/console.log")
    }

    func testEncodingRoundTrips() throws {
        let config = try sampleConfig()
        XCTAssertEqual(try HelperConfig.decode(JSONEncoder().encode(config)), config)
    }

    func testOptionalFieldsMayBeMissing() throws {
        let json = """
            {"kernel_path": "/k", "initrd_path": "/i", "rootfs_path": "/r", "auth_img_path": "/a",
             "cmdline": "", "cpus": 1, "memory_mib": 256, "shares": [], "network": "off",
             "vsock_connect_sock": "/s", "extra_bridges": []}
            """
        let config = try HelperConfig.decode(Data(json.utf8))
        XCTAssertNil(config.egressPort)
        XCTAssertNil(config.egressBridgeSock)
        XCTAssertNil(config.consoleLogPath)
        XCTAssertNil(config.dataDiskPath)
        XCTAssertTrue(config.bridges.isEmpty)
    }

    func testDataDisk() throws {
        let json = sampleJSON.replacingOccurrences(
            of: "\"cmdline\"", with: "\"data_disk_path\": \"/run/data.img\", \"cmdline\""
        )
        let config = try HelperConfig.decode(Data(json.utf8))
        XCTAssertEqual(config.dataDiskPath, "/run/data.img")
        XCTAssertEqual(try HelperConfig.decode(JSONEncoder().encode(config)), config)
    }

    func testWorkspaceShareIsOptional() throws {
        let config = try sampleConfig {
            $0.cmdline += " fend.storage=persistent-disk"
            $0.dataDiskPath = "/run/data.img"
            $0.shares.removeAll { $0.tag == "workspace" }
        }
        XCTAssertNoThrow(try config.validate())
        XCTAssertEqual(config.shares.map(\.tag), ["tools"])
    }

    func testExtraReadOnlyShares() throws {
        func addShares(_ config: inout HelperConfig, upTo count: Int) {
            for index in config.shares.count..<count {
                var share = config.shares[1]
                share.tag = "Extra_\(index)-ro"
                share.hostPath = "/Users/me/extra \(index)"
                config.shares.append(share)
            }
        }
        let config = try sampleConfig { addShares(&$0, upTo: 16) }
        let decoded = try HelperConfig.decode(JSONEncoder().encode(config))
        XCTAssertEqual(decoded.shares, config.shares)
        XCTAssertEqual(decoded.shares.count, 16)
        XCTAssertTrue(decoded.shares.dropFirst().allSatisfy(\.readOnly))

        try assertInvalid("at most 16 shares") { addShares(&$0, upTo: 17) }
        try assertInvalid("host_path of share 'Extra_2-ro'") {
            addShares(&$0, upTo: 3)
            $0.shares[2].hostPath = "extra"
        }
        try assertInvalid("duplicate share tag 'Extra_2-ro'") {
            addShares(&$0, upTo: 4)
            $0.shares[3].tag = "Extra_2-ro"
        }
    }

    func testRejectsUnknownNetworkModeAndMissingFields() {
        let unknown = sampleJSON.replacingOccurrences(of: "\"proxy\"", with: "\"bridged\"")
        XCTAssertThrowsError(try HelperConfig.decode(Data(unknown.utf8)))
        XCTAssertThrowsError(try HelperConfig.decode(Data("{}".utf8))) { error in
            XCTAssertTrue(error.localizedDescription.contains("kernel_path"))
        }
    }

    func testOnlyDirectModeAttachesNetworkDevice() throws {
        XCTAssertFalse(try sampleConfig { $0.network = .off }.attachesNetworkDevice)
        XCTAssertFalse(try sampleConfig { $0.network = .proxy }.attachesNetworkDevice)
        XCTAssertTrue(try sampleConfig { $0.network = .direct }.attachesNetworkDevice)
    }

    func testEgressRules() throws {
        func removeEgress(_ config: inout HelperConfig) {
            config.egressPort = nil
            config.egressBridgeSock = nil
        }
        for mode in [NetworkMode.off, .direct] {
            XCTAssertNoThrow(try sampleConfig { $0.network = mode; removeEgress(&$0) }.validate())
        }
        XCTAssertNoThrow(try sampleConfig { $0.network = .direct }.validate())
        try assertInvalid("'proxy' requires") { removeEgress(&$0) }
        try assertInvalid("'off' does not allow") { $0.network = .off }
        try assertInvalid("set together") { $0.egressPort = nil }
        try assertInvalid("set together") { $0.egressBridgeSock = nil }
    }

    func testResourceBounds() throws {
        for cpus in [1, 64] {
            XCTAssertNoThrow(try sampleConfig { $0.cpus = cpus }.validate())
        }
        for memory in [256, 65536] {
            XCTAssertNoThrow(try sampleConfig { $0.memoryMiB = memory }.validate())
        }
        for cpus in [-1, 0, 65] {
            try assertInvalid("cpus") { $0.cpus = cpus }
        }
        for memory in [-1, 0, 255, 65537, Int.max] {
            try assertInvalid("memory_mib") { $0.memoryMiB = memory }
        }
    }

    func testPathsMustBeAbsolute() throws {
        for path in ["", "relative/path", "/nul\0byte"] {
            try assertInvalid("kernel_path") { $0.kernelPath = path }
            try assertInvalid("initrd_path") { $0.initrdPath = path }
            try assertInvalid("rootfs_path") { $0.rootfsPath = path }
            try assertInvalid("auth_img_path") { $0.authImgPath = path }
            try assertInvalid("data_disk_path") { $0.dataDiskPath = path }
            try assertInvalid("vsock_connect_sock") { $0.vsockConnectSock = path }
            try assertInvalid("console_log_path") { $0.consoleLogPath = path }
            try assertInvalid("host_path") { $0.shares[0].hostPath = path }
            try assertInvalid("port 1028") { $0.egressBridgeSock = path }
            try assertInvalid("port 1030") { $0.extraBridges[0].hostUnixSock = path }
        }
        try assertInvalid("longer than") { $0.vsockConnectSock = "/" + String(repeating: "s", count: 103) }
    }

    func testRejectsBadOrDuplicateTagsAndPorts() throws {
        try assertInvalid("duplicate share tag") { $0.shares[1].tag = "workspace" }
        for tag in ["", "..", "a/b", "a b", "a.b", "tag\n", "nul\0", "ö", String(repeating: "t", count: 33)] {
            try assertInvalid("1 to 32 characters") { $0.shares[0].tag = tag }
        }
        XCTAssertNoThrow(try sampleConfig { $0.shares[0].tag = String(repeating: "t", count: 32) }.validate())
        try assertInvalid("duplicate bridge") { $0.extraBridges.append($0.extraBridges[0]) }
        try assertInvalid("duplicate bridge") { $0.extraBridges[0].vsockPort = 1028 }
        try assertInvalid("invalid vsock port") { $0.extraBridges[0].vsockPort = 0 }
        try assertInvalid("invalid vsock port") { $0.egressPort = .max }
    }

    // MARK: Standard input

    private func load(piped text: String) throws -> (config: HelperConfig, staysOpen: Bool) {
        let pipe = Pipe()
        // Small enough for the pipe's buffer, so this doesn't block.
        pipe.fileHandleForWriting.write(Data(text.utf8))
        try pipe.fileHandleForWriting.close()
        return try HelperConfig.load(standardInput: pipe.fileHandleForReading.fileDescriptor)
    }

    func testPipedConfigEndsAtNewline() throws {
        let line = sampleJSON.replacingOccurrences(of: "\n", with: " ")
        let withNewline = try load(piped: line + "\nignored")
        XCTAssertEqual(withNewline.config, try sampleConfig())
        XCTAssertTrue(withNewline.staysOpen)

        let withoutNewline = try load(piped: line)
        XCTAssertEqual(withoutNewline.config, try sampleConfig())
        XCTAssertFalse(withoutNewline.staysOpen)
    }

    func testConfigFileMayHaveSeveralLinesButIsBounded() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try Data(sampleJSON.utf8).write(to: file)
        XCTAssertEqual(try HelperConfig.load(path: file.path), try sampleConfig())

        let padding = String(repeating: " ", count: HelperConfig.maxEncodedSize)
        try Data((sampleJSON + padding).utf8).write(to: file)
        XCTAssertThrowsError(try HelperConfig.load(path: file.path)) { error in
            XCTAssertTrue(error.localizedDescription.contains("larger than"))
        }
    }
}

// MARK: - Console log

final class ConsoleLogTests: XCTestCase {
    private var path = ""

    override func setUp() {
        path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
    }

    override func tearDown() {
        unlink(path)
    }

    private func contents() throws -> Data {
        try Data(contentsOf: URL(fileURLWithPath: path))
    }

    func testAppendsOutputToAPrivateFile() throws {
        for text in ["first\n", "second\n"] {
            let log = try ConsoleLog(path: path)
            try writeAll(log.input.fileDescriptor, Data(text.utf8))
            log.flush()
            try log.input.close()
        }
        XCTAssertEqual(try contents(), Data("first\nsecond\n".utf8))
        var info = stat()
        XCTAssertEqual(lstat(path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)
    }

    func testDropsOutputAboveTheLimitWithoutBlocking() throws {
        let limit = 1000
        for _ in 0..<2 {
            let log = try ConsoleLog(path: path, limit: limit)
            // Far more than a pipe can buffer.
            try writeAll(log.input.fileDescriptor, Data(repeating: 0x78, count: 1_000_000))
            log.flush()
            try log.input.close()

            let data = try contents()
            XCTAssertEqual(data.count, limit)
            XCTAssertEqual(data.filter { $0 == UInt8(ascii: "[") }.count, 1, "one notice")
            XCTAssertTrue(data.starts(with: Data("xxx".utf8)))
            XCTAssertTrue(String(decoding: data, as: UTF8.self).hasSuffix("further output is dropped]\n"))
        }
    }

    func testDoesNotFollowSymlinks() throws {
        XCTAssertEqual(symlink("/dev/null", path), 0)
        XCTAssertThrowsError(try ConsoleLog(path: path))
    }
}

// MARK: - Framing

final class ConnectFrameTests: XCTestCase {
    func testRequest() throws {
        let frame = ConnectFrame.encodeRequest(port: 0x0102_0304)
        XCTAssertEqual(frame, Data([1, 2, 3, 4]))
        XCTAssertEqual(try ConnectFrame.decodeRequest(frame), 0x0102_0304)
        // A slice doesn't start at index 0.
        XCTAssertEqual(try ConnectFrame.decodeRequest(Data([9, 0, 0, 4, 0]).dropFirst()), 1024)
    }

    func testRejectsInvalidRequests() {
        for bytes: [UInt8] in [[], [0, 0, 4], [0, 0, 4, 0, 0], [0, 0, 0, 0], [255, 255, 255, 255]] {
            XCTAssertThrowsError(try ConnectFrame.decodeRequest(Data(bytes)))
        }
    }

    func testResponses() {
        XCTAssertEqual(ConnectFrame.success, Data([0]))
        XCTAssertEqual(ConnectFrame.encodeFailure("nö"), Data([1, 0, 3, 0x6E, 0xC3, 0xB6]))
        XCTAssertEqual(ConnectFrame.encodeFailure(""), Data([1, 0, 0]))
    }

    func testLongFailureIsCutBetweenCharacters() {
        // 2 bytes each, so the limit of 65535 falls inside a character.
        let frame = ConnectFrame.encodeFailure(String(repeating: "ö", count: 40000))
        XCTAssertEqual(frame.prefix(3), Data([1, 0xFF, 0xFE]))
        XCTAssertEqual(frame.count, 3 + 65534)
        XCTAssertNotNil(String(data: frame.dropFirst(3), encoding: .utf8))
    }
}

// MARK: - Sockets

final class SocketTests: XCTestCase {
    private var openSockets: [Int32] = []

    override func tearDown() {
        openSockets.forEach { close($0) }
        openSockets = []
    }

    /// Reads on these sockets time out, so a bug fails the test instead of hanging it.
    private func makeSocketPair() throws -> (Int32, Int32) {
        var fds: [Int32] = [-1, -1]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        openSockets += fds
        for fd in fds { try setReceiveTimeout(fd, seconds: 5) }
        return (fds[0], fds[1])
    }

    private func connectClient(_ path: String) throws -> Int32 {
        let fd = try connectUnixSocket(path: path)
        openSockets.append(fd)
        try setReceiveTimeout(fd, seconds: 5)
        return fd
    }

    private func temporarySocketPath() -> String {
        let name = "fvz-\(UUID().uuidString.prefix(8)).sock"
        return FileManager.default.temporaryDirectory.appendingPathComponent(name).path
    }

    private func assertEndOfFile(_ fd: Int32, line: UInt = #line) {
        var byte: UInt8 = 0
        XCTAssertEqual(read(fd, &byte, 1), 0, "expected end of file", line: line)
    }

    func testPeerCheck() throws {
        let (first, second) = try makeSocketPair()
        XCTAssertTrue(isCurrentUser(peerOf: first))
        XCTAssertTrue(isCurrentUser(peerOf: second))
        let pipe = Pipe()
        XCTAssertFalse(isCurrentUser(peerOf: pipe.fileHandleForReading.fileDescriptor))
        XCTAssertFalse(isCurrentUser(peerOf: -1))
    }

    func testRelayPassesHalfCloseOnAndKeepsOwnerAlive() throws {
        let (client, clientSide) = try makeSocketPair()
        let (guest, guestSide) = try makeSocketPair()
        let isReleased = Flag()
        let finished = expectation(description: "relay finished")
        Thread.detachNewThread {
            relay(clientSide, guestSide, retaining: Owner(isReleased))
            finished.fulfill()
        }

        try writeAll(client, Data("ping".utf8))
        shutdown(client, SHUT_WR)
        XCTAssertEqual(try readExactly(guest, count: 4), Data("ping".utf8))
        assertEndOfFile(guest)
        XCTAssertFalse(isReleased.isSet)

        // The other direction still works, for more than the sockets can buffer.
        let reply = Data((0..<1_000_000).map { UInt8(truncatingIfNeeded: $0) })
        Thread.detachNewThread {
            try? writeAll(guest, reply)
            shutdown(guest, SHUT_WR)
        }
        XCTAssertEqual(try readExactly(client, count: reply.count), reply)
        assertEndOfFile(client)

        wait(for: [finished], timeout: 5)
        XCTAssertTrue(isReleased.isSet)
    }

    func testServerServesClientsAndRemovesItsSocket() throws {
        let path = temporarySocketPath()
        let server = try UnixSocketServer(path: path) { client in
            guard let request = try? readExactly(client, count: 4) else { return }
            try? writeAll(client, request)
        }
        defer { server.stop() }

        var info = stat()
        XCTAssertEqual(lstat(path, &info), 0)
        XCTAssertEqual(info.st_mode & 0o777, 0o600)

        for _ in 0..<3 {
            let client = try connectClient(path)
            try writeAll(client, Data("echo".utf8))
            XCTAssertEqual(try readExactly(client, count: 4), Data("echo".utf8))
            assertEndOfFile(client)
        }

        XCTAssertThrowsError(try UnixSocketServer(path: path) { _ in }, "socket is in use")
        server.stop()
        XCTAssertNotEqual(lstat(path, &info), 0)
    }

    func testServerLimitsConnections() throws {
        XCTAssertEqual(UnixSocketServer.defaultMaxConnections, 64)
        let path = temporarySocketPath()
        let server = try UnixSocketServer(path: path, maxConnections: 1) { client in
            try? writeAll(client, Data([1]))
            _ = try? readExactly(client, count: 1)
        }
        defer { server.stop() }

        let first = try connectClient(path)
        XCTAssertEqual(try readExactly(first, count: 1), Data([1]))
        assertEndOfFile(try connectClient(path))
    }

    func testServerDoesNotReplaceOtherFiles() throws {
        let path = temporarySocketPath()
        try Data("keep".utf8).write(to: URL(fileURLWithPath: path))
        defer { unlink(path) }
        XCTAssertThrowsError(try UnixSocketServer(path: path) { _ in })
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: path)), Data("keep".utf8))
    }

    func testConnectionSlots() {
        let slots = ConnectionSlots(limit: 2)
        XCTAssertTrue(slots.acquire())
        XCTAssertTrue(slots.acquire())
        XCTAssertFalse(slots.acquire())
        slots.release()
        XCTAssertTrue(slots.acquire())
    }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    var isSet: Bool { lock.withLock { value } }
    func set() { lock.withLock { value = true } }
}

/// Stands in for a connection object, and reports when it is deallocated.
private final class Owner {
    private let isReleased: Flag

    init(_ isReleased: Flag) {
        self.isReleased = isReleased
    }

    deinit { isReleased.set() }
}
