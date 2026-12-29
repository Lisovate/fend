import XCTest
@testable import FendCommon

final class ConfigTests: XCTestCase {

    // MARK: - Default values

    func testDefaultConfig() {
        let config = FendConfig()
        XCTAssertNil(config.runtime.node)
        XCTAssertNil(config.runtime.bun)
        XCTAssertEqual(config.vm.cpus, 2)
        XCTAssertEqual(config.vm.memoryMB, 2048)
        XCTAssertEqual(config.network.mode, .on)
        XCTAssertEqual(config.watch.mode, .auto)
        XCTAssertEqual(config.watch.pollIntervalMs, 500)
    }

    func testDefaultRuntimeConfig() {
        let runtime = RuntimeConfig()
        XCTAssertNil(runtime.node)
        XCTAssertNil(runtime.bun)
    }

    func testDefaultVMConfig() {
        let vm = VMConfig()
        XCTAssertEqual(vm.cpus, 2)
        XCTAssertEqual(vm.memoryMB, 2048)
    }

    func testDefaultNetworkConfig() {
        let network = NetworkConfig()
        XCTAssertEqual(network.mode, .on)
    }

    func testDefaultWatchConfig() {
        let watch = WatchConfig()
        XCTAssertEqual(watch.mode, .auto)
        XCTAssertEqual(watch.pollIntervalMs, 500)
    }

    // MARK: - Load from non-existent file

    func testLoadFromNonExistentReturnsDefaults() throws {
        // No policy files: the test must not depend on the host's own policy.
        let config = try FendConfig.load(from: URL(fileURLWithPath: "/nonexistent/path"), policyFiles: [])
        XCTAssertNil(config.runtime.node)
        XCTAssertNil(config.runtime.bun)
        XCTAssertEqual(config.vm.cpus, 2)
        XCTAssertEqual(config.vm.memoryMB, 2048)
    }

    // MARK: - TOML parsing

    func testParseTOMLRuntime() throws {
        let toml = """
        [runtime]
        node = "22.11.0"
        bun = "1.1.0"
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.runtime.node, "22.11.0")
        XCTAssertEqual(config.runtime.bun, "1.1.0")
    }

    func testParseTOMLVM() throws {
        let toml = """
        [vm]
        cpus = 4
        memory = "4GB"
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.vm.cpus, 4)
        XCTAssertEqual(config.vm.memoryMB, 4096) // 4GB = 4096MB
    }

    func testParseTOMLMemoryMB() throws {
        let toml = """
        [vm]
        memory = "512MB"
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.vm.memoryMB, 512)
    }

    func testParseTOMLMemoryPlainNumber() throws {
        let toml = """
        [vm]
        memory = 1024
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.vm.memoryMB, 1024)
    }

    func testParseTOMLNetwork() throws {
        let toml = """
        [network]
        mode = "off"
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.network.mode, .off)
    }

    func testParseTOMLNetworkAliases() throws {
        XCTAssertEqual(try FendConfig.parse(toml: "[network]\nmode = \"disabled\"").network.mode, .off)
        XCTAssertEqual(try FendConfig.parse(toml: "[network]\nmode = \"enabled\"").network.mode, .on)
    }

    func testParseTOMLWatch() throws {
        let toml = """
        [watch]
        mode = "polling"
        poll_interval_ms = 750
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.watch.mode, .polling)
        XCTAssertEqual(config.watch.pollIntervalMs, 750)
    }

    func testParseTOMLWatchAliases() throws {
        XCTAssertEqual(try FendConfig.parse(toml: "[watch]\nmode = \"poll\"").watch.mode, .polling)
        XCTAssertEqual(try FendConfig.parse(toml: "[watch]\nmode = \"inotify\"").watch.mode, .native)
        XCTAssertEqual(try FendConfig.parse(toml: "[watch]\nmode = \"sync\"").watch.mode, .mirror)
    }

    func testParseTOMLWithComments() throws {
        let toml = """
        # This is a comment
        [runtime]
        node = "22" # inline comment

        [vm]
        cpus = 8  # more cores
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.runtime.node, "22")
        XCTAssertEqual(config.vm.cpus, 8)
    }

    func testParseTOMLEmpty() throws {
        let config = try FendConfig.parse(toml: "")
        XCTAssertNil(config.runtime.node)
        XCTAssertEqual(config.vm.cpus, 2)
    }

    func testParseTOMLAuditArrays() throws {
        let config = try FendConfig.parse(toml: """
        [audit]
        block = ["High", "medium",] # trailing comma
        prompt = [ ]
        """)
        // Added to the defaults, which a project can't remove.
        XCTAssertEqual(config.audit.block, ["malware", "critical", "high", "medium"])
        XCTAssertEqual(config.audit.prompt, ["high"])
    }

    func testParseThrowsOnAnythingItDoesNotUnderstand() {
        // Each problem is on line 2.
        let malformed = [
            "\nnode = \"22\"", // outside a section
            "\n[future]",
            "\n[network",
            "[network]\nmode \"off\"",
            "[network]\nmode = \"blocked\"",
            "[runtime]\npython = \"3.12\"",
            "[vm]\ncpus = 0",
            "[vm]\ncpus = many",
            "[vm]\nmemory = \"massive\"",
            "[watch]\nmode = \"telepathy\"",
            "[watch]\npoll_interval_ms = 0",
            "[audit]\nlevel = \"paranoid\"",
            "[audit]\nrebuild = \"sometimes\"",
            "[audit]\nauto_approve_in_ci = 0",
            "[audit]\nblock = \"high\"",
            "[audit]\nblock = [\"high\"",
            "[audit]\nblock = [\"high\",, \"low\"]",
            "[audit]\nblock = [high]",
            "[audit]\nprompt = [\"hihg\"]",
        ]
        for toml in malformed {
            assertInvalid(toml, mentioning: "line 2:")
        }
    }

    func testParseTOMLMemoryBounds() throws {
        XCTAssertEqual(try FendConfig.parse(toml: "[vm]\nmemory = \"256MB\"").vm.memoryMB, 256)
        XCTAssertEqual(try FendConfig.parse(toml: "[vm]\nmemory = \"64GB\"").vm.memoryMB, 65536)

        for memory in ["0", "255MB", "65537MB", "65GB", "\(UInt64.max)", "\(UInt64.max)GB", "-1"] {
            assertInvalid("[vm]\nmemory = \"\(memory)\"", mentioning: "vm.memory")
        }
    }

    func testParseTOMLFull() throws {
        let toml = """
        [runtime]
        node = "22.11.0"
        bun = "1.1.0"

        [vm]
        cpus = 4
        memory = "4GB"

        [network]
        mode = "off"

        [watch]
        mode = "native"
        poll_interval_ms = 250
        """
        let config = try FendConfig.parse(toml: toml)
        XCTAssertEqual(config.runtime.node, "22.11.0")
        XCTAssertEqual(config.runtime.bun, "1.1.0")
        XCTAssertEqual(config.vm.cpus, 4)
        XCTAssertEqual(config.vm.memoryMB, 4096)
        XCTAssertEqual(config.network.mode, .off)
        XCTAssertEqual(config.watch.mode, .native)
        XCTAssertEqual(config.watch.pollIntervalMs, 250)
    }

    private func assertInvalid(
        _ toml: String,
        mentioning text: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try FendConfig.parse(toml: toml), toml, file: file, line: line) { error in
            guard case FendError.invalidConfig(let message) = error else {
                XCTFail("expected .invalidConfig, got \(error)", file: file, line: line)
                return
            }
            XCTAssertTrue(message.contains(text), message, file: file, line: line)
        }
    }
}
