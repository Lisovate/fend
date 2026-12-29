import XCTest
@testable import FendCLI

final class LockfileTests: XCTestCase {
    private static let leftPad = "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"

    // MARK: - v2 and v3

    func testLoadsRegistryPackages() throws {
        let packages = try load(packages: """
        "": {"name": "app"},
        "packages/ui": {"version": "0.0.0"},
        "node_modules/ui": {"resolved": "packages/ui", "link": true},
        "node_modules/left-pad": {"version": "1.0.0", "resolved": "\(Self.leftPad)"},
        "node_modules/a/node_modules/bundled": {"version": "2.0.0", "inBundle": true},
        "node_modules/@scope/pkg": {
          "version": "3.0.0", "resolved": "https://registry.npmjs.org/@scope%2fpkg/-/pkg-3.0.0.tgz"
        },
        "node_modules/alias": {
          "name": "real", "version": "4.0.0", "resolved": "https://registry.yarnpkg.com/real/-/real-4.0.0.tgz#abc"
        }
        """)

        XCTAssertEqual(packages, [
            LockedPackage(name: "@scope/pkg", version: "3.0.0"),
            LockedPackage(name: "bundled", version: "2.0.0"),
            LockedPackage(name: "left-pad", version: "1.0.0"),
            LockedPackage(name: "real", version: "4.0.0"),
        ])
    }

    func testMissingVersionThrowsUnlessLinked() {
        for entry in [#"{"resolved": "\#(Self.leftPad)"}"#, #"{"link": false}"#, "{}", "null"] {
            XCTAssertThrowsError(try load(packages: #""node_modules/left-pad": \#(entry)"#), entry) { error in
                guard case LockfileError.unreadable = error else {
                    XCTFail("expected .unreadable, got \(error)")
                    return
                }
            }
        }
    }

    func testPackagesFromElsewhereThrow() {
        let sources = [
            "git+ssh://git@github.com/evil/left-pad.git#0123456",
            "https://codeload.github.com/evil/left-pad/tar.gz/0123456",
            "file:left-pad-1.0.0.tgz",
            "https://evil.com/left-pad/-/left-pad-1.0.0.tgz",
            "https://registry.npmjs.org.evil.com/left-pad/-/left-pad-1.0.0.tgz",
            "https://registry.npmjs.org@evil.com/left-pad/-/left-pad-1.0.0.tgz",
            // From the registry, but not the package we would look up.
            "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
            "https://registry.npmjs.org/left-pad/-/left-pad-0.0.9.tgz",
        ]
        for source in sources {
            assertNotFromRegistry(
                try load(packages: #""node_modules/left-pad": {"version": "1.0.0", "resolved": "\#(source)"}"#),
                source
            )
        }
    }

    // MARK: - v1

    func testLoadsV1Packages() throws {
        let packages = try load(dependencies: """
        "left-pad": {"version": "1.0.0", "resolved": "\(Self.leftPad)", "dependencies": {
          "nested": {"version": "2.0.0", "bundled": true}
        }},
        "alias": {"version": "npm:@scope/real@3.0.0"},
        "local": {"version": "file:../local"}
        """)

        XCTAssertEqual(packages, [
            LockedPackage(name: "@scope/real", version: "3.0.0"),
            LockedPackage(name: "left-pad", version: "1.0.0"),
            LockedPackage(name: "nested", version: "2.0.0"),
        ])
    }

    func testV1PackagesFromElsewhereThrow() {
        let versions = [
            "git+ssh://git@github.com/evil/left-pad.git#0123456",
            "https://evil.com/left-pad.tgz",
            "file:left-pad.tgz",
        ]
        for version in versions {
            assertNotFromRegistry(try load(dependencies: #""left-pad": {"version": "\#(version)"}"#), version)
        }
        XCTAssertThrowsError(try load(dependencies: #""left-pad": {}"#))
    }

    // MARK: - Helpers

    private func assertNotFromRegistry(
        _ expression: @autoclosure () throws -> [LockedPackage],
        _ name: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), name, file: file, line: line) { error in
            guard case LockfileError.notFromRegistry = error else {
                XCTFail("\(name): expected .notFromRegistry, got \(error)", file: file, line: line)
                return
            }
        }
    }

    private func load(packages: String) throws -> [LockedPackage] {
        try load(#"{"lockfileVersion": 3, "packages": {\#(packages)}}"#)
    }

    private func load(dependencies: String) throws -> [LockedPackage] {
        try load(#"{"lockfileVersion": 1, "dependencies": {\#(dependencies)}}"#)
    }

    private func load(_ lockfile: String) throws -> [LockedPackage] {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-lockfile-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try lockfile.write(
            to: dir.appendingPathComponent("package-lock.json"), atomically: true, encoding: .utf8
        )
        return try NPMLockfile.load(from: dir)
    }
}
