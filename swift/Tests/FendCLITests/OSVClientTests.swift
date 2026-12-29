import XCTest
import FendCommon
@testable import FendCLI

/// Every failure to check a package has to surface as an error: an empty result
/// would be reported as a clean audit.
final class OSVClientTests: XCTestCase {
    private var home: URL!
    private var paths: FendPaths!

    private let leftPad = LockedPackage(name: "left-pad", version: "1.0.0")
    private let lodash = LockedPackage(name: "lodash", version: "4.17.0")

    private static let detail = """
    {
      "id": "GHSA-test",
      "summary": "bad",
      "database_specific": {"severity": "HIGH"},
      "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.5"}]}]}]
    }
    """

    override func setUpWithError() throws {
        home = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-osv-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        paths = FendPaths(home: home)
        URLProtocol.registerClass(StubOSV.self)
    }

    override func tearDownWithError() throws {
        URLProtocol.unregisterClass(StubOSV.self)
        StubOSV.reset()
        try FileManager.default.removeItem(at: home)
    }

    // MARK: - Complete answers

    func testCleanPackagesReturnEmptyAdvisories() async throws {
        StubOSV.batches = [.init(body: #"{"results":[{},{}]}"#)]

        let results = try await query([leftPad, lodash])

        XCTAssertEqual(results.map(\.package), ["left-pad", "lodash"])
        XCTAssertTrue(results.allSatisfy { $0.advisories.isEmpty })
    }

    func testAdvisoriesAreAttachedToTheirPackage() async throws {
        StubOSV.batches = [.init(body: #"{"results":[{},{"vulns":[{"id":"GHSA-test"}]}]}"#)]
        StubOSV.details = ["GHSA-test": .init(body: Self.detail)]

        let results = try await query([leftPad, lodash])

        XCTAssertTrue(results[0].advisories.isEmpty)
        XCTAssertEqual(results[1].advisories.map(\.id), ["GHSA-test"])
        XCTAssertEqual(results[1].advisories.first?.severity, "high")
        XCTAssertEqual(results[1].advisories.first?.fixedVersions, ["1.0.5"])
    }

    func testEveryResultPageIsRead() async throws {
        StubOSV.batches = [
            .init(body: #"{"results":[{"next_page_token":"page2"}]}"#),
            .init(body: #"{"results":[{"vulns":[{"id":"GHSA-test"}]}]}"#),
        ]
        StubOSV.details = ["GHSA-test": .init(body: Self.detail)]

        let results = try await query([leftPad])

        XCTAssertEqual(results.first?.advisories.map(\.id), ["GHSA-test"])
    }

    // MARK: - Failures

    func testBatchFailuresThrow() async {
        let failures: [(String, StubOSV.Response)] = [
            ("HTTP error", .init(status: 500, body: #"{"results":[{}]}"#)),
            ("rate limit", .init(status: 429, body: "")),
            ("not JSON", .init(body: "<html>")),
            ("no results", .init(body: "{}")),
            ("too few results", .init(body: #"{"results":[]}"#)),
            ("too many results", .init(body: #"{"results":[{},{}]}"#)),
        ]
        for (name, response) in failures {
            StubOSV.batches = [response]
            await assertQueryThrows([leftPad], name)
        }
    }

    func testNetworkFailureThrows() async {
        // Without a stubbed response the request fails as if offline.
        await assertQueryThrows([leftPad], "offline")
    }

    func testFailureOnLaterPageThrows() async {
        StubOSV.batches = [
            .init(body: #"{"results":[{"next_page_token":"page2"}]}"#),
            .init(status: 500, body: ""),
        ]
        await assertQueryThrows([leftPad], "second page")
    }

    func testDetailFailuresThrow() async {
        let failures: [(String, StubOSV.Response)] = [
            ("not found", .init(status: 404, body: "")),
            ("not JSON", .init(body: "<html>")),
            ("no ID", .init(body: "{}")),
        ]
        for (name, response) in failures {
            StubOSV.batches = [.init(body: #"{"results":[{"vulns":[{"id":"GHSA-test"}]}]}"#)]
            StubOSV.details = ["GHSA-test": response]
            await assertQueryThrows([leftPad], name)
        }
    }

    func testCachedDetailsDoNotHideABatchFailure() async throws {
        StubOSV.batches = [.init(body: #"{"results":[{"vulns":[{"id":"GHSA-test"}]}]}"#)]
        StubOSV.details = ["GHSA-test": .init(body: Self.detail)]
        _ = try await query([leftPad])

        await assertQueryThrows([leftPad], "batch after caching")
    }

    func testScanPropagatesLookupFailure() async {
        StubOSV.batches = [.init(status: 503, body: "")]
        do {
            let report = try await AuditEngine.scan([leftPad], paths: paths)
            XCTFail("expected an error, got a report with \(report.findings.count) findings")
        } catch {
            XCTAssertTrue(error is OSVError, "\(error)")
        }
    }

    // MARK: - Helpers

    private func query(_ packages: [LockedPackage]) async throws -> [AdvisoryResult] {
        try await OSVClient.query(packages: packages, cache: AuditCache(paths: paths))
    }

    private func assertQueryThrows(
        _ packages: [LockedPackage],
        _ name: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        do {
            _ = try await query(packages)
            XCTFail("\(name): expected an error", file: file, line: line)
        } catch {
            // Any error will do, as long as the lookup doesn't look complete.
        }
    }
}

/// Answers requests to api.osv.dev, so no test reaches the network. A request
/// without a stubbed response fails as if offline.
private final class StubOSV: URLProtocol {
    struct Response {
        var status = 200
        var body: String
    }

    private static let lock = NSLock()
    private static var _batches: [Response] = []
    private static var _details: [String: Response] = [:]

    /// Responses to batch queries, used in order.
    static var batches: [Response] {
        get { locked { _batches } }
        set { locked { _batches = newValue } }
    }

    /// Responses to detail requests by advisory ID.
    static var details: [String: Response] {
        get { locked { _details } }
        set { locked { _details = newValue } }
    }

    static func reset() {
        batches = []
        details = [:]
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.url?.host == "api.osv.dev"
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        guard let url = request.url, let stub = Self.response(for: url),
              let response = HTTPURLResponse(
                  url: url, statusCode: stub.status, httpVersion: "HTTP/1.1", headerFields: nil
              ) else {
            client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(stub.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    private static func response(for url: URL) -> Response? {
        locked {
            if url.path == "/v1/querybatch" {
                return _batches.isEmpty ? nil : _batches.removeFirst()
            }
            return _details[url.lastPathComponent]
        }
    }

    private static func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        defer { lock.unlock() }
        return body()
    }
}
