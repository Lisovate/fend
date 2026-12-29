import XCTest
import FendCommon
@testable import FendCLI

/// Checks the order of an audited install: no package code may run before the
/// tree on disk has passed the audit.
final class AuditedInstallTests: XCTestCase {
    private static let fetch = "npm install --ignore-scripts=true left-pad"
    private static let fix = "npm install --ignore-scripts=true left-pad@1.0.5"
    private static let rebuild = "npm rebuild"

    private let clean = AuditReport(totalPackages: 1, findings: [])

    // MARK: - Ordering

    func testScriptsRunOnlyAfterACleanAudit() async throws {
        let run = Recorder(audits: [.success(clean)])
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit", Self.rebuild])
        XCTAssertEqual(outcome.exitCode, 0)
        XCTAssertEqual(outcome.audit?.decision, "clean")
    }

    func testFailedFetchStopsBeforeTheAudit() async throws {
        let run = Recorder(audits: [], exitCodes: [Self.fetch: 7])
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch])
        XCTAssertEqual(outcome.exitCode, 7)
        XCTAssertNil(outcome.audit)
    }

    func testRebuildExitCodeIsReturned() async throws {
        let run = Recorder(audits: [.success(clean)], exitCodes: [Self.rebuild: 3])
        let outcome = try await install(run)
        XCTAssertEqual(outcome.exitCode, 3)
    }

    func testUserIgnoreScriptsSkipsRebuild() async throws {
        let run = Recorder(audits: [.success(clean)])
        let outcome = try await install(run, command: ["npm", "ci", "--ignore-scripts"])

        XCTAssertEqual(run.events, ["npm ci --ignore-scripts=true --ignore-scripts=true", "audit"])
        XCTAssertEqual(outcome.exitCode, 0)
    }

    func testTestsOfInstallTestRunAfterTheScripts() async throws {
        let passed = Recorder(audits: [.success(clean)])
        _ = try await install(passed, command: ["npm", "it", "left-pad"])
        XCTAssertEqual(passed.events, [Self.fetch, "audit", Self.rebuild, "npm test"])

        let blocked = Recorder(audits: [.success(report("critical"))])
        _ = try await install(blocked, command: ["npm", "it", "left-pad"])
        XCTAssertEqual(blocked.events, [Self.fetch, "audit"])
    }

    // MARK: - Findings

    func testUnknownSeverityNeedsConfirmation() async throws {
        let run = Recorder(audits: [.success(report("unknown"))], confirm: false)
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit", "confirm"])
        XCTAssertEqual(outcome.audit?.decision, "denied")
    }

    func testUnknownSeverityIsNotAutoApprovedInCI() {
        let policy = AuditConfig(autoApproveInCI: true)
        func decide(_ severity: String) -> AuditDecision {
            AuditEngine.decide(report(severity), policy: policy, inCI: true, confirm: { false })
        }

        XCTAssertEqual(decide("high"), .approved)
        XCTAssertEqual(decide("unknown"), .denied)
    }

    func testBlockedSeverityNeverRunsScripts() async throws {
        let run = Recorder(audits: [.success(report("critical"))], confirm: true)
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit"])
        XCTAssertEqual(outcome.exitCode, 2)
        XCTAssertEqual(outcome.audit?.decision, "blocked")
    }

    func testPromptSeverityRunsScriptsOnlyIfConfirmed() async throws {
        let denied = Recorder(audits: [.success(report("high"))], confirm: false)
        let deniedOutcome = try await install(denied)
        XCTAssertEqual(denied.events, [Self.fetch, "audit", "confirm"])
        XCTAssertEqual(deniedOutcome.exitCode, 130)
        XCTAssertEqual(deniedOutcome.audit?.decision, "denied")

        let approved = Recorder(audits: [.success(report("high"))], confirm: true)
        let approvedOutcome = try await install(approved)
        XCTAssertEqual(approved.events, [Self.fetch, "audit", "confirm", Self.rebuild])
        XCTAssertEqual(approvedOutcome.exitCode, 0)
        XCTAssertEqual(approvedOutcome.audit?.decision, "approved")
    }

    // MARK: - Failed audits

    func testFailedAuditFailsClosedWhenStrict() async throws {
        let run = Recorder(audits: [.failure(OSVError.badResponse("HTTP 500"))], confirm: true)
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit"])
        XCTAssertEqual(outcome.exitCode, 1)
        XCTAssertEqual(outcome.audit?.decision, "failed")
    }

    func testFailedAuditIsRecordedWhenOnlyWarning() async throws {
        let run = Recorder(audits: [.failure(OSVError.badResponse("HTTP 500"))])
        let outcome = try await install(run, policy: AuditConfig(level: .warn))

        XCTAssertEqual(run.events, [Self.fetch, "audit", Self.rebuild])
        XCTAssertEqual(outcome.exitCode, 0)
        XCTAssertEqual(outcome.audit?.decision, "failed")
    }

    // MARK: - Fixes

    func testAppliedFixIsAuditedAgainBeforeScriptsRun() async throws {
        let run = Recorder(
            audits: [.success(report("critical", fixed: ["1.0.5"])), .success(clean)], choice: .apply
        )
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit", "choose fix", Self.fix, "audit", Self.rebuild])
        XCTAssertEqual(outcome.exitCode, 0)
        XCTAssertEqual(outcome.audit?.decision, "clean")
    }

    func testFindingsLeftAfterAFixStillBlock() async throws {
        let run = Recorder(
            audits: [.success(report("critical", fixed: ["1.0.5"])), .success(report("critical"))],
            choice: .apply
        )
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit", "choose fix", Self.fix, "audit"])
        XCTAssertEqual(outcome.audit?.decision, "blocked")
    }

    func testFailedAuditAfterAFixFailsClosed() async throws {
        let run = Recorder(
            audits: [
                .success(report("critical", fixed: ["1.0.5"])),
                .failure(OSVError.badResponse("HTTP 500")),
            ],
            choice: .apply
        )
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit", "choose fix", Self.fix, "audit"])
        XCTAssertEqual(outcome.exitCode, 1)
        XCTAssertEqual(outcome.audit?.decision, "failed")
    }

    func testDecliningTheFixDoesNotApproveFindings() async throws {
        let run = Recorder(
            audits: [.success(report("critical", fixed: ["1.0.5"]))], choice: .skip, confirm: true
        )
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit", "choose fix"])
        XCTAssertEqual(outcome.audit?.decision, "blocked")
    }

    func testCancellingTheFixStopsTheInstall() async throws {
        let run = Recorder(audits: [.success(report("high", fixed: ["1.0.5"]))], choice: .cancel)
        let outcome = try await install(run)

        XCTAssertEqual(run.events, [Self.fetch, "audit", "choose fix"])
        XCTAssertEqual(outcome.exitCode, 130)
        XCTAssertEqual(outcome.audit?.decision, "denied")
    }

    // MARK: - Helpers

    private func report(_ severity: String, fixed: [String] = []) -> AuditReport {
        let advisory = Advisory(
            id: "GHSA-test",
            summary: "test",
            severity: severity,
            source: "osv",
            url: nil,
            fixedVersions: fixed
        )
        return AuditReport(
            totalPackages: 1,
            findings: [(LockedPackage(name: "left-pad", version: "1.0.0"), [advisory])]
        )
    }

    private func install(
        _ recorder: Recorder,
        command: [String] = ["npm", "install", "left-pad"],
        policy: AuditConfig = AuditConfig()
    ) async throws -> AuditedInstall.Outcome {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fend-install-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        // Makes left-pad a direct dependency, which is fixed through npm's argv.
        try #"{"dependencies":{"left-pad":"^1.0.0"}}"#.write(
            to: dir.appendingPathComponent("package.json"), atomically: true, encoding: .utf8
        )

        return try await AuditedInstall(
            intent: XCTUnwrap(InstallIntent.detect(command)),
            policy: policy,
            projectDir: dir,
            inCI: false,
            runInSandbox: { recorder.runCommand($0) },
            audit: { try recorder.nextAudit() },
            chooseFix: { _ in recorder.chooseFix() },
            confirmScripts: { recorder.confirmScripts() }
        ).run()
    }
}

/// Stands in for the sandbox, OSV and the user, recording the order of calls.
private final class Recorder {
    private(set) var events: [String] = []

    private var audits: [Result<AuditReport, Error>]
    private let exitCodes: [String: Int32]
    private let choice: FixInstallChoice
    private let confirm: Bool

    init(
        audits: [Result<AuditReport, Error>],
        exitCodes: [String: Int32] = [:],
        choice: FixInstallChoice = .skip,
        confirm: Bool = false
    ) {
        self.audits = audits
        self.exitCodes = exitCodes
        self.choice = choice
        self.confirm = confirm
    }

    func runCommand(_ command: [String]) -> Int32 {
        let line = command.joined(separator: " ")
        events.append(line)
        return exitCodes[line] ?? 0
    }

    func nextAudit() throws -> AuditReport {
        events.append("audit")
        guard !audits.isEmpty else { throw OSVError.badResponse("unexpected audit") }
        return try audits.removeFirst().get()
    }

    func chooseFix() -> FixInstallChoice {
        events.append("choose fix")
        return choice
    }

    func confirmScripts() -> Bool {
        events.append("confirm")
        return confirm
    }
}
