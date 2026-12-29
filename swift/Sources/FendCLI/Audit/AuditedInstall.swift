import Foundation
import FendCommon

/// Runs an npm install so that no package code executes before the installed
/// tree has passed the audit: install without scripts, audit the result, then
/// run the scripts.
struct AuditedInstall {
    struct Outcome {
        let exitCode: Int32
        /// Nil if npm failed before there was anything to audit.
        let audit: AuditSummary?
    }

    let intent: InstallIntent
    let policy: AuditConfig
    let projectDir: URL
    let inCI: Bool
    /// Runs a command in the sandbox and returns its exit code.
    let runInSandbox: ([String]) async throws -> Int32
    /// Audits the installed tree. Must throw if the audit is incomplete.
    let audit: () async throws -> AuditReport
    let chooseFix: (FixPlan) -> FixInstallChoice
    let confirmScripts: () -> Bool

    func run() async throws -> Outcome {
        var exitCode = try await runInSandbox(intent.fetchCommand)
        guard exitCode == 0 else { return Outcome(exitCode: exitCode, audit: nil) }

        guard var report = await completedAudit() else { return try await finishWithoutAudit() }
        let plan = printReport(report)

        if policy.fixOnInstall, plan.hasSafe {
            switch chooseFix(plan) {
            case .skip:
                break
            case .cancel:
                TerminalUI.warning("install cancelled", detail: "install scripts were not run")
                return Outcome(exitCode: 130, audit: AuditEngine.summary(for: report, decision: .denied))
            case .apply:
                try FixApplier.writeOverrides(plan, projectDir: projectDir)
                exitCode = try await runInSandbox(intent.fixCommand(for: plan))
                guard exitCode == 0 else { return Outcome(exitCode: exitCode, audit: nil) }

                // The fixes changed the tree, so the first audit no longer
                // covers it, and some findings may remain.
                guard let fixedReport = await completedAudit() else { return try await finishWithoutAudit() }
                report = fixedReport
                printReport(report)
            }
        }

        let decision = AuditEngine.decide(report, policy: policy, inCI: inCI, confirm: confirmScripts)
        let summary = AuditEngine.summary(for: report, decision: decision)
        switch decision {
        case .clean:
            return try await runScripts(audit: summary)
        case .approved:
            TerminalUI.warning("proceeding despite findings", detail: "worst \(report.worstSeverity)")
            return try await runScripts(audit: summary)
        case .denied:
            TerminalUI.warning("install cancelled", detail: "install scripts were not run")
            return Outcome(exitCode: 130, audit: summary)
        case .blocked, .skipped, .failed:
            TerminalUI.error("install blocked", detail: "worst \(report.worstSeverity); install scripts were not run")
            TerminalUI.hint("the flagged packages are still in node_modules", detail: "don't use them outside fend")
            return Outcome(exitCode: 2, audit: summary)
        }
    }

    /// Nil if the audit failed, which must not be mistaken for a clean result.
    private func completedAudit() async -> AuditReport? {
        do {
            return try await audit()
        } catch {
            TerminalUI.warning("audit failed", detail: TerminalUI.describe(error))
            return nil
        }
    }

    private func finishWithoutAudit() async throws -> Outcome {
        let summary = AuditEngine.summary(
            for: AuditReport(totalPackages: 0, findings: []), decision: .failed
        )
        guard policy.level == .warn else {
            TerminalUI.error("install scripts were not run", detail: "audit.level is \(policy.level.rawValue)")
            return Outcome(exitCode: 1, audit: summary)
        }
        TerminalUI.warning("continuing without an audit", detail: "audit.level is warn")
        return try await runScripts(audit: summary)
    }

    private func runScripts(audit: AuditSummary) async throws -> Outcome {
        var exitCode: Int32 = 0
        if policy.rebuild, intent.wantsScripts {
            TerminalUI.step("running install scripts")
            exitCode = try await runInSandbox(intent.rebuildCommand)
        }
        if exitCode == 0, let testCommand = intent.testCommand {
            TerminalUI.step("running tests")
            exitCode = try await runInSandbox(testCommand)
        }
        return Outcome(exitCode: exitCode, audit: audit)
    }

    @discardableResult
    private func printReport(_ report: AuditReport) -> FixPlan {
        let plan = FixPlanner.compute(
            report: report,
            projectDir: projectDir,
            includePrerelease: policy.includePrerelease,
            allowBreaking: false
        )
        AuditPrompt.printReport(report, plan: plan)
        return plan
    }
}
