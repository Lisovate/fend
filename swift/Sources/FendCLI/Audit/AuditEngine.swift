import Foundation
import FendCommon

enum AuditEngine {
    /// Look up advisories for `packages`. Throws unless every package could be
    /// checked, so a returned report without findings really means clean.
    static func scan(_ packages: [LockedPackage], paths: FendPaths) async throws -> AuditReport {
        guard !packages.isEmpty else {
            return AuditReport(totalPackages: 0, findings: [])
        }

        // Always run the batch query — it's cheap regardless of tree size, so
        // it picks up newly-published advisories without a --update-db dance.
        // Detail fetches are cached per advisory ID.
        TerminalUI.step("auditing dependencies", detail: "\(packages.count) packages via OSV.dev")
        let started = Date()
        let results = try await OSVClient.query(packages: packages, cache: AuditCache(paths: paths))

        let findings: [(LockedPackage, [Advisory])] = results.compactMap { result in
            guard !result.advisories.isEmpty else { return nil }
            return (LockedPackage(name: result.package, version: result.version), result.advisories)
        }
        return AuditReport(
            totalPackages: packages.count,
            findings: findings,
            elapsedSeconds: Date().timeIntervalSince(started)
        )
    }

    /// Decide whether install scripts may run. `confirm` asks the user and is
    /// only called when the policy requires it.
    static func decide(
        _ report: AuditReport,
        policy: AuditConfig,
        inCI: Bool,
        confirm: () -> Bool
    ) -> AuditDecision {
        guard !report.findings.isEmpty else { return .clean }
        guard policy.level == .strict else { return .approved }

        let severities = Set(report.bySeverity.keys)
        if !severities.isDisjoint(with: policy.block) {
            return .blocked
        }
        // Many advisories only have a CVSS vector, which we can't rate. They
        // could be critical, so only the user can approve them.
        let isRated = severities.isSubset(of: ["malware", "critical", "high", "medium", "low"])
        if isRated, severities.isDisjoint(with: policy.prompt) || (inCI && policy.autoApproveInCI) {
            return .approved
        }
        return confirm() ? .approved : .denied
    }

    /// Produce an AuditSummary (for the jsonl log) from a full report.
    static func summary(for report: AuditReport, decision: AuditDecision) -> AuditSummary {
        AuditSummary(
            totalPackages: report.totalPackages,
            findings: report.findings.count,
            bySeverity: report.bySeverity,
            decision: decision.rawValue
        )
    }
}
