//! Looks up the packages of a project and reports what was found.

use std::cmp::Reverse;
use std::fmt;
use std::path::Path;

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::lockfile::{
    load_installed_packages, load_pinned_packages, parse_lockfile, LockedPackage, LockfileError,
};
use crate::osv::{
    printable, CurlOsvTransport, OsvClient, OsvError, OsvTransport, Severity, Vulnerability,
};

/// Longer summaries are cut off in the human-readable report.
const MAX_SUMMARY_CHARS: usize = 100;

/// The audit couldn't be completed. Says nothing about the packages, so it must
/// not be treated as a clean result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// The packages couldn't be determined.
    Lockfile(LockfileError),
    /// The packages couldn't all be looked up.
    Osv(OsvError),
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lockfile(error) => error.fmt(f),
            Self::Osv(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AuditError {}

impl From<LockfileError> for AuditError {
    fn from(error: LockfileError) -> Self {
        Self::Lockfile(error)
    }
}

impl From<OsvError> for AuditError {
    fn from(error: OsvError) -> Self {
        Self::Osv(error)
    }
}

// MARK: Engine

#[derive(Debug, Clone)]
pub struct AuditEngine<T = CurlOsvTransport> {
    client: OsvClient<T>,
}

impl Default for AuditEngine {
    fn default() -> Self {
        Self::with_client(OsvClient::default())
    }
}

impl<T: OsvTransport> AuditEngine<T> {
    pub fn with_client(client: OsvClient<T>) -> Self {
        Self { client }
    }

    /// Audits the packages pinned by the lockfiles in `dir`.
    pub fn audit_directory(&self, dir: &Path) -> Result<AuditReport, AuditError> {
        self.audit(load_pinned_packages(dir)?)
    }

    /// Audits what a finished `npm install` put into `dir`, which isn't
    /// necessarily what the lockfile says.
    pub fn audit_installed(&self, dir: &Path) -> Result<AuditReport, AuditError> {
        self.audit(load_installed_packages(dir)?)
    }

    /// Audits the packages pinned by a single lockfile.
    pub fn audit_lockfile(&self, path: &Path) -> Result<AuditReport, AuditError> {
        self.audit(parse_lockfile(path)?)
    }

    /// Not public, because OSV has no advisories for packages that don't exist.
    /// Only the lockfile parsers make sure that `packages` are valid.
    fn audit(&self, packages: Vec<LockedPackage>) -> Result<AuditReport, AuditError> {
        let results = self.client.query(&packages)?;
        let total_packages = packages.len();
        let mut findings: Vec<_> = packages
            .into_iter()
            .zip(results)
            .filter_map(|(package, vulnerabilities)| Finding::new(package, vulnerabilities))
            .collect();
        findings.sort_by(|a, b| {
            let key = |finding: &Finding| finding.severity.rank();
            key(a).cmp(&key(b)).then_with(|| a.package.cmp(&b.package))
        });
        Ok(AuditReport {
            total_packages,
            findings,
        })
    }
}

// MARK: Report

/// A package with at least one vulnerability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    #[serde(flatten)]
    package: LockedPackage,
    severity: Severity,
    vulnerabilities: Vec<Vulnerability>,
}

impl Finding {
    /// `None` if there are no vulnerabilities.
    fn new(package: LockedPackage, mut vulnerabilities: Vec<Vulnerability>) -> Option<Self> {
        vulnerabilities.sort_by(|a, b| {
            let key = |v: &Vulnerability| (v.severity.rank(), Reverse(v.malicious));
            key(a).cmp(&key(b)).then_with(|| a.id.cmp(&b.id))
        });
        Some(Self {
            package,
            severity: vulnerabilities.first()?.severity,
            vulnerabilities,
        })
    }

    pub fn package(&self) -> &LockedPackage {
        &self.package
    }

    /// The worst severity of the vulnerabilities.
    pub fn severity(&self) -> Severity {
        self.severity
    }

    /// Never empty. The worst ones come first.
    pub fn vulnerabilities(&self) -> &[Vulnerability] {
        &self.vulnerabilities
    }
}

/// The result of a completed audit. Can't be created in any other way, so a
/// report without findings really means that no advisories are known.
///
/// Its [`Display`](fmt::Display) implementation is the human-readable report,
/// which is safe to print to a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    total_packages: usize,
    findings: Vec<Finding>,
}

impl AuditReport {
    /// How many packages were checked.
    pub fn total_packages(&self) -> usize {
        self.total_packages
    }

    /// The worst ones come first.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// `None` if there are no findings.
    pub fn worst_severity(&self) -> Option<Severity> {
        self.findings.first().map(Finding::severity)
    }

    /// The number of advisories with this severity. One that affects several
    /// packages counts for each of them.
    pub fn count(&self, severity: Severity) -> usize {
        self.vulnerabilities()
            .filter(|v| v.severity == severity)
            .count()
    }

    /// Whether everything that was found is less severe than `threshold`.
    ///
    /// Vulnerabilities of unknown severity could be critical, so they never
    /// pass. Neither does malware.
    pub fn passes_threshold(&self, threshold: Severity) -> bool {
        !self
            .vulnerabilities()
            .any(|v| v.malicious || v.severity.reaches(threshold))
    }

    fn vulnerabilities(&self) -> impl Iterator<Item = &Vulnerability> {
        self.findings.iter().flat_map(|f| &f.vulnerabilities)
    }

    /// The report as a JSON object. `clean`, `totalPackages` and `findings`, the
    /// number of affected packages, are the same as in the macOS CLI.
    pub fn to_json(&self) -> String {
        let by_severity: Map<String, Value> = Severity::ALL
            .into_iter()
            .map(|severity| (severity.to_string(), self.count(severity).into()))
            .collect();
        let report = json!({
            "clean": self.is_clean(),
            "totalPackages": self.total_packages,
            "findings": self.findings.len(),
            "worstSeverity": self.worst_severity(),
            "bySeverity": by_severity,
            "vulnerablePackages": self.findings,
        });
        escape_non_ascii(&format!("{report:#}"))
    }
}

/// JSON may contain characters that manipulate a terminal or reorder its text.
/// They only occur in strings, where an escape sequence means the same.
fn escape_non_ascii(json: &str) -> String {
    let mut escaped = String::with_capacity(json.len());
    for c in json.chars() {
        if c.is_ascii() && c != '\u{7f}' {
            escaped.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                escaped.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    escaped
}

impl fmt::Display for AuditReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let packages = plural(self.total_packages, "package", "packages");
        let Some(worst) = self.worst_severity() else {
            return write!(f, "No known vulnerabilities in {packages}");
        };
        write!(
            f,
            "{} in {} of {packages}, worst severity: {worst}",
            plural(self.vulnerabilities().count(), "advisory", "advisories"),
            self.findings.len(),
        )?;
        for finding in &self.findings {
            write!(f, "\n\n{}", printable(&finding.package.to_string()))?;
            for vulnerability in &finding.vulnerabilities {
                write!(f, "\n{}", describe(vulnerability))?;
            }
        }
        Ok(())
    }
}

/// Advisories are untrusted, so all of their text has to be made printable.
fn describe(vulnerability: &Vulnerability) -> String {
    let label = if vulnerability.malicious {
        "MALWARE".to_owned()
    } else {
        vulnerability.severity.as_str().to_uppercase()
    };
    let summary = printable(&vulnerability.summary);
    let mut shortened: String = summary.chars().take(MAX_SUMMARY_CHARS).collect();
    if shortened.len() < summary.len() {
        shortened.push('…');
    }
    let fix = if vulnerability.fixed_versions.is_empty() {
        "no fixed version".to_owned()
    } else {
        let versions = vulnerability.fixed_versions.join(", ");
        format!("fixed in {}", printable(&versions))
    };
    format!(
        "  {label:<8}  {}: {shortened}\n            {fix}\n            {}",
        vulnerability.id, vulnerability.url
    )
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{advisory, MockTransport, TempDir};

    fn engine(transport: MockTransport) -> AuditEngine<MockTransport> {
        AuditEngine::with_client(OsvClient::with_transport(transport))
    }

    fn npm_lockfile(names: &[&str]) -> String {
        let packages: Map<String, Value> = names
            .iter()
            .map(|name| {
                let resolved = format!("https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz");
                let entry = json!({"version": "1.0.0", "resolved": resolved});
                (format!("node_modules/{name}"), entry)
            })
            .collect();
        json!({"lockfileVersion": 3, "packages": packages}).to_string()
    }

    /// Audits one package per list of advisories, given as IDs and ratings. The
    /// packages are called `a`, `b` and so on.
    fn audit(packages: &[&[(&str, &str)]]) -> AuditReport {
        let mut transport = MockTransport::new();
        let mut results = Vec::new();
        for advisories in packages {
            let ids: Vec<_> = advisories.iter().map(|(id, _)| json!({"id": id})).collect();
            results.push(json!({ "vulns": ids }));
            for (id, rating) in *advisories {
                transport = transport.detail(id, &advisory(id, rating));
            }
        }
        let transport = transport.batch(&json!({ "results": results }).to_string());
        let packages = ('a'..='z').take(packages.len());
        let packages = packages.map(|name| LockedPackage::new(name, "1.0.0"));
        engine(transport).audit(packages.collect()).unwrap()
    }

    fn report_on(details: Value) -> AuditReport {
        let id = details["id"].as_str().unwrap();
        let transport = MockTransport::new()
            .batch(&json!({"results": [{"vulns": [{"id": id}]}]}).to_string())
            .detail(id, &details.to_string());
        let packages = vec![LockedPackage::new("left-pad", "1.0.0")];
        engine(transport).audit(packages).unwrap()
    }

    // MARK: Auditing

    #[test]
    fn audits_the_lockfiles_of_a_directory() {
        let dir = TempDir::new();
        dir.write("package-lock.json", &npm_lockfile(&["a", "b"]));
        let transport = MockTransport::new()
            .batch(r#"{"results":[{},{"vulns":[{"id":"GHSA-1"}]}]}"#)
            .detail("GHSA-1", &advisory("GHSA-1", "HIGH"));
        let report = engine(transport).audit_directory(dir.path()).unwrap();

        assert_eq!(report.total_packages(), 2);
        assert_eq!(report.findings().len(), 1);
        let finding = &report.findings()[0];
        assert_eq!(finding.package(), &LockedPackage::new("b", "1.0.0"));
        assert_eq!(finding.severity(), Severity::High);
        assert_eq!(finding.vulnerabilities()[0].id, "GHSA-1");
    }

    #[test]
    fn audits_what_is_installed() {
        let dir = TempDir::new();
        dir.write("package-lock.json", &npm_lockfile(&["a"]));
        dir.write(
            "node_modules/.package-lock.json",
            &npm_lockfile(&["a", "evil"]),
        );
        let clean = |count| {
            let results = vec![json!({}); count];
            MockTransport::new().batch(&json!({ "results": results }).to_string())
        };
        let installed = engine(clean(2)).audit_installed(dir.path()).unwrap();
        assert_eq!(installed.total_packages(), 2);

        let path = dir.path().join("package-lock.json");
        let pinned = engine(clean(1)).audit_lockfile(&path).unwrap();
        assert_eq!(pinned.total_packages(), 1);
    }

    #[test]
    fn projects_without_dependencies_are_clean() {
        let dir = TempDir::new();
        dir.write("package-lock.json", &npm_lockfile(&[]));
        // Doesn't need a request.
        let report = engine(MockTransport::new())
            .audit_directory(dir.path())
            .unwrap();
        assert!(report.is_clean());
        assert_eq!(report.total_packages(), 0);
    }

    #[test]
    fn incomplete_audits_fail() {
        let dir = TempDir::new();
        let audit = |transport| engine(transport).audit_directory(dir.path());
        assert_eq!(
            audit(MockTransport::new()),
            Err(AuditError::Lockfile(LockfileError::NotFound))
        );

        dir.write("package-lock.json", &npm_lockfile(&["a"]));
        let offline = audit(MockTransport::new());
        assert!(matches!(offline, Err(AuditError::Osv(_))), "{offline:?}");
        let without_details = MockTransport::new().batch(r#"{"results":[{"vulns":[{"id":"X"}]}]}"#);
        assert!(audit(without_details).is_err());

        dir.write("yarn.lock", "");
        let unreadable = audit(MockTransport::new().batch(r#"{"results":[{}]}"#));
        assert!(
            matches!(unreadable, Err(AuditError::Lockfile(_))),
            "{unreadable:?}"
        );
    }

    #[test]
    fn worst_findings_come_first() {
        let report = audit(&[
            &[("GHSA-1", "LOW")],
            &[],
            &[
                ("GHSA-2", "MODERATE"),
                ("GHSA-3", "CRITICAL"),
                ("MAL-1", ""),
            ],
            &[("GHSA-4", "?"), ("GHSA-5", "HIGH")],
            &[("GHSA-1", "LOW")],
        ]);
        let order: Vec<_> = report
            .findings()
            .iter()
            .map(|finding| {
                let ids = finding.vulnerabilities().iter().map(|v| v.id.as_str());
                (
                    finding.package().name.as_str(),
                    ids.collect::<Vec<_>>().join(" "),
                )
            })
            .collect();
        let expected = [
            ("c", "MAL-1 GHSA-3 GHSA-2"),
            ("d", "GHSA-4 GHSA-5"),
            ("a", "GHSA-1"),
            ("e", "GHSA-1"),
        ];
        assert_eq!(order, expected.map(|(name, ids)| (name, ids.to_owned())));
        assert_eq!(report.worst_severity(), Some(Severity::Critical));
        assert_eq!(report.count(Severity::Critical), 2);
        assert_eq!(report.count(Severity::Low), 2);
    }

    // MARK: Threshold

    #[test]
    fn threshold_is_inclusive() {
        let report = audit(&[&[("GHSA-1", "LOW"), ("GHSA-2", "MODERATE")]]);
        assert!(report.passes_threshold(Severity::Critical));
        assert!(report.passes_threshold(Severity::High));
        assert!(!report.passes_threshold(Severity::Moderate));
        assert!(!report.passes_threshold(Severity::Low));
        assert!(!report.passes_threshold(Severity::Unknown));
    }

    #[test]
    fn only_clean_reports_pass_every_threshold() {
        for threshold in Severity::ALL {
            assert!(audit(&[&[]]).passes_threshold(threshold));
            for advisory in [("GHSA-1", "?"), ("GHSA-1", "CRITICAL"), ("MAL-1", "LOW")] {
                let report = audit(&[&[("GHSA-2", "LOW"), advisory]]);
                assert!(
                    !report.passes_threshold(threshold),
                    "{advisory:?} {threshold}"
                );
            }
        }
    }

    // MARK: Formatting

    #[test]
    fn human_readable_report() {
        assert_eq!(
            audit(&[&[]]).to_string(),
            "No known vulnerabilities in 1 package"
        );
        let report = report_on(json!({
            "id": "GHSA-1",
            "summary": "bad",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"ranges": [{"events": [{"fixed": "1.0.5"}, {"fixed": "2.0.1"}]}]}],
        }));
        assert_eq!(
            report.to_string(),
            "1 advisory in 1 of 1 package, worst severity: high\n\
             \n\
             left-pad@1.0.0\n\
             \x20 HIGH      GHSA-1: bad\n\
             \x20           fixed in 1.0.5, 2.0.1\n\
             \x20           https://osv.dev/vulnerability/GHSA-1"
        );

        let report = audit(&[&[("MAL-1", ""), ("GHSA-1", "?")], &[]]).to_string();
        assert!(report.starts_with("2 advisories in 1 of 2 packages, worst severity: critical\n"));
        assert!(report.contains("\n  MALWARE   MAL-1: summary of MAL-1\n            no fixed"));
        assert!(report.contains("\n  UNKNOWN   GHSA-1: "));
    }

    #[test]
    fn json_report() {
        let report = report_on(json!({
            "id": "GHSA-1",
            "summary": "bad",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"ranges": [{"events": [{"fixed": "1.0.5"}]}]}],
        }));
        assert_eq!(
            serde_json::from_str::<Value>(&report.to_json()).unwrap(),
            json!({
                "clean": false,
                "totalPackages": 1,
                "findings": 1,
                "worstSeverity": "high",
                "bySeverity": {"critical": 0, "unknown": 0, "high": 1, "moderate": 0, "low": 0},
                "vulnerablePackages": [{
                    "name": "left-pad",
                    "version": "1.0.0",
                    "severity": "high",
                    "vulnerabilities": [{
                        "id": "GHSA-1",
                        "summary": "bad",
                        "severity": "high",
                        "malicious": false,
                        "url": "https://osv.dev/vulnerability/GHSA-1",
                        "fixedVersions": ["1.0.5"],
                    }],
                }],
            })
        );

        let clean: Value = serde_json::from_str(&audit(&[&[]]).to_json()).unwrap();
        assert_eq!(clean["clean"], true);
        assert_eq!(clean["worstSeverity"], Value::Null);
        assert_eq!(clean["vulnerablePackages"], json!([]));
    }

    #[test]
    fn reports_cannot_manipulate_the_terminal() {
        let summary = "a\u{1b}[2J\u{9b}2J\u{7f}\n\u{202e}b 😀";
        let report = report_on(json!({
            "id": "GHSA-1",
            "summary": summary,
            "affected": [{"ranges": [{"events": [{"fixed": "1\u{1b}[2J"}]}]}],
        }));
        let text = report.to_string();
        assert!(text.contains("GHSA-1: a [2J 2J   b 😀\n"), "{text}");
        assert!(!text.contains(|c: char| c != '\n' && c.is_control()));

        let json = report.to_json();
        assert!(json.chars().all(|c| c == '\n' || (' '..='~').contains(&c)));
        let parsed: Value = serde_json::from_str(&json).unwrap();
        let vulnerability = &parsed["vulnerablePackages"][0]["vulnerabilities"][0];
        assert_eq!(vulnerability["summary"], summary);
    }

    #[test]
    fn long_summaries_are_shortened() {
        let report = report_on(json!({"id": "GHSA-1", "summary": "ä".repeat(101)})).to_string();
        assert!(report.contains(&format!(": {}…\n", "ä".repeat(100))));
        let report = report_on(json!({"id": "GHSA-1", "summary": "ä".repeat(100)})).to_string();
        assert!(report.contains(&format!(": {}\n", "ä".repeat(100))));
    }
}
