//! Helpers shared by the tests of this crate.

use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicUsize, Ordering};

use fend_audit::{AuditEngine, AuditReport, OsvClient, OsvError, OsvTransport};
use serde_json::json;

/// A new directory that is deleted when this is dropped. Its path contains no
/// symlinks.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let count = COUNT.fetch_add(1, Ordering::SeqCst);
        let parent = std::env::temp_dir().canonicalize().unwrap();
        let path = parent.join(format!("fend-cli-test-{}-{count}", process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Writes a file, whose parent directories are created as needed.
    pub fn write(&self, name: &str, contents: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Knows at most one advisory, `ADVISORY-1`, which affects every package.
pub(crate) struct FakeOsv {
    severity: Option<&'static str>,
}

impl OsvTransport for FakeOsv {
    /// Only for a single package.
    fn query_batch(&self, _: &[u8]) -> Result<Vec<u8>, OsvError> {
        let response = match self.severity {
            Some(_) => json!({"results": [{"vulns": [{"id": "ADVISORY-1"}]}]}),
            None => json!({"results": [{}]}),
        };
        Ok(response.to_string().into_bytes())
    }

    fn vulnerability(&self, id: &str) -> Result<Vec<u8>, OsvError> {
        let details = json!({
            "id": id,
            "summary": "bad",
            "database_specific": {"severity": self.severity},
        });
        Ok(details.to_string().into_bytes())
    }
}

/// A `package-lock.json` with one package.
pub(crate) const LOCKFILE: &str = r#"{"lockfileVersion": 3, "packages": {"node_modules/left-pad": {
    "version": "1.0.0",
    "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"
}}}"#;

/// `finding` is how OSV rates the vulnerability of the package, if it has one.
pub(crate) fn osv_engine(finding: Option<&'static str>) -> AuditEngine<FakeOsv> {
    AuditEngine::with_client(OsvClient::with_transport(FakeOsv { severity: finding }))
}

/// Audits [`LOCKFILE`], which is written to `dir`.
pub(crate) fn audit_report(dir: &TempDir, finding: Option<&'static str>) -> AuditReport {
    dir.write("package-lock.json", LOCKFILE);
    osv_engine(finding).audit_directory(dir.path()).unwrap()
}
