//! Audits JavaScript lockfiles against <https://osv.dev>.
//!
//! Everything here fails closed: a package that can't be identified or looked
//! up is an error, never a package without advisories. An [`AuditReport`]
//! therefore only exists if every package was checked.
//!
//! This crate knows nothing about sandboxes, configuration or terminals.

mod engine;
mod intent;
mod lockfile;
mod osv;
#[cfg(test)]
mod test_support;

use std::path::Path;

pub use engine::{AuditEngine, AuditError, AuditReport, Finding};
pub use intent::{parse_install_intent, InstallIntent, PackageManager, PackageSpec};
pub use lockfile::{
    load_installed_packages, load_pinned_packages, parse_lockfile, parse_lockfile_contents,
    LockedPackage, LockfileError, LockfileKind,
};
pub use osv::{
    CurlOsvTransport, OsvClient, OsvError, OsvTransport, ParseSeverityError, Severity,
    Vulnerability, MAX_BATCH_SIZE,
};

/// Audits the packages pinned by the lockfiles in `dir` through OSV.dev.
pub fn audit_directory(dir: &Path) -> Result<AuditReport, AuditError> {
    AuditEngine::default().audit_directory(dir)
}
