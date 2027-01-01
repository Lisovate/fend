//! Whether a project gets the egress that its `.fend.toml` asks for.
//!
//! That file comes with the repository being sandboxed, so it must not be able
//! to open the sandbox by itself. The user approves its content once, and again
//! whenever it changes. Approvals are kept outside of all workspaces, where no
//! sandbox can write.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process;

use super::{HostRule, PolicyLayer, OFFLINE_PRESET};
use crate::private_dir::ensure_private_dir;
use crate::sha256::sha256_hex;

const APPROVALS_DIR: &str = "approved-policies";

/// Permission bits that would let other users change an approval.
const WRITABLE_BY_OTHERS: u32 = 0o022;

/// The egress that a project asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressGrants {
    pub presets: Vec<String>,
    pub allow_hosts: Vec<HostRule>,
}

impl EgressGrants {
    pub(super) fn requested_by(project: &PolicyLayer) -> Self {
        let presets = project.presets.iter();
        Self {
            presets: presets
                .filter(|name| *name != OFFLINE_PRESET)
                .cloned()
                .collect(),
            allow_hosts: project.allow_hosts.clone(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.presets.is_empty() && self.allow_hosts.is_empty()
    }
}

/// One indented line per preset and host.
impl fmt::Display for EgressGrants {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let presets = self.presets.iter().map(|name| format!("  preset {name}"));
        let hosts = self.allow_hosts.iter().map(|rule| format!("  host {rule}"));
        let lines: Vec<String> = presets.chain(hosts).collect();
        f.write_str(&lines.join("\n"))
    }
}

/// When to grant what a project asks for.
#[derive(Debug, Clone, Copy)]
pub enum ProjectTrust<'a> {
    /// If the current content of its `.fend.toml` is approved.
    IfApproved(&'a ApprovalStore),
    /// Always, as the user said so for this one command.
    Always,
}

/// What became of a project's requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectApproval {
    /// It asks for no egress.
    NotNeeded,
    Approved,
    /// Granted because of [`ProjectTrust::Always`].
    Trusted,
    NotApproved,
}

impl ProjectApproval {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotNeeded => "not_needed",
            Self::Approved => "approved",
            Self::Trusted => "trusted",
            Self::NotApproved => "not_approved",
        }
    }
}

/// The approved project policies: one file per workspace, named after the hash
/// of its path and containing the hash of the approved `.fend.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalStore {
    dir: PathBuf,
}

impl ApprovalStore {
    /// `fend_home` is usually `~/.fend`.
    pub fn new(fend_home: &Path) -> Self {
        Self {
            dir: fend_home.join(APPROVALS_DIR),
        }
    }

    /// No sandbox may be able to write here.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether a `.fend.toml` with this SHA-256 is approved for `workspace`.
    pub fn is_approved(&self, workspace: &Path, sha256: &str) -> io::Result<bool> {
        let path = self.entry(workspace)?;
        let dir = match fs::symlink_metadata(&self.dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            metadata => metadata?,
        };
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        let file = match file {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            file => file?,
        };
        let metadata = file.metadata()?;
        if !dir.is_dir() || !metadata.is_file() || !is_ours(&dir) || !is_ours(&metadata) {
            return Ok(false);
        }
        let mut approved = Vec::new();
        file.take(sha256.len() as u64 + 2)
            .read_to_end(&mut approved)?;
        Ok(approved.trim_ascii_end() == sha256.as_bytes())
    }

    /// Approve a `.fend.toml` with this SHA-256, instead of any earlier one.
    pub fn approve(&self, workspace: &Path, sha256: &str) -> io::Result<()> {
        let path = self.entry(workspace)?;
        ensure_private_dir(&self.dir)?;
        let temporary = path.with_extension(format!("tmp-{}", process::id()));
        // Left behind by a process that had the same ID.
        match fs::remove_file(&temporary) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .and_then(|mut file| writeln!(file, "{sha256}"))
            .and_then(|()| fs::rename(&temporary, &path));
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written
    }

    fn entry(&self, workspace: &Path) -> io::Result<PathBuf> {
        let workspace = fs::canonicalize(workspace)?;
        let name = sha256_hex(workspace.as_os_str().as_encoded_bytes());
        Ok(self.dir.join(name))
    }
}

fn is_ours(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid() cannot fail and touches no memory.
    let own = unsafe { libc::geteuid() };
    metadata.uid() == own && metadata.mode() & WRITABLE_BY_OTHERS == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Fixture {
        root: PathBuf,
        store: ApprovalStore,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("fend-core-approval-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            for project in ["a", "b"] {
                fs::create_dir_all(root.join(project)).unwrap();
            }
            let store = ApprovalStore::new(&root.join("home"));
            Self { root, store }
        }

        fn is_approved(&self, project: &str, content: &str) -> bool {
            let sha256 = sha256_hex(content.as_bytes());
            let workspace = self.root.join(project);
            self.store.is_approved(&workspace, &sha256).unwrap()
        }

        fn approve(&self, project: &str, content: &str) {
            let sha256 = sha256_hex(content.as_bytes());
            let workspace = self.root.join(project);
            self.store.approve(&workspace, &sha256).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn approvals_are_for_one_workspace_and_one_content() {
        let fixture = Fixture::new("content");
        assert!(!fixture.is_approved("a", "x"));
        fixture.approve("a", "x");
        assert!(fixture.is_approved("a", "x"));
        assert!(!fixture.is_approved("a", "y"));
        assert!(!fixture.is_approved("b", "x"));

        // The same workspace under another name.
        symlink("a", fixture.root.join("link")).unwrap();
        assert!(fixture.is_approved("link", "x"));

        fixture.approve("a", "y");
        assert!(fixture.is_approved("a", "y"));
        assert!(!fixture.is_approved("a", "x"));
        assert_eq!(fs::read_dir(fixture.store.dir()).unwrap().count(), 1);
    }

    #[test]
    fn approvals_are_private() {
        let fixture = Fixture::new("private");
        fixture.approve("a", "x");
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = fixture.store.dir();
        assert_eq!(dir, fixture.root.join("home/approved-policies"));
        assert_eq!(mode(dir), 0o700);
        let file = fs::read_dir(dir).unwrap().next().unwrap().unwrap().path();
        assert_eq!(mode(&file), 0o600);

        // Somebody else may have written these.
        for path in [dir, &file] {
            let original = mode(path);
            fs::set_permissions(path, Permissions::from_mode(0o777)).unwrap();
            assert!(!fixture.is_approved("a", "x"), "{}", path.display());
            fs::set_permissions(path, Permissions::from_mode(original)).unwrap();
        }
        assert!(fixture.is_approved("a", "x"));

        let elsewhere = fixture.root.join("elsewhere");
        fs::rename(&file, &elsewhere).unwrap();
        symlink(&elsewhere, &file).unwrap();
        let sha256 = sha256_hex(b"x");
        let result = fixture.store.is_approved(&fixture.root.join("a"), &sha256);
        assert!(!matches!(result, Ok(true)));
    }
}
