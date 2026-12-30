//! Keeps a sandbox that writes directly to the workspace from planting files that
//! act on the host.
//!
//! The guest cannot change a `.git` or `.fend.toml` that exists when its VM starts.
//! But it can create one that does not. A later `git status` on the host would run
//! commands from the first, and the next `fend` would obey the second. So whatever
//! turns up at these places is moved out of the way.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::dirfd::{Dir, Kind};
use super::{project_hash, PROTECTED_NAMES};
use crate::private_dir::ensure_private_dir;

pub(crate) const QUARANTINE_DIR: &str = "quarantine";
const GUARDS_DIR: &str = "guards";

/// The most to copy if the quarantine is on another file system than the workspace.
const MAX_COPIED_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct GuardRecord {
    workspace: PathBuf,
    absent: Vec<String>,
}

/// Remembers which protected files a workspace did not have.
#[derive(Debug)]
pub struct WorkspaceGuard {
    workspace: PathBuf,
    quarantine: PathBuf,
    absent: Vec<&'static str>,
    record_path: Option<PathBuf>,
}

impl WorkspaceGuard {
    /// To be called before the guest can write to `workspace`. `home` is fend's
    /// home directory.
    pub fn new(workspace: &Path, home: &Path) -> io::Result<Self> {
        let dir = Dir::open(workspace)?;
        let quarantine = home.join(QUARANTINE_DIR);
        let record_path = guard_record_path(home, workspace);
        let saved = load_guard_record(&record_path, workspace);

        let mut absent = Vec::new();
        for name in PROTECTED_NAMES {
            if saved.iter().any(|s| s == name) || dir.metadata(OsStr::new(name))?.is_none() {
                absent.push(name);
            }
        }
        let persisted = if absent.is_empty() {
            let _ = fs::remove_file(&record_path);
            None
        } else {
            save_guard_record(&record_path, workspace, &absent)?;
            Some(record_path)
        };
        Ok(Self {
            workspace: workspace.to_path_buf(),
            quarantine,
            absent,
            record_path: persisted,
        })
    }

    /// Move protected files that did not exist before into the quarantine, or
    /// delete them if they are symlinks. Returns a warning for each.
    pub fn check(&self) -> Vec<String> {
        self.check_detailed().0
    }

    fn check_detailed(&self) -> (Vec<String>, bool) {
        let mut warnings = Vec::new();
        let mut all_ok = true;
        for name in &self.absent {
            match self.quarantine(name) {
                Ok(None) => {}
                Ok(Some(what)) => warnings.push(format!(
                    "security warning: {name} appeared in {} while a sandbox could write to it, \
                     and was {what}. It could have run commands on this host. If it is yours, \
                     stop the VM before you restore it",
                    self.workspace.display()
                )),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    all_ok = false;
                    warnings.push(format!(
                        "security warning: {name} appeared in {} while a sandbox could write to it, \
                         and could not be moved away: {error}. Delete it before you use git or fend \
                         there",
                        self.workspace.display()
                    ));
                }
            }
        }
        (warnings, all_ok)
    }

    /// Returns what was done, if anything.
    fn quarantine(&self, name: &str) -> io::Result<Option<String>> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let workspace = Dir::open(&self.workspace)?;
        let name = OsStr::new(name);
        let Some(metadata) = workspace.metadata(name)? else {
            return Ok(None);
        };
        if metadata.kind == Kind::Symlink {
            return match workspace.remove_file(name) {
                // Another session of the same project was faster.
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                result => result.map(|()| Some("deleted, as it was a symlink".to_string())),
            };
        }

        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let id = format!(
            "{}-{seconds}-{}-{}",
            &project_hash(&self.workspace)[..12],
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = self.quarantine.join(&id);
        ensure_private_dir(&self.quarantine)?;
        ensure_private_dir(&path)?;
        let target = Dir::open(&path)?;
        // Under its own name it would work just as well in here.
        let new_name = format!("quarantined{}", name.to_string_lossy());
        let new_name = OsStr::new(&new_name);

        if metadata.kind == Kind::Dir {
            // Only directories that are writable can be moved. If this fails, so
            // does the move.
            let _ = workspace.set_entry_mode(name, 0o700);
        }
        match workspace.rename(name, &target, new_name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let _ = std::fs::remove_dir(&path);
                return Ok(None);
            }
            Err(error) if error.raw_os_error() == Some(libc::EXDEV) => {
                return move_by_copying(&workspace, name, &target, new_name, &id)
                    .map(|left| match left {
                        None => moved_to(&path.join(new_name)),
                        Some(left) => {
                            let _ = std::fs::remove_dir_all(&path);
                            format!("renamed to {}", self.workspace.join(left).display())
                        }
                    })
                    .map(Some);
            }
            Err(error) => return Err(error),
        }
        Ok(Some(moved_to(&path.join(new_name))))
    }
}

impl Drop for WorkspaceGuard {
    fn drop(&mut self) {
        let Some(record_path) = self.record_path.take() else {
            return;
        };
        let (_, all_ok) = self.check_detailed();
        if all_ok {
            let _ = fs::remove_file(record_path);
        }
    }
}

/// Quarantine protected files left behind by a daemon that died uncleanly.
///
/// Called on daemon startup right after orphan VMs have been stopped, before
/// accepting new client requests. Each saved guard record is removed only after
/// its check finishes without error (or its workspace no longer exists).
pub fn sweep_saved_guards(home: &Path) -> Vec<(PathBuf, Vec<String>)> {
    let quarantine = home.join(QUARANTINE_DIR);
    let guards_dir = home.join(GUARDS_DIR);
    let Ok(entries) = fs::read_dir(&guards_dir) else {
        return Vec::new();
    };
    let mut results = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(OsStr::to_str) != Some("json") {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<GuardRecord>(&bytes) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        let absent: Vec<&'static str> = PROTECTED_NAMES
            .into_iter()
            .filter(|name| record.absent.iter().any(|saved| saved == name))
            .collect();
        if absent.is_empty() {
            let _ = fs::remove_file(&path);
            continue;
        }
        let guard = WorkspaceGuard {
            workspace: record.workspace.clone(),
            quarantine: quarantine.clone(),
            absent,
            record_path: None,
        };
        let (warnings, all_ok) = guard.check_detailed();
        if all_ok {
            let _ = fs::remove_file(&path);
        }
        if !warnings.is_empty() {
            results.push((record.workspace, warnings));
        }
    }
    results
}

fn guard_record_path(home: &Path, workspace: &Path) -> PathBuf {
    home.join(GUARDS_DIR)
        .join(format!("{}.json", project_hash(workspace)))
}

fn load_guard_record(path: &Path, workspace: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let Ok(record) = serde_json::from_slice::<GuardRecord>(&bytes) else {
        return Vec::new();
    };
    if record.workspace == workspace {
        record.absent
    } else {
        Vec::new()
    }
}

fn save_guard_record(path: &Path, workspace: &Path, absent: &[&str]) -> io::Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let guards_dir = path.parent().unwrap_or(Path::new("/"));
    ensure_private_dir(guards_dir)?;
    let record = GuardRecord {
        workspace: workspace.to_path_buf(),
        absent: absent.iter().map(|name| (*name).to_string()).collect(),
    };
    let payload = serde_json::to_vec(&record).map_err(io::Error::other)?;
    let tmp = guards_dir.join(format!(
        ".guard-{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let write = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if write.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write
}

fn moved_to(path: &Path) -> String {
    format!("moved to {}", path.display())
}

/// Move `name` to another file system. If it cannot be copied, it stays under
/// another name, which is returned.
fn move_by_copying(
    workspace: &Dir,
    name: &OsStr,
    target: &Dir,
    new_name: &OsStr,
    id: &str,
) -> io::Result<Option<String>> {
    // First of all, make it harmless.
    let aside = format!(".fend-quarantine-{id}");
    workspace.rename(name, workspace, OsStr::new(&aside))?;
    let mut budget = MAX_COPIED_BYTES;
    let copied = workspace.copy_all(OsStr::new(&aside), target, new_name, &mut budget);
    let moved = copied.and_then(|()| workspace.remove_all(OsStr::new(&aside)));
    Ok(moved.is_err().then_some(aside))
}

#[cfg(test)]
mod tests {
    use super::super::test_dir::TestDir;
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Fixture {
        root: TestDir,
        workspace: PathBuf,
        home: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let root = TestDir::new();
            let workspace = root.path().join("project");
            fs::create_dir(&workspace).unwrap();
            Self {
                home: root.path().join("home"),
                workspace,
                root,
            }
        }

        fn guard(&self) -> WorkspaceGuard {
            WorkspaceGuard::new(&self.workspace, &self.home).unwrap()
        }

        /// The files in all quarantine directories.
        fn quarantined(&self) -> Vec<PathBuf> {
            let Ok(incidents) = fs::read_dir(self.home.join(QUARANTINE_DIR)) else {
                return Vec::new();
            };
            let mut files: Vec<PathBuf> = incidents
                .filter_map(|entry| {
                    let path = entry.ok()?.path();
                    (path.file_name() != Some(OsStr::new(GUARDS_DIR))).then_some(path)
                })
                .flat_map(|incident| fs::read_dir(incident).unwrap())
                .map(|entry| entry.unwrap().path())
                .collect();
            files.sort();
            files
        }
    }

    #[test]
    fn new_protected_files_are_quarantined() {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        assert_eq!(guard.check(), Vec::<String>::new());

        fs::create_dir_all(fixture.workspace.join(".git/hooks")).unwrap();
        fs::write(fixture.workspace.join(".git/config"), "evil").unwrap();
        fs::set_permissions(
            fixture.workspace.join(".git"),
            fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        fs::write(fixture.workspace.join(".fend.toml"), "evil").unwrap();
        let warnings = guard.check();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("security warning: .git appeared"));
        assert!(warnings[1].contains("security warning: .fend.toml appeared"));
        assert!(fs::read_dir(&fixture.workspace).unwrap().next().is_none());

        let mut files = fixture.quarantined();
        files.sort_by_key(|file| file.file_name().unwrap().to_owned());
        let [toml, git] = &files[..] else {
            panic!("{files:?}");
        };
        assert!(git.ends_with("quarantined.git"));
        assert_eq!(fs::read(git.join("config")).unwrap(), b"evil");
        assert_eq!(fs::read(toml).unwrap(), b"evil");
        for dir in [git.parent().unwrap(), &fixture.home.join(QUARANTINE_DIR)] {
            assert_eq!(
                fs::metadata(dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert!(warnings[0].contains(git.to_str().unwrap()));
        assert_eq!(guard.check(), Vec::<String>::new());

        // It can be planted again as long as the VM runs.
        fs::write(fixture.workspace.join(".git"), "gitdir: /evil").unwrap();
        assert_eq!(guard.check().len(), 1);
        assert_eq!(fixture.quarantined().len(), 3);
    }

    #[test]
    fn existing_files_stay() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.workspace.join(".git")).unwrap();
        let guard = fixture.guard();
        assert_eq!(guard.check(), Vec::<String>::new());
        assert!(fixture.workspace.join(".git").exists());

        fs::write(fixture.workspace.join(".fend.toml"), "").unwrap();
        assert_eq!(guard.check().len(), 1);
        assert!(fixture.workspace.join(".git").exists());
    }

    #[test]
    fn symlinks_are_deleted_but_not_followed() {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let outside = fixture.root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("file"), "mine").unwrap();
        symlink(&outside, fixture.workspace.join(".git")).unwrap();
        symlink("/nonexistent", fixture.workspace.join(".fend.toml")).unwrap();

        let warnings = guard.check();
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().all(|w| w.contains("symlink")));
        assert!(fs::read_dir(&fixture.workspace).unwrap().next().is_none());
        assert_eq!(fs::read(outside.join("file")).unwrap(), b"mine");
        assert_eq!(fixture.quarantined(), Vec::<PathBuf>::new());
    }

    #[test]
    fn other_file_systems_get_a_copy() {
        let fixture = Fixture::new();
        let source = fixture.workspace.join(".git");
        fs::create_dir_all(source.join("hooks")).unwrap();
        fs::write(source.join("hooks/pre-commit"), "evil").unwrap();
        symlink("/etc/passwd", source.join("link")).unwrap();
        let target = fixture.root.path().join("target");
        fs::create_dir(&target).unwrap();

        let workspace = Dir::open(&fixture.workspace).unwrap();
        let left = move_by_copying(
            &workspace,
            OsStr::new(".git"),
            &Dir::open(&target).unwrap(),
            OsStr::new("copy"),
            "id",
        );
        assert_eq!(left.unwrap(), None);
        assert!(fs::read_dir(&fixture.workspace).unwrap().next().is_none());
        let copy = target.join("copy");
        assert_eq!(fs::read(copy.join("hooks/pre-commit")).unwrap(), b"evil");
        let link = fs::read_link(copy.join("link")).unwrap();
        assert_eq!(link, Path::new("/etc/passwd"));

        // The copy exists already, so this one fails and is only renamed.
        fs::create_dir(&source).unwrap();
        let left = move_by_copying(
            &workspace,
            OsStr::new(".git"),
            &Dir::open(&target).unwrap(),
            OsStr::new("copy"),
            "id",
        );
        assert_eq!(left.unwrap().as_deref(), Some(".fend-quarantine-id"));
        assert!(!source.exists());
        assert!(fixture.workspace.join(".fend-quarantine-id").exists());
    }

    #[test]
    fn a_missing_workspace_cannot_be_guarded() {
        let fixture = Fixture::new();
        assert!(WorkspaceGuard::new(Path::new("/nonexistent/x"), &fixture.home).is_err());
    }

    #[test]
    fn persisted_guard_survives_crash_and_quarantines_on_sweep() {
        let fixture = Fixture::new();
        let guard = fixture.guard();
        let record = guard_record_path(&fixture.home, &fixture.workspace);
        assert!(record.exists());
        assert_eq!(
            fs::metadata(&record).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Simulate daemon SIGKILL before drop runs.
        std::mem::forget(guard);
        fs::create_dir_all(fixture.workspace.join(".git/hooks")).unwrap();
        fs::write(fixture.workspace.join(".git/config"), "evil").unwrap();

        // A new guard before sweep still honors the persisted absent list.
        let reloaded = fixture.guard();
        assert_eq!(reloaded.absent, vec![".git", ".fend.toml"]);
        std::mem::forget(reloaded);

        // Startup sweep quarantines the planted .git and removes the guard record.
        let swept = sweep_saved_guards(&fixture.home);
        assert_eq!(swept.len(), 1, "{swept:?}");
        assert_eq!(swept[0].0, fixture.workspace);
        assert!(swept[0].1[0].contains("security warning: .git appeared"));
        assert!(!fixture.workspace.join(".git").exists());
        assert!(!record.exists());
        assert_eq!(fixture.quarantined().len(), 1);
    }

    #[test]
    fn clean_drop_removes_guard_record() {
        let fixture = Fixture::new();
        let record = guard_record_path(&fixture.home, &fixture.workspace);
        {
            let _guard = fixture.guard();
            assert!(record.exists());
        }
        assert!(!record.exists());
    }
}
