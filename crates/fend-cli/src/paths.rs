//! Where fend keeps its files on the host.

use std::env;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use fend_core::ipc;
use fend_core::policy::ApprovalStore;
use fend_core::sha256::sha256_hex;

/// Digits of a hash that name a project's cache directory.
const PROJECT_ID_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPaths {
    /// `$FEND_HOME`, or else `~/.fend`.
    pub home: PathBuf,
    /// Kernel, initrd and root filesystem: `$FEND_RUNTIME_DIR`, or else a
    /// directory for this platform in `home`.
    pub runtime_dir: PathBuf,
    /// Programs that VMs can use: `$FEND_TOOLS_DIR`, or else `tools` in `home`.
    pub tools_dir: PathBuf,
    /// Package caches: `$FEND_CACHE_DIR`, or else `cache/npm` in `home`.
    pub cache_dir: PathBuf,
}

impl HostPaths {
    pub fn from_env() -> Result<Self, String> {
        Self::resolve(|name| env::var_os(name))
    }

    fn resolve(var: impl Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        // A relative path would be looked up in the current directory, which is
        // usually the untrusted project.
        let dir = |name: &str| match var(name).filter(|value| !value.is_empty()) {
            None => Ok(None),
            Some(value) => Some(PathBuf::from(value))
                .filter(|path| path.is_absolute())
                .map(Some)
                .ok_or_else(|| format!("${name} must be an absolute path")),
        };
        let home = match dir("FEND_HOME")? {
            Some(home) => home,
            None => dir("HOME")?
                .ok_or("cannot locate fend's files: HOME is not set")?
                .join(".fend"),
        };
        let runtime = if cfg!(target_os = "macos") {
            "runtime/macos-arm64"
        } else {
            "runtime/linux-x86_64"
        };
        Ok(Self {
            runtime_dir: dir("FEND_RUNTIME_DIR")?.unwrap_or_else(|| home.join(runtime)),
            tools_dir: dir("FEND_TOOLS_DIR")?.unwrap_or_else(|| home.join("tools")),
            cache_dir: dir("FEND_CACHE_DIR")?.unwrap_or_else(|| home.join("cache/npm")),
            home,
        })
    }

    /// The package cache of one project. Sharing it between projects would let
    /// one put packages into the other.
    pub fn project_cache(&self, workspace: &Path) -> PathBuf {
        let id = sha256_hex(workspace.as_os_str().as_encoded_bytes());
        self.cache_dir.join(&id[..PROJECT_ID_LEN])
    }

    /// The project policies that the user has approved.
    pub fn approvals(&self) -> ApprovalStore {
        ApprovalStore::new(&self.home)
    }

    /// Fail if a VM could change fend's own files through the workspace, and
    /// with them what later VMs run or may access.
    pub fn check_workspace(&self, workspace: &Path, user_policy: &Path) -> Result<(), String> {
        let state_dir = ipc::default_state_dir();
        let approvals = self.approvals();
        for own in [
            &self.home,
            &self.runtime_dir,
            &self.tools_dir,
            &self.cache_dir,
            &state_dir,
            approvals.dir(),
            user_policy,
        ] as [&Path; 7]
        {
            let own = canonical(own);
            if own.starts_with(workspace) || workspace.starts_with(&own) {
                return Err(format!(
                    "{} cannot be the workspace, because the sandbox could then change fend's \
                     own files in {}; use the directory of a project",
                    workspace.display(),
                    own.display()
                ));
            }
        }
        Ok(())
    }
}

/// The real path, also if its end does not exist yet.
fn canonical(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|existing| {
            let rest = path.strip_prefix(existing).ok()?;
            Some(existing.canonicalize().ok()?.join(rest))
        })
        .unwrap_or_else(|| path.to_path_buf())
}

/// The real path of the given directory, or else of the current one.
pub fn workspace(given: Option<&Path>) -> Result<PathBuf, String> {
    let path = given.unwrap_or(Path::new("."));
    let failed = |error: io::Error| format!("workspace {}: {error}", path.display());
    let real = path.canonicalize().map_err(failed)?;
    if !real.is_dir() {
        return Err(format!("workspace {} is not a directory", path.display()));
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::os::unix::fs::symlink;

    fn resolve(vars: &[(&str, &str)]) -> Result<HostPaths, String> {
        HostPaths::resolve(|name| {
            let var = vars.iter().find(|(key, _)| *key == name);
            var.map(|(_, value)| value.into())
        })
    }

    #[test]
    fn locations_and_their_overrides() {
        let paths = resolve(&[("HOME", "/h"), ("FEND_HOME", "")]).unwrap();
        assert_eq!(paths.home, Path::new("/h/.fend"));
        assert!(paths.runtime_dir.starts_with("/h/.fend/runtime"));
        assert_eq!(paths.tools_dir, Path::new("/h/.fend/tools"));
        assert_eq!(paths.cache_dir, Path::new("/h/.fend/cache/npm"));

        let paths = resolve(&[
            ("FEND_HOME", "/f"),
            ("FEND_RUNTIME_DIR", "/r"),
            ("FEND_CACHE_DIR", "/c"),
        ])
        .unwrap();
        assert_eq!(paths.runtime_dir, Path::new("/r"));
        assert_eq!(paths.tools_dir, Path::new("/f/tools"));
        assert_eq!(paths.cache_dir, Path::new("/c"));
    }

    #[test]
    fn relative_locations_are_refused() {
        for name in ["FEND_HOME", "FEND_RUNTIME_DIR", "FEND_TOOLS_DIR", "HOME"] {
            let mut vars = vec![(name, "x")];
            if name != "HOME" {
                vars.push(("HOME", "/h"));
            }
            let error = resolve(&vars).unwrap_err();
            assert_eq!(error, format!("${name} must be an absolute path"));
        }
        assert!(resolve(&[]).unwrap_err().contains("HOME is not set"));
    }

    #[test]
    fn projects_have_separate_caches() {
        let paths = resolve(&[("HOME", "/h")]).unwrap();
        let cache = paths.project_cache(Path::new("/a"));
        assert_eq!(cache.parent(), Some(paths.cache_dir.as_path()));
        assert_eq!(cache, paths.project_cache(Path::new("/a")));
        assert_ne!(cache, paths.project_cache(Path::new("/b")));
    }

    #[test]
    fn workspace_must_not_overlap_with_own_files() {
        let dir = TempDir::new();
        dir.write("home/.fend/tools/x", "");
        dir.write("home/project/x", "");
        symlink(dir.path().join("home/.fend"), dir.path().join("link")).unwrap();
        let link = dir.path().join("link");
        let paths = resolve(&[("FEND_HOME", link.to_str().unwrap())]).unwrap();
        let policy = dir.path().join("config/policy.toml");
        let check = |name: &str| paths.check_workspace(&dir.path().join(name), &policy);

        assert_eq!(check("home/project"), Ok(()));
        for name in [
            "",
            "home",
            "home/.fend",
            "home/.fend/tools/x",
            "home/.fend/approved-policies",
            "home/.fend/disks",
            "home/.fend/quarantine",
            "home/.fend/staged",
            "config",
        ] {
            let error = check(name).unwrap_err();
            assert!(error.contains("cannot be the workspace"), "{error}");
        }
    }

    #[test]
    fn workspace_is_a_real_directory() {
        let dir = TempDir::new();
        dir.write("project/file", "");
        symlink("project", dir.path().join("link")).unwrap();
        assert_eq!(
            workspace(Some(&dir.path().join("link"))),
            Ok(dir.path().join("project"))
        );
        assert!(workspace(None).unwrap().is_absolute());
        let file = workspace(Some(&dir.path().join("project/file")));
        assert!(file.unwrap_err().contains("is not a directory"));
        assert!(workspace(Some(&dir.path().join("missing"))).is_err());
    }
}
