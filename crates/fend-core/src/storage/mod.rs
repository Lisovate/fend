//! What a sandbox stores its work on, and which other directories it can read.

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sha256::sha256_hex;

mod dirfd;
pub mod persistent;
pub mod quarantine;
pub mod staged;
#[cfg(test)]
pub(crate) mod test_dir;

/// The size of the data disk if the request does not say.
pub const DEFAULT_DISK_MIB: u64 = 4096;

/// The most a data disk can be asked to hold: 16 TiB, the limit of common file
/// systems.
pub const MAX_DISK_MIB: u64 = 16 * 1024 * 1024;

/// What acts on the host as soon as it is in a workspace: git runs commands from
/// its configuration, and fend obeys its own.
const PROTECTED_NAMES: [&str; 2] = [".git", ".fend.toml"];

const MAX_TAG_LEN: usize = 32;

/// Tags that fend uses itself.
const RESERVED_TAGS: &[&str] = &["workspace", "cache", "tools"];

/// How changes that a sandbox makes to the workspace are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageMode {
    /// Directly in the host's directory.
    #[default]
    DirectRw,
    /// On a disk image that the project keeps, unless the VM is isolated. The
    /// host's directory is not visible at all.
    PersistentDisk,
    /// On a disk image that is deleted along with the VM, on top of the host's
    /// directory, which is read-only. See [`staged`] for how to apply them.
    Staged,
}

impl StorageMode {
    pub const ALL: [Self; 3] = [Self::DirectRw, Self::PersistentDisk, Self::Staged];

    /// Parse a storage mode (`direct-rw`, `persistent-disk`, or `staged`).
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|mode| mode.as_str() == text)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DirectRw => "direct-rw",
            Self::PersistentDisk => "persistent-disk",
            Self::Staged => "staged",
        }
    }

    /// Whether the VM needs a data disk.
    pub fn uses_disk(self) -> bool {
        self != Self::DirectRw
    }

    /// The size of the data disk for a request of `requested` MiB, where 0 asks
    /// for the default. Modes without a disk always get 0.
    pub fn effective_disk_mib(self, requested: u64) -> u64 {
        match (self.uses_disk(), requested) {
            (false, _) => 0,
            (true, 0) => DEFAULT_DISK_MIB,
            (true, size) => size,
        }
    }
}

/// A host directory that the guest can read, but never change.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ExtraShare {
    /// What the guest finds the directory by.
    pub tag: String,
    pub host_path: PathBuf,
}

impl ExtraShare {
    /// Check that `tag` can be used: `[a-zA-Z0-9_-]{1,32}`, and not one of fend's.
    pub fn check_tag(tag: &str) -> Result<(), String> {
        let is_valid = (1..=MAX_TAG_LEN).contains(&tag.len())
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b));
        if !is_valid {
            return Err(format!(
                "invalid share tag {tag:?}; use 1 to {MAX_TAG_LEN} of a-z, A-Z, 0-9, '-' and '_'"
            ));
        }
        if RESERVED_TAGS.contains(&tag) {
            return Err(format!("share tag {tag:?} is reserved"));
        }
        Ok(())
    }

    /// Check `shares` and bring them into a form in which equal sets are equal:
    /// real paths, sorted by tag.
    pub fn normalize(shares: &[Self]) -> Result<Vec<Self>, String> {
        let mut normal = shares
            .iter()
            .map(|share| {
                Self::check_tag(&share.tag)?;
                Ok(Self {
                    tag: share.tag.clone(),
                    host_path: real_directory(&share.host_path)
                        .map_err(|error| format!("share {:?}: {error}", share.tag))?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        normal.sort();
        match normal.windows(2).find(|pair| pair[0].tag == pair[1].tag) {
            Some(pair) => Err(format!("share tag {:?} is used twice", pair[0].tag)),
            None => Ok(normal),
        }
    }
}

/// Names what fend keeps for a project.
fn project_hash(project: &Path) -> String {
    sha256_hex(project.as_os_str().as_bytes())
}

fn real_directory(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    let real = path
        .canonicalize()
        .map_err(|error| format!("cannot use {}: {error}", path.display()))?;
    if !real.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(tag: &str, path: &str) -> ExtraShare {
        ExtraShare {
            tag: tag.to_string(),
            host_path: path.into(),
        }
    }

    #[test]
    fn storage_modes_have_one_name_everywhere() {
        for mode in StorageMode::ALL {
            assert_eq!(StorageMode::parse(mode.as_str()), Some(mode));
            let json = serde_json::to_value(mode).unwrap();
            assert_eq!(json, mode.as_str());
        }
        assert_eq!(StorageMode::parse(" Staged "), Some(StorageMode::Staged));
        assert_eq!(StorageMode::parse("overlay"), None);
        assert_eq!(StorageMode::default().as_str(), "direct-rw");
    }

    #[test]
    fn only_modes_with_a_disk_have_a_disk_size() {
        assert_eq!(StorageMode::DirectRw.effective_disk_mib(100), 0);
        assert_eq!(StorageMode::Staged.effective_disk_mib(100), 100);
        assert_eq!(
            StorageMode::PersistentDisk.effective_disk_mib(0),
            DEFAULT_DISK_MIB
        );
    }

    #[test]
    fn share_tags_are_restricted() {
        for tag in ["a", "My_docs-2", &"x".repeat(32)] {
            ExtraShare::check_tag(tag).unwrap();
        }
        for tag in ["", "a b", "a,b", "a/b", "ä", "a=b", &"x".repeat(33)] {
            let error = ExtraShare::check_tag(tag).unwrap_err();
            assert!(error.contains("invalid share tag"), "{error}");
        }
        for tag in ["workspace", "cache", "tools"] {
            let error = ExtraShare::check_tag(tag).unwrap_err();
            assert!(error.contains("reserved"), "{error}");
        }
    }

    #[test]
    fn shares_are_normalized() {
        let shares = [share("b", "/usr/../usr/"), share("a", "/")];
        let normal = ExtraShare::normalize(&shares).unwrap();
        assert_eq!(normal, [share("a", "/"), share("b", "/usr")]);
        assert_eq!(ExtraShare::normalize(&normal).unwrap(), normal);
    }

    #[test]
    fn unusable_shares_are_refused() {
        for (shares, expected) in [
            (vec![share("a", "usr")], "not an absolute path"),
            (vec![share("a", "/nonexistent/x")], "cannot use"),
            (vec![share("a", "/dev/null")], "not a directory"),
            (vec![share("tools", "/usr")], "reserved"),
            (vec![share("a", "/usr"), share("a", "/")], "used twice"),
        ] {
            let error = ExtraShare::normalize(&shares).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }
}
