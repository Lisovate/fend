//! Owner-only directories for sockets, auth disks, pidfiles, and logs.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;

const PRIVATE_MODE: u32 = 0o700;
const STICKY_BIT: u32 = 0o1000;

/// Create `path` with mode 0700, or tighten an existing directory to it.
///
/// Fails when `path` is a symlink, is not a directory, or belongs to another
/// user: default locations can live under a world-writable `/tmp`, where
/// someone else may have created the path first. Shared directories such as
/// `/tmp` itself are refused too, so that root never locks others out of them.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_MODE)
        .create(path)?;

    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "must be a real directory, not a symlink",
        ));
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "directory is owned by another user",
        ));
    }
    let mode = metadata.permissions().mode();
    if mode & STICKY_BIT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "is a shared directory; use a dedicated subdirectory",
        ));
    }
    if mode & 0o777 != PRIVATE_MODE {
        fs::set_permissions(path, fs::Permissions::from_mode(PRIVATE_MODE))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_root(name: &str) -> PathBuf {
        let root = PathBuf::from(format!("/tmp/fend-private-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn creates_and_tightens_directories() {
        let root = temp_root("create");
        let created = root.join("a/b");
        ensure_private_dir(&created).unwrap();
        assert_eq!(mode(&created), 0o700);

        let existing = root.join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&existing).unwrap();
        assert_eq!(mode(&existing), 0o700);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_to_tighten_shared_directories() {
        let root = temp_root("shared");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o1777)).unwrap();

        assert!(ensure_private_dir(&root).is_err());
        assert_eq!(mode(&root), 0o777);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_symlinks_and_files() {
        let root = temp_root("reject");
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(ensure_private_dir(&link).is_err());

        let file = root.join("file");
        fs::write(&file, b"").unwrap();
        assert!(ensure_private_dir(&file).is_err());

        fs::remove_dir_all(root).unwrap();
    }
}
