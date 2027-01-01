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
    // SAFETY: geteuid() cannot fail and touches no memory.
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

/// Delete a directory whose content comes from a guest that no longer runs. It
/// may contain directories that are write-protected or not even readable.
pub(crate) fn remove_guest_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            unlock_dirs(path)?;
            fs::remove_dir_all(path)
        }
        result => result,
    }
}

/// Give all directories in `root` back to their owner. Does not follow symlinks.
fn unlock_dirs(root: &Path) -> io::Result<()> {
    // Not recursive, as the guest decides how deep this goes.
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(PRIVATE_MODE))?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_root(name: &str) -> PathBuf {
        let root = PathBuf::from(format!(
            "/tmp/fend-core-private-{name}-{}",
            std::process::id()
        ));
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
    fn removes_locked_directories_but_nothing_outside() {
        let root = temp_root("remove");
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let guest = root.join("guest");
        fs::create_dir_all(guest.join("a/b/c")).unwrap();
        std::os::unix::fs::symlink(&outside, guest.join("a/link")).unwrap();
        for (dir, locked) in [("a/b", 0o000), ("a", 0o500)] {
            fs::set_permissions(guest.join(dir), fs::Permissions::from_mode(locked)).unwrap();
        }

        remove_guest_dir(&guest).unwrap();
        assert!(!guest.exists());
        assert_eq!(mode(&outside), 0o755);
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
