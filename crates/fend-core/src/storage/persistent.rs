//! Data disks that outlive their VM: one image per project.
//!
//! The images are written by guests. They are only ever handed to another VM, and
//! never mounted on the host.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::project_hash;
use crate::private_dir::ensure_private_dir;

pub(crate) const DISKS_DIR: &str = "disks";
const MIB: u64 = 1024 * 1024;

#[derive(Debug)]
pub enum DiskError {
    /// Another VM has the disk.
    InUse,
    /// The disk exists with another size.
    WrongSize {
        existing_mib: u64,
        requested_mib: u64,
    },
    /// What is at the place of the image cannot be one.
    Unusable(&'static str),
    Io(io::Error),
}

impl fmt::Display for DiskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InUse => write!(
                f,
                "another VM of this project is using it; stop that VM, or ask for an isolated VM"
            ),
            Self::WrongSize {
                existing_mib,
                requested_mib,
            } => {
                let action = if requested_mib < existing_mib {
                    "shrunk"
                } else {
                    "grown"
                };
                write!(
                    f,
                    "it has {existing_mib} MiB and cannot be {action} to {requested_mib} MiB; \
                     use --disk-mb {existing_mib} to keep it, or delete it to start over"
                )
            }
            Self::Unusable(problem) => write!(f, "it {problem}"),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for DiskError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for DiskError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A project's disk image, reserved for one VM until this is dropped.
#[derive(Debug)]
pub struct PersistentDisk {
    path: PathBuf,
    is_new: bool,
    /// Holds the lock. The file stays when the disk is released: deleting it would
    /// let two VMs lock different files of the same name.
    _lock: Lock,
}

#[derive(Debug)]
struct Lock(File);

impl Drop for Lock {
    /// Closing the file is not enough: a process that another thread is starting
    /// has a copy of the descriptor until it calls exec(), and thus the lock.
    fn drop(&mut self) {
        // SAFETY: only takes a descriptor that is open.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl PersistentDisk {
    /// Where the image of `project` is, below fend's home directory.
    pub fn image_path(home: &Path, project: &Path) -> PathBuf {
        home.join(DISKS_DIR)
            .join(format!("{}.img", project_hash(project)))
    }

    /// The size of an image, rounded up, or `None` if there is none yet.
    pub fn existing_mib(image: &Path) -> Result<Option<u64>, DiskError> {
        let metadata = match fs::symlink_metadata(image) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            metadata => metadata?,
        };
        if !metadata.is_file() {
            return Err(DiskError::Unusable("is not a regular file"));
        }
        // SAFETY: geteuid() cannot fail and touches no memory.
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(DiskError::Unusable("is owned by another user"));
        }
        // Creating it was interrupted before it got its size.
        Ok(Some(metadata.len().div_ceil(MIB)).filter(|size| *size > 0))
    }

    /// Lock the image of `project`, creating it if there is none. It keeps the
    /// size that it was created with: the guest would not notice more space, and
    /// lose data with less.
    pub fn acquire(home: &Path, project: &Path, size_mib: u64) -> Result<Self, DiskError> {
        let path = Self::image_path(home, project);
        ensure_private_dir(&home.join(DISKS_DIR))?;
        let lock = lock_exclusively(&path.with_extension("lock"))?;

        let existing = Self::existing_mib(&path)?;
        match existing {
            Some(existing_mib) if existing_mib != size_mib => {
                return Err(DiskError::WrongSize {
                    existing_mib,
                    requested_mib: size_mib,
                });
            }
            Some(_) => {}
            None => create_sparse(&path, size_mib, false)?,
        }
        Ok(Self {
            path,
            is_new: existing.is_none(),
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Release the disk after its VM failed to boot. If the image was created for
    /// that VM there is nothing in it, and it is deleted.
    pub fn abandon(self) {
        if self.is_new {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// An empty disk image, which takes up space only once it is written to.
pub(crate) fn create_sparse(path: &Path, size_mib: u64, must_be_new: bool) -> io::Result<()> {
    let size = size_mib
        .checked_mul(MIB)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "disk is too large"))?;
    OpenOptions::new()
        .write(true)
        .create(true)
        .create_new(must_be_new)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?
        .set_len(size)
}

fn lock_exclusively(path: &Path) -> Result<Lock, DiskError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // SAFETY: only takes a descriptor that is open.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(match error.kind() {
            io::ErrorKind::WouldBlock => DiskError::InUse,
            _ => DiskError::Io(error),
        });
    }
    Ok(Lock(file))
}

#[cfg(test)]
mod tests {
    use super::super::test_dir::TestDir;
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn images_are_private_sparse_and_per_project() {
        let home = TestDir::new();
        let disk = PersistentDisk::acquire(home.path(), Path::new("/a"), 64).unwrap();
        assert_eq!(
            disk.path(),
            PersistentDisk::image_path(home.path(), Path::new("/a"))
        );
        let metadata = fs::metadata(disk.path()).unwrap();
        assert_eq!(metadata.len(), 64 * MIB);
        assert!(metadata.blocks() * 512 < MIB);
        assert_eq!(mode(disk.path()), 0o600);
        assert_eq!(mode(&disk.path().with_extension("lock")), 0o600);
        assert_eq!(mode(&home.path().join(DISKS_DIR)), 0o700);

        let other = PersistentDisk::acquire(home.path(), Path::new("/b"), 64).unwrap();
        assert_ne!(other.path(), disk.path());
    }

    #[test]
    fn a_disk_has_one_user_at_a_time_and_keeps_its_content() {
        let home = TestDir::new();
        let acquire = || PersistentDisk::acquire(home.path(), Path::new("/a"), 1);
        let disk = acquire().unwrap();
        fs::write(disk.path(), vec![7; MIB as usize]).unwrap();
        assert!(matches!(acquire(), Err(DiskError::InUse)));

        drop(disk);
        let disk = acquire().unwrap();
        assert_eq!(fs::read(disk.path()).unwrap(), vec![7; MIB as usize]);
        // It is not new, so a failed boot does not delete it.
        let path = disk.path().to_path_buf();
        disk.abandon();
        assert!(path.exists());
    }

    #[test]
    fn processes_that_are_being_started_do_not_keep_a_disk() {
        let home = TestDir::new();
        let acquire = || PersistentDisk::acquire(home.path(), Path::new("/a"), 1);
        let disk = acquire().unwrap();
        // What a child has between fork() and exec().
        let _inherited = disk._lock.0.try_clone().unwrap();
        drop(disk);
        acquire().unwrap();
    }

    #[test]
    fn disks_are_neither_shrunk_nor_grown() {
        let home = TestDir::new();
        let acquire = |size| PersistentDisk::acquire(home.path(), Path::new("/a"), size);
        let path = acquire(8).unwrap().path().to_path_buf();
        for (size, action) in [(4, "shrunk to 4 MiB"), (16, "grown to 16 MiB")] {
            let error = acquire(size).unwrap_err().to_string();
            assert!(error.contains(action), "{error}");
            assert!(error.contains("--disk-mb 8"), "{error}");
            assert_eq!(fs::metadata(&path).unwrap().len(), 8 * MIB);
        }
    }

    #[test]
    fn unused_and_interrupted_images_can_get_any_size() {
        let home = TestDir::new();
        let acquire = |size| PersistentDisk::acquire(home.path(), Path::new("/a"), size).unwrap();
        let disk = acquire(8);
        let path = disk.path().to_path_buf();
        disk.abandon();
        assert!(!path.exists());

        fs::write(&path, b"").unwrap();
        acquire(4);
        assert_eq!(fs::metadata(&path).unwrap().len(), 4 * MIB);
    }

    #[test]
    fn symlinks_are_not_disks() {
        let home = TestDir::new();
        let acquire = || PersistentDisk::acquire(home.path(), Path::new("/a"), 1);
        let path = acquire().unwrap().path().to_path_buf();
        let target = home.path().join("target");
        fs::write(&target, vec![0; MIB as usize]).unwrap();

        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let error = acquire().unwrap_err().to_string();
        assert!(error.contains("not a regular file"), "{error}");

        let lock = path.with_extension("lock");
        fs::remove_file(&path).unwrap();
        fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink(&target, &lock).unwrap();
        assert!(matches!(acquire(), Err(DiskError::Io(_))));
    }
}
