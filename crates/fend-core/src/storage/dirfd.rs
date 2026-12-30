//! Directory access that never follows a symlink.
//!
//! What a guest writes can be replaced by a symlink at any moment, so checking a
//! path before using it is not enough. Everything here names a single entry of an
//! open directory instead.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path};

/// Every level of a recursion keeps a directory open.
const MAX_DEPTH: usize = 256;

/// A symlink longer than this cannot be created on any supported system.
const MAX_LINK_LEN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Metadata {
    pub kind: Kind,
    /// Only the permission bits.
    pub mode: u32,
    pub size: u64,
}

/// An open directory.
#[derive(Debug)]
pub(super) struct Dir(OwnedFd);

impl Dir {
    /// Open `path`, whose last component must not be a symlink.
    pub fn open(path: &Path) -> io::Result<Self> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        open_at(libc::AT_FDCWD, &path, libc::O_RDONLY | libc::O_DIRECTORY, 0).map(Self)
    }

    pub fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
        self.open_entry(name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
            .map(Self)
    }

    /// Open the directory at the relative path `path`, or this one if it is empty.
    pub fn walk(&self, path: &Path) -> io::Result<Self> {
        let mut dir = open_at(
            self.0.as_raw_fd(),
            c".",
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )
        .map(Self)?;
        for component in path.components() {
            let Component::Normal(name) = component else {
                return Err(invalid_name());
            };
            dir = dir.open_dir(name)?;
        }
        Ok(dir)
    }

    /// Open a regular file for reading.
    pub fn open_file(&self, name: &OsStr) -> io::Result<File> {
        // Opening a FIFO would block without O_NONBLOCK.
        let file = File::from(self.open_entry(name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?);
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        Ok(file)
    }

    /// Create a file that only its owner can access. Fails if there is anything.
    pub fn create_file(&self, name: &OsStr) -> io::Result<File> {
        self.open_entry(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600)
            .map(File::from)
    }

    /// `None` if there is no such entry.
    pub fn metadata(&self, name: &OsStr) -> io::Result<Option<Metadata>> {
        let name = entry_name(name)?;
        // SAFETY: all-zero bytes are a valid `stat`.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `name` is NUL-terminated and `stat` is writable.
        let result = check(unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        });
        match result {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        }
        let kind = match stat.st_mode & libc::S_IFMT {
            libc::S_IFREG => Kind::File,
            libc::S_IFDIR => Kind::Dir,
            libc::S_IFLNK => Kind::Symlink,
            _ => Kind::Other,
        };
        Ok(Some(Metadata {
            kind,
            mode: permissions(stat.st_mode),
            size: u64::try_from(stat.st_size).unwrap_or(0),
        }))
    }

    pub fn create_dir(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: `name` is NUL-terminated.
        check(unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) })
    }

    pub fn create_symlink(&self, name: &OsStr, target: &OsStr) -> io::Result<()> {
        let name = entry_name(name)?;
        let target = CString::new(target.as_bytes())?;
        // SAFETY: both strings are NUL-terminated.
        check(unsafe { libc::symlinkat(target.as_ptr(), self.0.as_raw_fd(), name.as_ptr()) })
    }

    pub fn read_link(&self, name: &OsStr) -> io::Result<OsString> {
        let name = entry_name(name)?;
        let mut target = vec![0u8; MAX_LINK_LEN];
        // SAFETY: `name` is NUL-terminated and `target` is writable for its length.
        let len = unsafe {
            libc::readlinkat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        let len = usize::try_from(len).map_err(|_| io::Error::last_os_error())?;
        target.truncate(len);
        Ok(OsString::from_vec(target))
    }

    pub fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        self.unlink(name, 0)
    }

    /// Delete the entry `name` and everything in it.
    pub fn remove_all(&self, name: &OsStr) -> io::Result<()> {
        self.remove_below(name, MAX_DEPTH)
    }

    fn remove_below(&self, name: &OsStr, depth: usize) -> io::Result<()> {
        match self.metadata(name)? {
            None => return Ok(()),
            Some(metadata) if metadata.kind != Kind::Dir => return self.remove_file(name),
            Some(_) => {}
        }
        let depth = depth.checked_sub(1).ok_or_else(too_deep)?;
        let dir = self.open_dir(name)?;
        for child in dir.names()? {
            dir.remove_below(&child, depth)?;
        }
        self.unlink(name, libc::AT_REMOVEDIR)
    }

    fn unlink(&self, name: &OsStr, flags: libc::c_int) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: `name` is NUL-terminated.
        check(unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), flags) })
    }

    /// Move an entry, replacing what is at its new place. Symlinks are moved, not
    /// followed.
    pub fn rename(&self, name: &OsStr, new_dir: &Self, new_name: &OsStr) -> io::Result<()> {
        let name = entry_name(name)?;
        let new_name = entry_name(new_name)?;
        // SAFETY: both names are NUL-terminated.
        check(unsafe {
            libc::renameat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                new_dir.0.as_raw_fd(),
                new_name.as_ptr(),
            )
        })
    }

    /// Set the permissions of this directory.
    pub fn set_mode(&self, mode: u32) -> io::Result<()> {
        // SAFETY: only takes a descriptor that is open.
        check(unsafe { libc::fchmod(self.0.as_raw_fd(), mode as libc::mode_t) })
    }

    /// Set the permissions of an entry that is not a symlink.
    pub fn set_entry_mode(&self, name: &OsStr, mode: u32) -> io::Result<()> {
        let name = entry_name(name)?;
        // SAFETY: `name` is NUL-terminated.
        check(unsafe {
            libc::fchmodat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                mode as libc::mode_t,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })
    }

    /// The names of all entries, sorted.
    pub fn names(&self) -> io::Result<Vec<OsString>> {
        // The stream takes over a descriptor, and with it the read position.
        let fd = self.walk(Path::new(""))?.0.into_raw_fd();
        // SAFETY: `fd` is an open directory that nothing else owns.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            // SAFETY: the failed call has not taken over `fd`.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            return Err(error);
        }
        let mut names = Vec::new();
        let result = loop {
            // SAFETY: errno belongs to this thread.
            unsafe { *errno() = 0 };
            // SAFETY: `stream` is open, and only used by this thread.
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                break match error.raw_os_error() {
                    Some(0) => Ok(()),
                    _ => Err(error),
                };
            }
            // SAFETY: the entry is valid until the next `readdir`, and its name
            // is NUL-terminated.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                names.push(OsString::from_vec(name.to_vec()));
            }
        };
        // SAFETY: `stream` is open and not used after this.
        unsafe { libc::closedir(stream) };
        names.sort();
        result.map(|()| names)
    }

    /// Search the entry `name`, and everything in it if it is a directory, for a
    /// name that `matches`. Returns the path below this directory.
    pub fn find(
        &self,
        name: &OsStr,
        matches: &dyn Fn(&OsStr) -> bool,
    ) -> io::Result<Option<OsString>> {
        self.find_below(name, matches, MAX_DEPTH)
    }

    fn find_below(
        &self,
        name: &OsStr,
        matches: &dyn Fn(&OsStr) -> bool,
        depth: usize,
    ) -> io::Result<Option<OsString>> {
        if matches(name) {
            return Ok(Some(name.to_os_string()));
        }
        if self.metadata(name)?.is_none_or(|m| m.kind != Kind::Dir) {
            return Ok(None);
        }
        let depth = depth.checked_sub(1).ok_or_else(too_deep)?;
        let dir = self.open_dir(name)?;
        for child in dir.names()? {
            if let Some(found) = dir.find_below(&child, matches, depth)? {
                return Ok(Some(Path::new(name).join(found).into_os_string()));
            }
        }
        Ok(None)
    }

    /// Copy the entry `name` to `to`, without what is neither a file, a directory
    /// nor a symlink. Fails if this takes more than `budget` bytes.
    pub fn copy_all(
        &self,
        name: &OsStr,
        to: &Self,
        new_name: &OsStr,
        budget: &mut u64,
    ) -> io::Result<()> {
        self.copy_below(name, to, new_name, budget, MAX_DEPTH)
    }

    fn copy_below(
        &self,
        name: &OsStr,
        to: &Self,
        new_name: &OsStr,
        budget: &mut u64,
        depth: usize,
    ) -> io::Result<()> {
        // So that empty files are not free either.
        const ENTRY_COST: u64 = 512;
        let too_large = || io::Error::other("too large to copy");

        let Some(metadata) = self.metadata(name)? else {
            return Ok(());
        };
        *budget = budget.checked_sub(ENTRY_COST).ok_or_else(too_large)?;
        match metadata.kind {
            Kind::File => {
                let mut source = io::Read::take(self.open_file(name)?, *budget + 1);
                let copied = io::copy(&mut source, &mut to.create_file(new_name)?)?;
                *budget = budget.checked_sub(copied).ok_or_else(too_large)?;
            }
            Kind::Dir => {
                let depth = depth.checked_sub(1).ok_or_else(too_deep)?;
                let source = self.open_dir(name)?;
                to.create_dir(new_name, 0o700)?;
                let target = to.open_dir(new_name)?;
                for child in source.names()? {
                    source.copy_below(&child, &target, &child, budget, depth)?;
                }
            }
            Kind::Symlink => to.create_symlink(new_name, &self.read_link(name)?)?,
            Kind::Other => {}
        }
        Ok(())
    }

    fn open_entry(&self, name: &OsStr, flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
        open_at(self.0.as_raw_fd(), &entry_name(name)?, flags, mode)
    }
}

fn open_at(dir: libc::c_int, path: &CStr, flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `path` is NUL-terminated, and the mode is passed as the integer
    // type that variadic functions expect.
    let fd = unsafe { libc::openat(dir, path.as_ptr(), flags, mode as libc::c_uint) };
    check(fd)?;
    // SAFETY: the call succeeded, so `fd` is open and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Only names of direct entries: a path could lead through a symlink, or out.
fn entry_name(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(invalid_name());
    }
    Ok(CString::new(bytes)?)
}

fn invalid_name() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid file name")
}

fn too_deep() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "directories are too deep")
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// `mode_t` is smaller on macOS.
#[allow(clippy::unnecessary_cast)]
fn permissions(mode: libc::mode_t) -> u32 {
    (mode & 0o7777) as u32
}

#[cfg(target_os = "macos")]
unsafe fn errno() -> *mut libc::c_int {
    libc::__error()
}

#[cfg(not(target_os = "macos"))]
unsafe fn errno() -> *mut libc::c_int {
    libc::__errno_location()
}
