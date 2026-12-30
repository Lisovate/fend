//! Sends the changes of a staged workspace to the host, which checks them and
//! can apply them to the project.
//!
//! They are read from the upper layer of the overlay, where a deleted file is a
//! character device 0:0 (a "whiteout"), and a directory that hides the one below
//! it has an extended attribute. Commands may still be running and change things
//! at any time, so symlinks are never followed, and what does not fit together
//! ends the export instead of being guessed.

use crate::protocol::{write_frame, MessageType};
use crate::storage::UPPER_DIR;
use serde::Serialize;
use std::ffi::{CStr, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Set to "y" on directories that hide what the project has at their place.
const OPAQUE_XATTR: &CStr = c"trusted.overlay.opaque";

/// Only the permission bits, including setuid, setgid and sticky.
const MODE_MASK: u32 = 0o7777;

/// How much is collected before it is sent, and read from a file at once.
const CHUNK_LEN: usize = 256 * 1024;

/// What the host accepts. Checking it here as well ends an export early.
#[derive(Clone, Copy)]
struct Limits {
    entries: usize,
    /// All paths and symlink targets together.
    text_bytes: usize,
    /// The content of all files together.
    content_bytes: u64,
    /// Each level of directories is kept open.
    depth: usize,
    path_len: usize,
}

const LIMITS: Limits = Limits {
    entries: 200_000,
    text_bytes: 64 * 1024 * 1024,
    content_bytes: 4 * 1024 * 1024 * 1024,
    depth: 256,
    path_len: 4096,
};

const MAX_NAME_LEN: usize = 255;

/// The content of a file follows its entry in `StagedData` frames. Parents come
/// before what is in them.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum ExportMessage<'a> {
    File {
        path: &'a str,
        mode: u32,
        size: u64,
    },
    Directory {
        path: &'a str,
        mode: u32,
        opaque: bool,
    },
    Symlink {
        path: &'a str,
        target: &'a str,
    },
    Whiteout {
        path: &'a str,
    },
    /// Something that cannot be transferred. The path may only be similar.
    Unsupported {
        path: &'a str,
        reason: &'a str,
    },
    End {
        entries: usize,
    },
    Error {
        message: &'a str,
    },
}

/// Answer an authenticated host that asked for the staged changes.
pub fn export(host: &mut impl Write) -> io::Result<()> {
    // Bounds how many directories are open at a time.
    static RUNNING: Mutex<()> = Mutex::new(());
    let _running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
    export_from(Path::new(UPPER_DIR), OPAQUE_XATTR, LIMITS, host)
}

fn export_from(
    upper: &Path,
    opaque_xattr: &CStr,
    limits: Limits,
    host: &mut impl Write,
) -> io::Result<()> {
    let mut export = Export {
        host,
        opaque_xattr,
        limits,
        buffer: Vec::new(),
        chunk: vec![0; CHUNK_LEN],
        entries: 0,
        text_bytes: 0,
        content_bytes: 0,
    };
    let result = open(upper, libc::O_DIRECTORY)
        .map_err(|error| in_path("the staged changes", error))
        .and_then(|upper| export.directory(&upper, "", 0));
    match &result {
        Ok(()) => {
            let entries = export.entries;
            export.message(&ExportMessage::End { entries })?;
        }
        Err(error) => {
            let message = error.to_string();
            export.message(&ExportMessage::Error { message: &message })?;
        }
    }
    export.flush()?;
    result
}

struct Export<'a, W> {
    host: &'a mut W,
    opaque_xattr: &'a CStr,
    limits: Limits,
    /// Frames that are not sent yet.
    buffer: Vec<u8>,
    chunk: Vec<u8>,
    entries: usize,
    text_bytes: usize,
    content_bytes: u64,
}

impl<W: Write> Export<'_, W> {
    /// Send everything in the open directory `dir`, which is `path`.
    fn directory(&mut self, dir: &File, path: &str, depth: usize) -> io::Result<()> {
        for name in self.names(dir).map_err(|error| in_path(path, error))? {
            let Some(name) = name.to_str() else {
                let path = join(path, &similar_name(&name));
                self.unsupported(&path, "its name is not UTF-8")?;
                continue;
            };
            let path = join(path, name);
            match self.entry(&entry_path(dir, name), &path, depth) {
                // Deleted since the directory was read.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                result => result?,
            }
        }
        Ok(())
    }

    /// The names in a directory, in an order that does not change.
    fn names(&self, dir: &File) -> io::Result<Vec<OsString>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(fd_path(dir))? {
            if names.len() >= self.limits.entries {
                return Err(self.too_many());
            }
            names.push(entry?.file_name());
        }
        names.sort();
        // A name can be listed twice if the directory changes meanwhile.
        names.dedup();
        Ok(names)
    }

    /// Send what is at `source`. A `NotFound` error means that nothing was sent.
    fn entry(&mut self, source: &Path, path: &str, depth: usize) -> io::Result<()> {
        let failed = |error| in_path(path, error);
        let metadata = fs::symlink_metadata(source).map_err(failed)?;
        let file_type = metadata.file_type();
        if file_type.is_dir() {
            let dir = open(source, libc::O_DIRECTORY).map_err(failed)?;
            if depth >= self.limits.depth {
                return self.unsupported(path, "directories are nested too deep");
            }
            // So that no path below is too long.
            if path.len() + 1 + MAX_NAME_LEN > self.limits.path_len {
                return self.unsupported(path, "its path is too long");
            }
            let mode = dir.metadata().map_err(failed)?.mode() & MODE_MASK;
            let opaque = is_opaque(&dir, self.opaque_xattr).map_err(failed)?;
            self.add(path.len(), &ExportMessage::Directory { path, mode, opaque })?;
            return match self.directory(&dir, path, depth + 1) {
                // Its entry is sent already, so this is not the same as missing.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    Err(io::Error::other(error.to_string()))
                }
                result => result,
            };
        }
        if file_type.is_file() {
            // O_NONBLOCK in case that it is a pipe by now.
            let file = open(source, libc::O_NONBLOCK).map_err(failed)?;
            return self.file(file, path);
        }
        if file_type.is_symlink() {
            let target = fs::read_link(source).map_err(failed)?;
            return match target.to_str() {
                Some(target) => self.add(
                    path.len() + target.len(),
                    &ExportMessage::Symlink { path, target },
                ),
                None => self.unsupported(path, "its target is not UTF-8"),
            };
        }
        if file_type.is_char_device() && metadata.rdev() == 0 {
            return self.add(path.len(), &ExportMessage::Whiteout { path });
        }
        self.unsupported(path, "it is a socket, pipe or device")
    }

    fn file(&mut self, mut file: File, path: &str) -> io::Result<()> {
        let metadata = file.metadata().map_err(|error| in_path(path, error))?;
        if !metadata.is_file() {
            return Err(changed(path));
        }
        let size = metadata.len();
        self.content_bytes = self.content_bytes.saturating_add(size);
        if self.content_bytes > self.limits.content_bytes {
            return Err(io::Error::other(format!(
                "the staged files have more than {} MiB",
                self.limits.content_bytes / (1024 * 1024)
            )));
        }
        let mode = metadata.mode() & MODE_MASK;
        self.add(path.len(), &ExportMessage::File { path, mode, size })?;

        // Exactly the announced size, even if the file grows.
        let mut missing = size;
        while missing > 0 {
            let len = missing.min(self.chunk.len() as u64) as usize;
            let len = file
                .read(&mut self.chunk[..len])
                .map_err(|error| io::Error::other(format!("{path}: {error}")))?;
            if len == 0 {
                return Err(changed(path));
            }
            write_frame(
                &mut self.buffer,
                MessageType::StagedData,
                &self.chunk[..len],
            )?;
            self.flush_if_full()?;
            missing -= len as u64;
        }
        Ok(())
    }

    fn unsupported(&mut self, path: &str, reason: &str) -> io::Result<()> {
        let message = ExportMessage::Unsupported { path, reason };
        self.add(path.len() + reason.len(), &message)
    }

    /// Send an entry whose strings have `text_bytes` in total.
    fn add(&mut self, text_bytes: usize, entry: &ExportMessage<'_>) -> io::Result<()> {
        self.text_bytes += text_bytes;
        if self.entries >= self.limits.entries || self.text_bytes > self.limits.text_bytes {
            return Err(self.too_many());
        }
        self.entries += 1;
        self.message(entry)
    }

    fn too_many(&self) -> io::Error {
        io::Error::other(format!(
            "there are more than {} staged changes, or their names are too long",
            self.limits.entries
        ))
    }

    fn message(&mut self, message: &ExportMessage<'_>) -> io::Result<()> {
        let json = serde_json::to_vec(message)?;
        write_frame(&mut self.buffer, MessageType::StagedEntry, &json)?;
        self.flush_if_full()
    }

    fn flush_if_full(&mut self) -> io::Result<()> {
        if self.buffer.len() >= CHUNK_LEN {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        // Also if this fails, as a part may have been sent.
        let frames = std::mem::take(&mut self.buffer);
        self.host.write_all(&frames)?;
        self.host.flush()
    }
}

/// The open directory itself, wherever it has been moved.
fn fd_path(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

/// An entry of an open directory. `name` is no path, so there is no symlink on
/// the way to it.
fn entry_path(dir: &File, name: &str) -> PathBuf {
    fd_path(dir).join(name)
}

fn open(path: &Path, flags: libc::c_int) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(flags | libc::O_NOFOLLOW)
        .open(path)
}

fn is_opaque(dir: &File, xattr: &CStr) -> io::Result<bool> {
    let mut value = [0u8; 1];
    let len = unsafe {
        libc::fgetxattr(
            dir.as_raw_fd(),
            xattr.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if len < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENODATA | libc::ENOTSUP) => Ok(false),
            _ => Err(error),
        };
    }
    Ok(len == 1 && value == *b"y")
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// Something to call an entry by whose name is not UTF-8.
fn similar_name(name: &OsStr) -> String {
    let mut similar = name.to_string_lossy().into_owned();
    while similar.len() > MAX_NAME_LEN {
        similar.pop();
    }
    similar
}

/// Keeps the kind of the error.
fn in_path(path: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{path}: {error}"))
}

fn changed(path: &str) -> io::Error {
    io::Error::other(format!(
        "{path} changed while it was being read; try again when nothing writes to it"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::read_frame;
    use crate::test_support::TempDir;
    use serde_json::{json, Value};
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::net::UnixListener;

    /// Unlike the real one, it can be set without privileges.
    const TEST_XATTR: &CStr = c"user.overlay.opaque";

    fn c_path(path: &Path) -> CString {
        CString::new(path.as_os_str().as_bytes()).unwrap()
    }

    fn make_node(path: &Path, kind: libc::mode_t) {
        let path = c_path(path);
        let result = unsafe { libc::mknod(path.as_ptr(), kind | 0o600, 0) };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
    }

    /// False if the file system has no such attributes.
    fn set_opaque(path: &Path, value: &str) -> bool {
        let path = c_path(path);
        let result = unsafe {
            libc::setxattr(
                path.as_ptr(),
                TEST_XATTR.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        let error = io::Error::last_os_error();
        assert!(result == 0 || error.raw_os_error() == Some(libc::ENOTSUP));
        result == 0
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Everything that was sent, with the size of all data after each entry.
    fn export_limited(upper: &Path, limits: Limits) -> (io::Result<()>, Vec<(Value, Vec<u8>)>) {
        let mut sent = Vec::new();
        let result = export_from(upper, TEST_XATTR, limits, &mut sent);
        let mut frames = sent.as_slice();
        let mut entries: Vec<(Value, Vec<u8>)> = Vec::new();
        while !frames.is_empty() {
            let (kind, payload) = read_frame(&mut frames).unwrap();
            match kind {
                MessageType::StagedEntry => {
                    entries.push((serde_json::from_slice(&payload).unwrap(), Vec::new()));
                }
                MessageType::StagedData => {
                    assert!(!payload.is_empty());
                    entries.last_mut().unwrap().1.extend(payload);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        (result, entries)
    }

    /// All entries of an export that succeeds, without data and the end.
    fn entries(upper: &Path) -> Vec<Value> {
        let (result, mut entries) = export_limited(upper, LIMITS);
        result.unwrap();
        let end = entries.pop().unwrap().0;
        assert_eq!(end, json!({"kind": "end", "entries": entries.len()}));
        entries.into_iter().map(|(entry, _)| entry).collect()
    }

    #[track_caller]
    fn assert_refused(upper: &Path, limits: Limits, expected: &str) {
        let (result, entries) = export_limited(upper, limits);
        let error = result.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
        let last = &entries.last().unwrap().0;
        assert_eq!(*last, json!({"kind": "error", "message": error}));
    }

    #[test]
    fn all_kinds_of_changes_are_sent() {
        let dir = TempDir::new("staged-kinds");
        let upper = dir.path();
        fs::create_dir(upper.join("a")).unwrap();
        set_mode(&upper.join("a"), 0o750);
        // More than one frame.
        let content: Vec<u8> = (0..CHUNK_LEN * 2 + 5).map(|i| i as u8).collect();
        fs::write(upper.join("a/large"), &content).unwrap();
        set_mode(&upper.join("a/large"), 0o4755);
        fs::write(upper.join("a/empty"), "").unwrap();
        set_mode(&upper.join("a/empty"), 0o600);
        symlink("../b", upper.join("a/link")).unwrap();
        make_node(&upper.join("gone"), libc::S_IFCHR);

        let (result, sent) = export_limited(upper, LIMITS);
        result.unwrap();
        let entry = |value| (value, Vec::new());
        assert_eq!(
            sent,
            [
                entry(json!({"kind": "directory", "path": "a", "mode": 0o750, "opaque": false})),
                entry(json!({"kind": "file", "path": "a/empty", "mode": 0o600, "size": 0})),
                (
                    json!({
                        "kind": "file", "path": "a/large", "mode": 0o4755, "size": content.len(),
                    }),
                    content
                ),
                entry(json!({"kind": "symlink", "path": "a/link", "target": "../b"})),
                entry(json!({"kind": "whiteout", "path": "gone"})),
                entry(json!({"kind": "end", "entries": 5})),
            ]
        );
    }

    #[test]
    fn no_changes_are_a_complete_export() {
        let dir = TempDir::new("staged-none");
        assert_eq!(entries(dir.path()), Vec::<Value>::new());
    }

    #[test]
    fn opaque_directories_are_marked() {
        let dir = TempDir::new("staged-opaque");
        for (name, value) in [("no", ""), ("x", "x"), ("yes", "y")] {
            let path = dir.path().join(name);
            fs::create_dir(&path).unwrap();
            if !value.is_empty() && !set_opaque(&path, value) {
                return;
            }
        }
        let entries = entries(dir.path());
        let opaque: Vec<_> = entries.iter().map(|entry| &entry["opaque"]).collect();
        assert_eq!(opaque, [false, false, true]);
    }

    #[test]
    fn symlinks_are_not_followed() {
        let dir = TempDir::new("staged-links");
        let upper = dir.path().join("upper");
        fs::create_dir_all(dir.path().join("outside/secret")).unwrap();
        fs::create_dir(&upper).unwrap();
        symlink("../outside", upper.join("link")).unwrap();
        let link = json!({"kind": "symlink", "path": "link", "target": "../outside"});
        assert_eq!(entries(&upper), [link]);
        // Nor if the kind of a file changes after it was looked at.
        assert!(open(&upper.join("link"), libc::O_DIRECTORY).is_err());
        assert_refused(&upper.join("link"), LIMITS, "the staged changes");
    }

    #[test]
    fn what_cannot_be_sent_is_reported() {
        let dir = TempDir::new("staged-unsupported");
        let upper = dir.path();
        // Three times as long once it is made printable.
        let name = OsStr::from_bytes(&[0xff; 200]);
        fs::create_dir(upper.join(name)).unwrap();
        fs::write(upper.join(name).join("file"), "x").unwrap();
        make_node(&upper.join("pipe"), libc::S_IFIFO);
        let _socket = UnixListener::bind(upper.join("socket")).unwrap();
        symlink(OsStr::from_bytes(b"\xff"), upper.join("target")).unwrap();

        let entries = entries(upper);
        assert_eq!(entries.len(), 4);
        for (entry, (path, reason)) in entries.iter().zip([
            ("pipe", "it is a socket, pipe or device"),
            ("socket", "it is a socket, pipe or device"),
            ("target", "its target is not UTF-8"),
            ("\u{fffd}", "its name is not UTF-8"),
        ]) {
            assert_eq!(entry["kind"], "unsupported");
            assert_eq!(entry["reason"], reason);
            let sent_path = entry["path"].as_str().unwrap();
            assert!(sent_path.starts_with(path), "{sent_path}");
            assert!(sent_path.len() <= MAX_NAME_LEN);
        }
    }

    #[test]
    fn exports_are_bounded() {
        let dir = TempDir::new("staged-limits");
        let upper = dir.path();
        fs::create_dir_all(upper.join("a/b/c")).unwrap();
        fs::write(upper.join("a/file"), "12345").unwrap();
        // a, a/b, a/b/c and a/file.
        let exact = Limits {
            entries: 4,
            text_bytes: 1 + 3 + 5 + 6,
            content_bytes: 5,
            depth: 3,
            path_len: 5 + 1 + MAX_NAME_LEN,
        };
        let (result, sent) = export_limited(upper, exact);
        result.unwrap();
        assert!(sent.iter().all(|(entry, _)| entry["kind"] != "unsupported"));

        for (limits, expected) in [
            (
                Limits {
                    entries: 3,
                    ..exact
                },
                "more than 3 staged changes",
            ),
            (
                Limits {
                    text_bytes: 14,
                    ..exact
                },
                "names are too long",
            ),
            (
                Limits {
                    content_bytes: 4,
                    ..exact
                },
                "the staged files have more than",
            ),
        ] {
            assert_refused(upper, limits, expected);
        }

        for (limits, expected) in [
            (Limits { depth: 2, ..exact }, "nested too deep"),
            (
                Limits {
                    path_len: exact.path_len - 1,
                    text_bytes: 1000,
                    ..exact
                },
                "path is too long",
            ),
        ] {
            let limits = Limits {
                text_bytes: 1000,
                ..limits
            };
            let (result, sent) = export_limited(upper, limits);
            result.unwrap();
            let entry = sent.iter().find(|(entry, _)| entry["path"] == "a/b/c");
            let reason = entry.unwrap().0["reason"].as_str().unwrap();
            assert!(reason.contains(expected), "{reason}");
        }
    }

    #[test]
    fn a_missing_layer_is_an_error() {
        let dir = TempDir::new("staged-missing");
        let missing = dir.path().join("upper");
        assert_refused(&missing, LIMITS, "the staged changes: No such file");
    }

    #[test]
    fn a_host_that_hangs_up_ends_the_export() {
        struct Gone;
        impl Write for Gone {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let dir = TempDir::new("staged-gone");
        let error = export_from(dir.path(), TEST_XATTR, LIMITS, &mut Gone).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}
