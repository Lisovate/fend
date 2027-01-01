//! Brings the changes of a staged sandbox into the workspace.
//!
//! The guest agent sends what is in the upper layer of the workspace's overlay.
//! The host never mounts the disk that this is on, as a crafted file system can
//! attack the kernel. The guest may have been taken over, so nothing it sends is
//! trusted either:
//!
//! - Paths that no honest agent sends end the export ([`ExportCollector`]).
//! - Changes that would act on the host are blocked, and reported as such
//!   ([`StagedExport::diff`]).
//! - Symlinks in the workspace are never followed while writing to it
//!   ([`StagedExport::apply`]).

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::dirfd::{Dir, Kind};
use super::PROTECTED_NAMES;
use crate::private_dir::ensure_private_dir;
use crate::wire::WireError;

const SPOOL_DIR: &str = "staged";

const MAX_ENTRIES: usize = 200_000;
/// All paths, targets and reasons together.
const MAX_TEXT_BYTES: usize = 64 * 1024 * 1024;
/// The content of all files together.
const MAX_CONTENT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PATH_LEN: usize = 4096;
const MAX_NAME_LEN: usize = 255;
const MAX_REASON_LEN: usize = 1024;

/// One step of an export, as sent by the guest agent. The content of a file
/// follows its entry separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ExportMessage {
    File {
        path: String,
        mode: u32,
        size: u64,
    },
    Directory {
        path: String,
        mode: u32,
        /// Whether it hides what the workspace has at this place.
        opaque: bool,
    },
    Symlink {
        path: String,
        target: String,
    },
    /// Something in the workspace was deleted.
    Whiteout {
        path: String,
    },
    /// Something that cannot be transferred.
    Unsupported {
        path: String,
        reason: String,
    },
    End {
        entries: usize,
    },
    Error {
        message: String,
    },
}

#[derive(Debug)]
enum Content {
    File { mode: u32, size: u64, offset: u64 },
    Directory { mode: u32, opaque: bool },
    Symlink { target: String },
    Whiteout,
    Unsupported { reason: String },
}

#[derive(Debug)]
struct Entry {
    path: String,
    content: Content,
}

/// Receives an export, and checks that it is well-formed.
pub struct ExportCollector {
    entries: Vec<Entry>,
    /// Whether each path is a directory.
    seen: HashMap<String, bool>,
    spool: File,
    spooled: u64,
    /// How much of the last file is still to come.
    missing: u64,
    text_bytes: usize,
}

impl ExportCollector {
    /// `home` is fend's home directory, where file contents are kept meanwhile.
    pub fn new(home: &Path) -> io::Result<Self> {
        let dir = home.join(SPOOL_DIR);
        ensure_private_dir(&dir)?;
        let path = dir.join(temporary_name());
        let spool = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        // The space is freed as soon as nobody uses the file any more.
        std::fs::remove_file(&path)?;
        Ok(Self {
            entries: Vec::new(),
            seen: HashMap::new(),
            spool,
            spooled: 0,
            missing: 0,
            text_bytes: 0,
        })
    }

    /// Returns whether the export is complete.
    pub fn message(&mut self, message: ExportMessage) -> Result<bool, WireError> {
        if let ExportMessage::Error { message } = message {
            return Err(WireError::Protocol(format!(
                "the guest cannot export its changes: {message}"
            )));
        }
        if self.missing > 0 {
            return Err(malformed("a file is incomplete"));
        }
        let (path, content) = match message {
            ExportMessage::File { path, mode, size } => {
                let end = self.spooled.checked_add(size);
                if end.is_none_or(|end| end > MAX_CONTENT_BYTES) {
                    return Err(WireError::Protocol(format!(
                        "the staged changes have more than {} MiB",
                        MAX_CONTENT_BYTES / (1024 * 1024)
                    )));
                }
                self.missing = size;
                let offset = self.spooled;
                (path, Content::File { mode, size, offset })
            }
            ExportMessage::Directory { path, mode, opaque } => {
                (path, Content::Directory { mode, opaque })
            }
            ExportMessage::Symlink { path, target } => {
                if target.is_empty() || target.contains('\0') || target.len() > MAX_PATH_LEN {
                    return Err(malformed("a symlink has an invalid target"));
                }
                (path, Content::Symlink { target })
            }
            ExportMessage::Whiteout { path } => (path, Content::Whiteout),
            ExportMessage::Unsupported { path, reason } => {
                if reason.len() > MAX_REASON_LEN {
                    return Err(malformed("a reason is too long"));
                }
                (path, Content::Unsupported { reason })
            }
            ExportMessage::End { entries } if entries == self.entries.len() => return Ok(true),
            ExportMessage::End { .. } => return Err(malformed("entries are missing")),
            ExportMessage::Error { .. } => unreachable!("handled above"),
        };
        self.add(path, content)?;
        Ok(false)
    }

    fn add(&mut self, path: String, content: Content) -> Result<(), WireError> {
        check_path(&path).map_err(|problem| {
            WireError::Protocol(format!("the guest sent the path {path:?}, which {problem}"))
        })?;
        // What is below a directory comes after it. So nothing can claim to be
        // below a file or symlink.
        if let Some((parent, _)) = path.rsplit_once('/') {
            if self.seen.get(parent) != Some(&true) {
                return Err(malformed("an entry is not in a known directory"));
            }
        }
        let text = match &content {
            Content::Symlink { target } => target.len(),
            Content::Unsupported { reason } => reason.len(),
            _ => 0,
        };
        self.text_bytes += path.len() + text;
        if self.entries.len() >= MAX_ENTRIES || self.text_bytes > MAX_TEXT_BYTES {
            return Err(WireError::Protocol(format!(
                "there are more than {MAX_ENTRIES} staged changes, or their names are too long"
            )));
        }
        // The path of something unsupported may only be similar to the real one.
        if !matches!(content, Content::Unsupported { .. }) {
            let is_dir = matches!(content, Content::Directory { .. });
            if self.seen.insert(path.clone(), is_dir).is_some() {
                return Err(malformed("a path occurs twice"));
            }
        }
        self.entries.push(Entry { path, content });
        Ok(())
    }

    /// The next part of the content of the last file.
    pub fn data(&mut self, data: &[u8]) -> Result<(), WireError> {
        self.missing = (data.len() as u64)
            .checked_sub(1)
            .and_then(|_| self.missing.checked_sub(data.len() as u64))
            .ok_or_else(|| malformed("a file has another size than announced"))?;
        self.spool.write_all(data)?;
        self.spooled += data.len() as u64;
        Ok(())
    }

    pub fn finish(self) -> StagedExport {
        StagedExport {
            entries: self.entries,
            spool: self.spool,
        }
    }
}

fn malformed(problem: &str) -> WireError {
    WireError::Protocol(format!("the guest sent malformed changes: {problem}"))
}

fn check_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > MAX_PATH_LEN {
        return Err("is empty or too long");
    }
    if path.contains('\0') {
        return Err("contains a NUL");
    }
    if path.starts_with('/') {
        return Err("is absolute");
    }
    for name in path.split('/') {
        match name {
            "" | "." | ".." => return Err("is not a plain path"),
            name if name.len() > MAX_NAME_LEN => return Err("has a name that is too long"),
            _ => {}
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Symlink,
    /// Too dangerous to apply, or impossible.
    Blocked,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::Symlink => "symlink",
            Self::Blocked => "blocked",
        }
    }
}

/// How applying the staged changes affects one path in the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedChange {
    pub path: String,
    pub kind: ChangeKind,
    /// Such as the target of a symlink, or why it is blocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug)]
enum Action {
    Delete,
    CreateDir { mode: u32 },
    SetDirMode { mode: u32 },
    WriteFile { mode: u32, size: u64, offset: u64 },
    Link { target: String },
}

#[derive(Debug)]
struct Step {
    path: PathBuf,
    action: Action,
}

#[derive(Debug, Default)]
struct Plan {
    changes: Vec<StagedChange>,
    steps: Vec<Step>,
}

/// The staged changes of a VM at one point in time.
#[derive(Debug)]
pub struct StagedExport {
    entries: Vec<Entry>,
    spool: File,
}

impl StagedExport {
    /// What [`apply`](Self::apply) would do.
    pub fn diff(&self, workspace: &Path) -> io::Result<Vec<StagedChange>> {
        Ok(self.plan(workspace)?.changes)
    }

    /// Make the changes in `workspace`, except for those that are blocked. Each
    /// file is replaced as a whole, but an error can leave some changes out.
    pub fn apply(&self, workspace: &Path) -> io::Result<Vec<StagedChange>> {
        let plan = self.plan(workspace)?;
        let mut dirs = DirCache::new(workspace)?;
        let mut dir_modes = Vec::new();
        for step in &plan.steps {
            self.run(step, &mut dirs, &mut dir_modes).map_err(|error| {
                with_path(
                    &step.path,
                    error,
                    "the changes were only applied in part, up to",
                )
            })?;
        }
        // Last, as some may be read-only.
        for (path, mode) in dir_modes.into_iter().rev() {
            dirs.root
                .walk(path)
                .and_then(|dir| dir.set_mode(mode))
                .map_err(|error| with_path(path, error, "cannot set the mode of"))?;
        }
        Ok(plan.changes)
    }

    fn run<'a>(
        &self,
        step: &'a Step,
        dirs: &mut DirCache,
        dir_modes: &mut Vec<(&'a Path, u32)>,
    ) -> io::Result<()> {
        let (parent, name) = split(&step.path);
        let parent = dirs.get(parent)?;
        match &step.action {
            Action::Delete => remove_unprotected(parent, name)?,
            Action::CreateDir { mode } => {
                remove_unprotected(parent, name)?;
                parent.create_dir(name, 0o700)?;
                dir_modes.push((&step.path, *mode));
            }
            Action::SetDirMode { mode } => dir_modes.push((&step.path, *mode)),
            Action::WriteFile { mode, size, offset } => {
                replace(parent, name, |temporary| {
                    let mut file = parent.create_file(temporary)?;
                    self.read_content(*offset, *size, |data| file.write_all(data).map(|()| true))?;
                    file.set_permissions(Permissions::from_mode(*mode))
                })?;
            }
            Action::Link { target } => replace(parent, name, |temporary| {
                parent.create_symlink(temporary, OsStr::new(target))
            })?,
        }
        Ok(())
    }

    /// Pass the content of a file to `use_data` until that returns false.
    fn read_content(
        &self,
        mut offset: u64,
        mut size: u64,
        mut use_data: impl FnMut(&[u8]) -> io::Result<bool>,
    ) -> io::Result<()> {
        let mut buffer = vec![0; 256 * 1024];
        while size > 0 {
            let len = size.min(buffer.len() as u64) as usize;
            self.spool.read_exact_at(&mut buffer[..len], offset)?;
            if !use_data(&buffer[..len])? {
                break;
            }
            offset += len as u64;
            size -= len as u64;
        }
        Ok(())
    }

    fn has_content(&self, file: &File, offset: u64, size: u64) -> io::Result<bool> {
        let mut is_same = true;
        let mut position = 0;
        let mut buffer = Vec::new();
        self.read_content(offset, size, |data| {
            buffer.resize(data.len(), 0);
            is_same = match file.read_exact_at(&mut buffer, position) {
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => false,
                result => result.map(|()| buffer == data)?,
            };
            position += data.len() as u64;
            Ok(is_same)
        })?;
        Ok(is_same)
    }

    fn plan(&self, workspace: &Path) -> io::Result<Plan> {
        let mut planner = Planner {
            export: self,
            paths: self.entries.iter().map(|e| Path::new(&e.path)).collect(),
            dirs: DirCache::new(workspace)?,
            known: HashMap::new(),
            plan: Plan::default(),
        };
        for entry in &self.entries {
            planner
                .add(entry)
                .map_err(|error| with_path(Path::new(&entry.path), error, "cannot compare"))?;
        }
        Ok(planner.plan)
    }
}

/// What is known about a directory in the export.
#[derive(Clone, Copy)]
struct KnownDir {
    /// Whether the workspace has a directory at this place, which stays.
    exists: bool,
    /// Also set if this applies to a directory above.
    opaque: bool,
    blocked: bool,
}

struct Planner<'a> {
    export: &'a StagedExport,
    paths: HashSet<&'a Path>,
    dirs: DirCache,
    known: HashMap<&'a Path, KnownDir>,
    plan: Plan,
}

impl<'a> Planner<'a> {
    fn add(&mut self, entry: &'a Entry) -> io::Result<()> {
        let path = Path::new(&entry.path);
        let (parent, name) = split(path);
        let above = match self.known.get(parent) {
            Some(above) => *above,
            None => KnownDir {
                exists: true,
                opaque: false,
                blocked: false,
            },
        };
        if above.blocked {
            // Reported already, and with it everything below.
            self.known.insert(path, above);
            return Ok(());
        }
        let blocked = match &entry.content {
            _ if is_protected(name) => Some(protected(name)),
            Content::Symlink { target } => check_target(path, target).err(),
            Content::Unsupported { reason } => Some(reason.clone()),
            _ => None,
        };
        if let Some(reason) = blocked {
            self.block(path, reason);
            return Ok(());
        }

        let existing = if above.exists {
            let dir = self.dirs.get(parent)?;
            dir.metadata(name)?
        } else {
            None
        };
        let is_kept = matches!(entry.content, Content::Directory { .. });
        if existing.is_some_and(|e| e.kind == Kind::Dir) && !is_kept {
            if let Some(found) = self.dirs.get(parent)?.find(name, &is_protected)? {
                let found = parent.join(found);
                self.block(path, format!("would delete {}", found.display()));
                return Ok(());
            }
        }
        let replaced = existing.map(|existing| match existing.kind {
            Kind::File => "replaces a file",
            Kind::Dir => "replaces a directory",
            Kind::Symlink => "replaces a symlink",
            Kind::Other => "replaces a special file",
        });

        match &entry.content {
            Content::Whiteout => {
                if let Some(existing) = existing {
                    let detail = (existing.kind == Kind::Dir).then(|| "directory".to_string());
                    self.push(path, ChangeKind::Deleted, detail, Action::Delete);
                }
            }
            Content::Symlink { target } => {
                let is_same = existing.is_some_and(|e| e.kind == Kind::Symlink)
                    && self.dirs.get(parent)?.read_link(name)? == OsStr::new(target);
                if !is_same {
                    let detail = match replaced {
                        Some(replaced) => format!("-> {target}, {replaced}"),
                        None => format!("-> {target}"),
                    };
                    let target = target.clone();
                    self.push(
                        path,
                        ChangeKind::Symlink,
                        Some(detail),
                        Action::Link { target },
                    );
                }
            }
            Content::File { mode, size, offset } => {
                // Without setuid, setgid and sticky bits.
                let mode = mode & 0o777;
                let (size, offset) = (*size, *offset);
                let (kind, detail) = match existing {
                    None => (ChangeKind::Added, None),
                    Some(existing) if existing.kind == Kind::File => {
                        let is_same = existing.size == size && {
                            let file = self.dirs.get(parent)?.open_file(name)?;
                            self.export.has_content(&file, offset, size)?
                        };
                        if is_same && existing.mode == mode {
                            return Ok(());
                        }
                        let detail = is_same.then(|| mode_change(existing.mode, mode));
                        (ChangeKind::Modified, detail)
                    }
                    Some(_) => (ChangeKind::Modified, replaced.map(str::to_string)),
                };
                self.push(path, kind, detail, Action::WriteFile { mode, size, offset });
            }
            Content::Directory { mode, opaque } => {
                let mode = mode & 0o777;
                let opaque = *opaque || above.opaque;
                let kept = existing.filter(|existing| existing.kind == Kind::Dir);
                self.known.insert(
                    path,
                    KnownDir {
                        exists: kept.is_some(),
                        opaque,
                        blocked: false,
                    },
                );
                match (kept, replaced) {
                    (Some(kept), _) if kept.mode & 0o777 == mode => {}
                    (Some(kept), _) => {
                        let detail = format!("directory, {}", mode_change(kept.mode, mode));
                        self.push(
                            path,
                            ChangeKind::Modified,
                            Some(detail),
                            Action::SetDirMode { mode },
                        );
                    }
                    (None, Some(replaced)) => {
                        let detail = Some(format!("directory, {replaced}"));
                        self.push(
                            path,
                            ChangeKind::Modified,
                            detail,
                            Action::CreateDir { mode },
                        );
                    }
                    (None, None) => {
                        let detail = Some("directory".to_string());
                        self.push(path, ChangeKind::Added, detail, Action::CreateDir { mode });
                    }
                }
                if opaque && kept.is_some() {
                    self.delete_hidden(path)?;
                }
            }
            Content::Unsupported { .. } => unreachable!("blocked above"),
        }
        Ok(())
    }

    /// Delete what the workspace has in `path`, except for what the export has too.
    fn delete_hidden(&mut self, path: &Path) -> io::Result<()> {
        for name in self.dirs.get(path)?.names()? {
            let child = path.join(&name);
            if self.paths.contains(child.as_path()) {
                continue;
            }
            // The export has no such names, so it cannot tell whether this is one
            // of the hidden files.
            if name.to_str().is_none() {
                self.block(&child, "its name is not UTF-8".to_string());
                continue;
            }
            let dir = self.dirs.get(path)?;
            match dir.find(&name, &is_protected)? {
                Some(found) => {
                    let found = path.join(found);
                    self.block(&child, format!("would delete {}", found.display()));
                }
                None => self.push(&child, ChangeKind::Deleted, None, Action::Delete),
            }
        }
        Ok(())
    }

    fn push(&mut self, path: &Path, kind: ChangeKind, detail: Option<String>, action: Action) {
        self.plan.changes.push(StagedChange {
            path: path.to_string_lossy().into_owned(),
            kind,
            detail,
        });
        self.plan.steps.push(Step {
            path: path.to_path_buf(),
            action,
        });
    }

    fn block(&mut self, path: &Path, reason: String) {
        // Only what is in the export can have something below it there.
        if let Some(path) = self.paths.get(path) {
            let blocked = KnownDir {
                exists: false,
                opaque: false,
                blocked: true,
            };
            self.known.insert(path, blocked);
        }
        self.plan.changes.push(StagedChange {
            path: path.to_string_lossy().into_owned(),
            kind: ChangeKind::Blocked,
            detail: Some(reason),
        });
    }
}

/// Opens directories below a workspace, keeping the last one open.
struct DirCache {
    root: Dir,
    last: Option<(PathBuf, Dir)>,
}

impl DirCache {
    fn new(workspace: &Path) -> io::Result<Self> {
        Ok(Self {
            root: Dir::open(workspace)?,
            last: None,
        })
    }

    fn get(&mut self, path: &Path) -> io::Result<&Dir> {
        let (last_path, dir) = match self.last.take() {
            Some(last) if last.0 == path => last,
            _ => (path.to_path_buf(), self.root.walk(path)?),
        };
        Ok(&self.last.insert((last_path, dir)).1)
    }
}

/// The parent and the name of a checked path.
fn split(path: &Path) -> (&Path, &OsStr) {
    (
        path.parent().unwrap_or(Path::new("")),
        path.file_name().unwrap_or_default(),
    )
}

/// Let `create` make something under a temporary name, and move it to `name` once
/// that is done.
fn replace(
    parent: &Dir,
    name: &OsStr,
    create: impl FnOnce(&OsStr) -> io::Result<()>,
) -> io::Result<()> {
    let temporary = temporary_name();
    let temporary = OsStr::new(&temporary);
    let result = create(temporary).and_then(|()| {
        if parent.metadata(name)?.is_some_and(|m| m.kind == Kind::Dir) {
            remove_unprotected(parent, name)?;
        }
        parent.rename(temporary, parent, name)
    });
    if result.is_err() {
        let _ = parent.remove_file(temporary);
    }
    result
}

/// The plan has no protected files to delete, but one may have come up since.
fn remove_unprotected(parent: &Dir, name: &OsStr) -> io::Result<()> {
    match parent.find(name, &is_protected)? {
        Some(found) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("would delete {}", found.to_string_lossy()),
        )),
        None => parent.remove_all(name),
    }
}

fn temporary_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    format!(".fend-staged-{}-{id}.tmp", std::process::id())
}

/// Whether this name can refer to a protected file on any file system. Those of
/// macOS ignore the case, and some invisible characters.
fn is_protected(name: &OsStr) -> bool {
    let name: String = name
        .to_string_lossy()
        .chars()
        .filter(|c| {
            !matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{206a}'..='\u{206f}' | '\u{feff}')
        })
        .collect();
    PROTECTED_NAMES
        .iter()
        .any(|protected| name.eq_ignore_ascii_case(protected))
}

fn protected(name: &OsStr) -> String {
    format!("{} is never taken from a sandbox", name.to_string_lossy())
}

/// Check that a symlink at `path` stays in the workspace.
///
/// Names in `target` can be symlinks themselves, and `..` after one leads to the
/// parent of wherever that points. So `..` is only allowed in front, where it
/// starts from a directory that is known to be real.
fn check_target(path: &Path, target: &str) -> Result<(), String> {
    if target.starts_with('/') {
        return Err(format!("symlink to the absolute path {target}"));
    }
    let mut depth = path.components().count() - 1;
    let mut has_name = false;
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." if has_name => {
                return Err(format!("symlink with \"..\" after a name: {target}"));
            }
            ".." => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| format!("symlink out of the workspace: {target}"))?;
            }
            name if is_protected(OsStr::new(name)) => {
                return Err(format!("symlink to a protected file: {target}"));
            }
            _ => has_name = true,
        }
    }
    Ok(())
}

fn mode_change(old: u32, new: u32) -> String {
    format!("mode {old:03o} -> {new:03o}")
}

fn with_path(path: &Path, error: io::Error, context: &str) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{context} {}: {error}", path.display()),
    )
}

#[cfg(test)]
mod tests;
