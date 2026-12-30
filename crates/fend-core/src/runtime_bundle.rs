//! Installs the prebuilt guest runtime published with each release.
//!
//! There is one bundle for each [`RuntimeTarget`]. A binary only knows the one
//! for its own platform: the SHA256 of the bundle and of the `manifest.json` in
//! it are built in. The contents are checked nevertheless: before extraction,
//! so that nothing can be written outside a private staging directory, and
//! again before they replace the runtime.

use std::collections::HashMap;
use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use serde::Deserialize;

use crate::download::{download_verified, verify_sha256};
use crate::private_dir::ensure_private_dir;
use crate::sha256::sha256_hex;

// What this binary downloads. The manifests of other platforms are not even
// compiled.
#[cfg(target_os = "macos")]
#[path = "runtime_bundle/darwin_arm64.rs"]
mod pinned;
#[cfg(not(target_os = "macos"))]
#[path = "runtime_bundle/linux_x86_64.rs"]
mod pinned;

// A release build that wrote the manifest of another platform must fail.
const _: () = assert!(
    matches!(pinned::TARGET, RuntimeTarget::DarwinArm64) == cfg!(target_os = "macos"),
    "the runtime manifest is for another platform"
);

pub use pinned::RUNTIME_VERSION;

/// Increased whenever older runtimes stop working with this fend.
/// 2: fendd authenticates its connections.
/// 3: the initrd contains fendd and starts it in any root filesystem.
pub const SCHEMA_VERSION: u32 = 3;

/// Names a directory with a runtime to use instead of the installed one.
pub const RUNTIME_DIR_ENV: &str = "FEND_RUNTIME_DIR";

/// Kernel, initrd and root filesystem, as named in the bundle.
pub const REQUIRED_ARTIFACTS: [&str; 3] = ["vmlinuz", "initrd", "rootfs.img"];

const MANIFEST_FILE: &str = "manifest.json";

/// bsdtar on macOS, usually GNU tar on Linux. Not looked up in PATH, where
/// macOS users may have either.
const TAR: &str = "/usr/bin/tar";

/// A platform that prebuilt runtimes are published for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeTarget {
    DarwinArm64,
    LinuxX86_64,
}

impl RuntimeTarget {
    /// The platform of this binary.
    pub const HOST: Self = pinned::TARGET;

    /// As in the names of bundles and in their `manifest.json`.
    pub fn name(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "darwin-arm64",
            Self::LinuxX86_64 => "linux-x86_64",
        }
    }

    /// Builds a runtime for development, which has no published one.
    fn build_script(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "scripts/prepare-macos-runtime.sh",
            Self::LinuxX86_64 => "scripts/prepare-linux-runtime.sh",
        }
    }
}

/// True if no published runtime matches this binary.
pub fn is_dev_build() -> bool {
    RUNTIME_VERSION == "dev" || pinned::BUNDLE_SHA256.is_empty()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeBundleOptions {
    /// Where the runtime is installed. An installation replaces the whole
    /// directory, and makes its parent directory private to the user.
    pub runtime_dir: PathBuf,
    /// Install even if the runtime is ready.
    pub force: bool,
    pub verbose: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeBundleReport {
    /// The runtime to boot: the installed one or that of `FEND_RUNTIME_DIR`.
    pub runtime_dir: PathBuf,
    /// Whether this call installed it.
    pub bootstrapped: bool,
}

/// The runtime to install: `current`, except in tests.
#[derive(Clone)]
struct RuntimeSpec {
    target: RuntimeTarget,
    version: String,
    schema_version: u32,
    bundle_name: String,
    bundle_sha256: String,
    bundle_url: String,
    /// Not checked in development builds, whose runtimes are built locally.
    manifest_sha256: String,
    is_dev_build: bool,
}

impl RuntimeSpec {
    fn current() -> Self {
        Self {
            target: RuntimeTarget::HOST,
            version: RUNTIME_VERSION.to_string(),
            schema_version: SCHEMA_VERSION,
            bundle_name: pinned::BUNDLE_NAME.to_string(),
            bundle_sha256: pinned::BUNDLE_SHA256.to_string(),
            bundle_url: pinned::BUNDLE_URL.to_string(),
            manifest_sha256: pinned::MANIFEST_SHA256.to_string(),
            is_dev_build: is_dev_build(),
        }
    }
}

/// `manifest.json`, written by scripts/build-runtime-bundle.sh.
#[derive(Deserialize)]
struct BundleManifest {
    schema_version: u32,
    runtime_version: String,
    target: String,
    #[serde(default)]
    files: HashMap<String, BundleFile>,
}

#[derive(Deserialize)]
struct BundleFile {
    sha256: String,
}

/// Make sure there is a runtime this binary can boot, downloading it if needed.
pub fn ensure_runtime(options: &RuntimeBundleOptions) -> Result<RuntimeBundleReport, String> {
    install(
        options,
        std::env::var_os(RUNTIME_DIR_ENV),
        &RuntimeSpec::current(),
        download_verified,
    )
}

/// `download` has the contract of [`download_verified`].
fn install(
    options: &RuntimeBundleOptions,
    override_dir: Option<OsString>,
    spec: &RuntimeSpec,
    download: impl FnOnce(&str, &Path, &str) -> Result<(), String>,
) -> Result<RuntimeBundleReport, String> {
    if let Some(dir) = override_dir.filter(|dir| !dir.is_empty()) {
        return Ok(RuntimeBundleReport {
            runtime_dir: check_override(PathBuf::from(dir))?,
            bootstrapped: false,
        });
    }

    let runtime_dir = &options.runtime_dir;
    // A relative path would boot whatever happens to be in the current
    // directory, which is usually the untrusted project.
    let (true, Some(parent), Some(name)) = (
        runtime_dir.is_absolute(),
        runtime_dir.parent(),
        runtime_dir.file_name(),
    ) else {
        return Err(format!(
            "runtime directory must be an absolute path ending in a name, got {runtime_dir:?}"
        ));
    };
    let report = |bootstrapped| RuntimeBundleReport {
        runtime_dir: runtime_dir.clone(),
        bootstrapped,
    };

    let installed = check_installed(runtime_dir, spec);
    if installed.is_ok() && !options.force {
        return Ok(report(false));
    }
    if spec.is_dev_build {
        let problem = installed.err().unwrap_or_else(|| "forced".to_string());
        return Err(format!(
            "this is a development build of fend, which has no published runtime to install in {} \
             ({problem}). Build one with {}, set {RUNTIME_DIR_ENV} to the absolute path of a \
             directory containing {}, or use a release build of fend",
            runtime_dir.display(),
            spec.target.build_script(),
            REQUIRED_ARTIFACTS.join(", "),
        ));
    }

    ensure_private_dir(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    let hidden = |suffix: &str| {
        let mut file_name = OsString::from(".");
        file_name.push(name);
        file_name.push(suffix);
        file_name
    };
    let _lock = lock_exclusively(&parent.join(hidden(".lock")), || {
        status(options, "waiting for another fend to install the runtime");
    })?;
    // Another process may have installed it while we waited.
    if !options.force && check_installed(runtime_dir, spec).is_ok() {
        return Ok(report(false));
    }

    // Next to the runtime, so that it can be renamed into place.
    let staging = StagingDir::create(parent, hidden(".staging-"))?;
    let bundle = staging.0.join("bundle.tar.xz");
    let contents = staging.0.join("contents");
    create_new_private_dir(&contents)?;

    status(options, &format!("downloading {}", spec.bundle_name));
    download(&spec.bundle_url, &bundle, &spec.bundle_sha256)?;

    status(options, "extracting the runtime");
    extract(TAR, &bundle, &contents)
        .and_then(|()| check_contents(&contents, spec))
        .map_err(|error| format!("cannot use the runtime bundle: {error}"))?;

    status(
        options,
        &format!("installing the runtime in {}", runtime_dir.display()),
    );
    make_private_and_durable(&contents)
        .and_then(|()| replace_dir(&contents, runtime_dir, &staging.0.join("previous")))
        .map_err(|error| format!("failed to install {}: {error}", runtime_dir.display()))?;
    Ok(report(true))
}

/// The user vouches for this runtime, so its version is not checked and it may
/// consist of symlinks.
fn check_override(dir: PathBuf) -> Result<PathBuf, String> {
    if !dir.is_absolute() {
        return Err(format!(
            "{RUNTIME_DIR_ENV} must be an absolute path, got {dir:?}"
        ));
    }
    for name in REQUIRED_ARTIFACTS {
        let path = dir.join(name);
        if !path.is_file() {
            return Err(format!(
                "{RUNTIME_DIR_ENV} must contain {}, but {} is missing or not a file",
                REQUIRED_ARTIFACTS.join(", "),
                path.display()
            ));
        }
    }
    Ok(dir)
}

/// Fail with the reason why the runtime in `dir` can't be used. Its manifest
/// has to be the pinned one, which was only installed together with the files
/// it lists. Doesn't hash these again, which would delay every start.
fn check_installed(dir: &Path, spec: &RuntimeSpec) -> Result<(), String> {
    read_manifest(dir, spec)?;
    REQUIRED_ARTIFACTS
        .iter()
        .try_for_each(|name| check_regular_file(dir, name))
}

/// Read `manifest.json` in `dir`, which must be the one for `spec`.
fn read_manifest(dir: &Path, spec: &RuntimeSpec) -> Result<BundleManifest, String> {
    check_regular_file(dir, MANIFEST_FILE)?;
    let json =
        fs::read(dir.join(MANIFEST_FILE)).map_err(|error| format!("{MANIFEST_FILE}: {error}"))?;
    let manifest: BundleManifest =
        serde_json::from_slice(&json).map_err(|error| format!("{MANIFEST_FILE}: {error}"))?;

    if manifest.schema_version != spec.schema_version {
        return Err(format!(
            "schema version is {}, expected {}",
            manifest.schema_version, spec.schema_version
        ));
    }
    if manifest.runtime_version != spec.version {
        return Err(format!(
            "runtime version is {:?}, expected {:?}",
            manifest.runtime_version, spec.version
        ));
    }
    if manifest.target != spec.target.name() {
        return Err(format!(
            "runtime is for {:?}, expected {:?}",
            manifest.target,
            spec.target.name()
        ));
    }
    if !spec.is_dev_build {
        let actual = sha256_hex(&json);
        if actual != spec.manifest_sha256 {
            return Err(format!(
                "{MANIFEST_FILE}: SHA256 mismatch (expected {}, got {actual})",
                spec.manifest_sha256
            ));
        }
    }
    Ok(manifest)
}

fn check_regular_file(dir: &Path, name: &str) -> Result<(), String> {
    let metadata =
        fs::symlink_metadata(dir.join(name)).map_err(|error| format!("{name}: {error}"))?;
    if !metadata.is_file() {
        return Err(format!("{name} is not a regular file"));
    }
    if metadata.len() == 0 {
        return Err(format!("{name} is empty"));
    }
    Ok(())
}

// Locking and staging

/// Wait for an exclusive lock on the file at `path`, held until the returned
/// file is dropped. The file is never deleted: others may be waiting for it.
fn lock_exclusively(path: &Path, on_wait: impl FnOnce()) -> Result<File, String> {
    let describe = |error: io::Error| format!("failed to lock {}: {error}", path.display());
    // Close-on-exec, as always in std: no child process keeps the lock.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(describe)?;

    match flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => return Ok(file),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => on_wait(),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
        Err(error) => return Err(describe(error)),
    }
    loop {
        match flock(&file, libc::LOCK_EX) {
            Ok(()) => return Ok(file),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(describe(error)),
        }
    }
}

fn flock(file: &File, operation: libc::c_int) -> io::Result<()> {
    // SAFETY: the fd is owned by `file`, which outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A new private directory, deleted when dropped.
struct StagingDir(PathBuf);

impl StagingDir {
    /// Also deletes what interrupted installations left behind, so this
    /// requires the lock.
    fn create(parent: &Path, prefix: OsString) -> Result<Self, String> {
        static COUNTER: AtomicU32 = AtomicU32::new(0);

        for entry in fs::read_dir(parent).into_iter().flatten().flatten() {
            if entry.file_name().as_bytes().starts_with(prefix.as_bytes()) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }

        let mut name = prefix;
        name.push(format!(
            "{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let path = parent.join(name);
        create_new_private_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Fails if `path` exists.
fn create_new_private_dir(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| format!("failed to create {}: {error}", path.display()))
}

fn make_private_and_durable(dir: &Path) -> io::Result<()> {
    for name in REQUIRED_ARTIFACTS.iter().chain([&MANIFEST_FILE]) {
        let file = File::open(dir.join(name))?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        // Or a power failure could leave an installed runtime without content.
        file.sync_all()?;
    }
    Ok(())
}

/// Move the directory `new` to `target`. A previous `target` ends up at `new`
/// or `aside`.
fn replace_dir(new: &Path, target: &Path, aside: &Path) -> io::Result<()> {
    match exchange(new, target) {
        Ok(()) => Ok(()),
        // There is no previous one.
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::rename(new, target),
        // Not every filesystem can exchange files.
        Err(_) => replace_in_two_steps(new, target, aside),
    }
}

/// If this is interrupted, `target` is missing and gets installed again.
fn replace_in_two_steps(new: &Path, target: &Path, aside: &Path) -> io::Result<()> {
    fs::rename(target, aside)?;
    fs::rename(new, target).inspect_err(|_| {
        let _ = fs::rename(aside, target);
    })
}

/// Atomically swap two existing paths.
fn exchange(a: &Path, b: &Path) -> io::Result<()> {
    let a = CString::new(a.as_os_str().as_bytes())?;
    let b = CString::new(b.as_os_str().as_bytes())?;
    // SAFETY: both are NUL-terminated strings that outlive the call.
    #[cfg(target_os = "macos")]
    let result = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };
    // SAFETY: as above. A raw system call because musl has no wrapper.
    #[cfg(not(target_os = "macos"))]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            a.as_ptr(),
            libc::AT_FDCWD,
            b.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// The bundle

/// Extract the runtime from `bundle` into the empty directory `dir`, unless
/// the archive contains anything suspicious.
fn extract(tar: &str, bundle: &Path, dir: &Path) -> Result<(), String> {
    let bundle = path_str(bundle)?;
    let names = run_tar(tar, &["-tf", bundle])?;
    let details = run_tar(tar, &["-tvf", bundle])?;
    let members = inspect_entries(&names, &details)?;

    // Both GNU tar and bsdtar support these options. They matter for root,
    // for whom tar restores owners and modes by default.
    let mut args = vec![
        "-xf",
        bundle,
        "-C",
        path_str(dir)?,
        "--no-same-owner",
        "--no-same-permissions",
    ];
    args.extend(members);
    run_tar(tar, &args).map(|_| ())
}

/// Check every entry of an archive and return the ones to extract. `names` is
/// the output of `tar -t`, and `details` that of `tar -tv`. Both escape line
/// breaks in names, so each line is an entry.
fn inspect_entries<'a>(names: &'a str, details: &str) -> Result<Vec<&'a str>, String> {
    if names.lines().count() != details.lines().count() {
        return Err("tar lists its entries inconsistently".to_string());
    }

    let mut members = Vec::new();
    for (name, details) in names.lines().zip(details.lines()) {
        check_entry_name(name)?;
        check_entry_details(details)?;

        let plain_name = name.strip_prefix("./").unwrap_or(name);
        if plain_name == MANIFEST_FILE || REQUIRED_ARTIFACTS.contains(&plain_name) {
            if !details.starts_with('-') {
                return Err(format!("{plain_name} is not a regular file"));
            }
            members.push(name);
        }
    }

    for required in REQUIRED_ARTIFACTS.iter().chain([&MANIFEST_FILE]) {
        let count = members
            .iter()
            .filter(|name| name.strip_prefix("./").unwrap_or(name) == *required)
            .count();
        match count {
            0 => return Err(format!("{required} is missing")),
            1 => {}
            _ => return Err(format!("{required} occurs more than once")),
        }
    }
    Ok(members)
}

fn check_entry_name(name: &str) -> Result<(), String> {
    if name.starts_with('/') || name.split('/').any(|component| component == "..") {
        return Err(format!("unsafe path {name:?}"));
    }
    Ok(())
}

/// Only accept plain files and directories. `details` is a line of `tar -tv`,
/// which starts like one of `ls -l`.
fn check_entry_details(details: &str) -> Result<(), String> {
    let kind = match details.as_bytes().first() {
        // tar can list a hard link with the type of its target.
        Some(b'-' | b'd') if details.contains(" link to ") => "hard link",
        Some(b'-' | b'd') if details.contains(" -> ") => "symbolic link",
        Some(b'-' | b'd') => {
            let is_plain = details
                .as_bytes()
                .get(1..10)
                .is_some_and(|mode| mode.iter().all(|flag| b"rwx-".contains(flag)));
            return if is_plain {
                Ok(())
            } else {
                Err(format!("setuid, setgid or other special mode: {details:?}"))
            };
        }
        Some(b'l') => "symbolic link",
        Some(b'h') => "hard link",
        Some(b'b' | b'c') => "device",
        Some(b'p') => "FIFO",
        Some(b's') => "socket",
        _ => "unexpected entry type",
    };
    Err(format!("not a file or directory ({kind}): {details:?}"))
}

/// Check the extracted files against the manifest that came with them.
fn check_contents(dir: &Path, spec: &RuntimeSpec) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|error| error.to_string())? {
        let name = entry.map_err(|error| error.to_string())?.file_name();
        if name != MANIFEST_FILE && !REQUIRED_ARTIFACTS.iter().any(|required| name == *required) {
            return Err(format!("unexpected file {name:?}"));
        }
    }

    let manifest = read_manifest(dir, spec)?;
    for name in REQUIRED_ARTIFACTS {
        check_regular_file(dir, name)?;
        let file = manifest
            .files
            .get(name)
            .ok_or_else(|| format!("{MANIFEST_FILE} has no entry for {name}"))?;
        verify_sha256(&dir.join(name), &file.sha256).map_err(|error| format!("{name}: {error}"))?;
    }
    Ok(())
}

/// Run tar and return its output. It detects the compression by itself.
fn run_tar(tar: &str, args: &[&str]) -> Result<String, String> {
    let mut command = Command::new(tar);
    // Without variables such as TAR_OPTIONS, which add options, and in a
    // locale that makes the output predictable.
    command.args(args).env_clear().env("LC_ALL", "C");
    // GNU tar runs xz.
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    let output = command
        .output()
        .map_err(|error| format!("failed to start {tar}: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("xz: Cannot exec") {
            return Err("xz is not installed, which tar needs to extract the runtime".to_string());
        }
        return Err(format!(
            "{tar} failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|_| "file names are not valid UTF-8".to_string())
}

fn path_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("{} is not valid UTF-8", path.display()))
}

fn status(options: &RuntimeBundleOptions, message: &str) {
    if options.verbose {
        eprintln!("fend: {message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::symlink;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    const FILE: u8 = b'0';
    const HARD_LINK: u8 = b'1';
    const SYMLINK: u8 = b'2';
    const CHAR_DEVICE: u8 = b'3';
    const BLOCK_DEVICE: u8 = b'4';
    const DIRECTORY: u8 = b'5';
    const FIFO: u8 = b'6';

    struct Entry {
        name: String,
        content: String,
        kind: u8,
        mode: u32,
    }

    fn entry(name: &str, content: &str) -> Entry {
        Entry {
            name: name.to_string(),
            content: content.to_string(),
            kind: FILE,
            mode: 0o644,
        }
    }

    fn special(name: &str, kind: u8, mode: u32) -> Entry {
        Entry {
            kind,
            mode,
            ..entry(name, "")
        }
    }

    fn manifest_json(version: &str, schema: u32) -> String {
        let files: serde_json::Map<_, _> = REQUIRED_ARTIFACTS
            .iter()
            .map(|name| {
                let sha256 = sha256_hex(format!("{name} content").as_bytes());
                (name.to_string(), serde_json::json!({ "sha256": sha256 }))
            })
            .collect();
        serde_json::json!({
            "schema_version": schema,
            "runtime_version": version,
            "target": RuntimeTarget::HOST.name(),
            "files": files,
        })
        .to_string()
    }

    fn entries_for(version: &str, schema: u32) -> Vec<Entry> {
        let mut entries: Vec<_> = REQUIRED_ARTIFACTS
            .iter()
            .map(|name| entry(name, &format!("{name} content")))
            .collect();
        entries.push(entry(MANIFEST_FILE, &manifest_json(version, schema)));
        entries
    }

    fn valid_entries() -> Vec<Entry> {
        entries_for("1.2.3", 2)
    }

    /// An uncompressed ustar archive. Written by hand because tar won't create
    /// archives with unsafe paths.
    fn make_tar(entries: &[Entry]) -> Vec<u8> {
        let mut archive = Vec::new();
        for entry in entries {
            let mut header = [0u8; 512];
            let mut put = |offset: usize, text: &str| {
                header[offset..offset + text.len()].copy_from_slice(text.as_bytes());
            };
            put(0, &entry.name);
            put(100, &format!("{:07o}", entry.mode));
            put(108, "0000000"); // uid
            put(116, "0000000"); // gid
            put(124, &format!("{:011o}", entry.content.len()));
            put(136, "00000000000"); // mtime
            put(148, "        "); // the checksum counts as spaces
            put(156, &char::from(entry.kind).to_string());
            if matches!(entry.kind, HARD_LINK | SYMLINK) {
                put(157, "../../outside");
            }
            put(257, "ustar");
            put(263, "00");
            put(329, "0000001"); // device numbers
            put(337, "0000003");
            let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
            header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());

            archive.extend(header);
            archive.extend(entry.content.as_bytes());
            archive.resize(archive.len().next_multiple_of(512), 0);
        }
        archive.resize(archive.len() + 1024, 0);
        archive
    }

    /// Both implementations of tar, if this host has them.
    fn tars() -> Vec<&'static str> {
        [TAR, "/usr/bin/bsdtar"]
            .into_iter()
            .filter(|tar| Path::new(tar).exists())
            .collect()
    }

    struct Fixture {
        root: PathBuf,
        options: RuntimeBundleOptions,
        spec: RuntimeSpec,
        bundle: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = PathBuf::from(format!(
                "/tmp/fend-core-runtime-bundle-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self {
                options: RuntimeBundleOptions {
                    runtime_dir: root.join("home/runtime"),
                    force: false,
                    verbose: false,
                },
                spec: RuntimeSpec {
                    target: RuntimeTarget::HOST,
                    version: "1.2.3".to_string(),
                    schema_version: 2,
                    bundle_name: "bundle.tar.xz".to_string(),
                    bundle_sha256: "0".repeat(64),
                    bundle_url: "https://example.invalid/bundle.tar.xz".to_string(),
                    manifest_sha256: sha256_hex(manifest_json("1.2.3", 2).as_bytes()),
                    is_dev_build: false,
                },
                bundle: root.join("published"),
                root,
            }
        }

        fn publish(&mut self, archive: &[u8]) {
            fs::write(&self.bundle, archive).unwrap();
            self.spec.bundle_sha256 = sha256_hex(archive);
        }

        /// Publish a real .tar.xz, created by tar itself.
        fn publish_xz(&mut self) {
            let source = self.root.join("source");
            fs::create_dir_all(&source).unwrap();
            for entry in valid_entries() {
                fs::write(source.join(entry.name), entry.content).unwrap();
            }
            let archive = self.root.join("created.tar.xz");
            let mut args = vec!["-cJf", archive.to_str().unwrap(), "-C"];
            args.push(source.to_str().unwrap());
            args.extend(REQUIRED_ARTIFACTS);
            args.push(MANIFEST_FILE);
            run_tar(TAR, &args).unwrap();

            let archive = fs::read(archive).unwrap();
            assert!(archive.starts_with(b"\xfd7zXZ\0"));
            self.publish(&archive);
        }

        /// Stands in for `download_verified`.
        fn download(&self, url: &str, destination: &Path, sha256: &str) -> Result<(), String> {
            assert_eq!(url, self.spec.bundle_url);
            verify_sha256(&self.bundle, sha256)?;
            fs::copy(&self.bundle, destination).unwrap();
            Ok(())
        }

        fn ensure(&self) -> Result<RuntimeBundleReport, String> {
            install(&self.options, None, &self.spec, |url, path, sha256| {
                self.download(url, path, sha256)
            })
        }

        fn ensure_offline(
            &self,
            override_dir: Option<&str>,
        ) -> Result<RuntimeBundleReport, String> {
            install(
                &self.options,
                override_dir.map(OsString::from),
                &self.spec,
                |_, _, _| panic!("must not download"),
            )
        }

        fn install_by_hand(&self, version: &str, schema: u32) {
            fs::create_dir_all(&self.options.runtime_dir).unwrap();
            for entry in entries_for(version, schema) {
                fs::write(self.options.runtime_dir.join(entry.name), entry.content).unwrap();
            }
        }

        /// What is next to the runtime directory, without the lock.
        fn leftovers(&self) -> Vec<OsString> {
            fs::read_dir(self.options.runtime_dir.parent().unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .filter(|name| name != "runtime" && name != ".runtime.lock")
                .collect()
        }

        fn assert_rejected(&mut self, entries: &[Entry], expected: &str) {
            self.publish(&make_tar(entries));
            let error = self.ensure().unwrap_err();
            assert!(error.contains(expected), "{expected:?} not in {error:?}");
            assert!(!self.options.runtime_dir.exists());
            assert!(self.leftovers().is_empty());

            for tar in tars() {
                let dir = self.root.join("extracted");
                fs::create_dir(&dir).unwrap();
                let error = extract(tar, &self.bundle, &dir)
                    .and_then(|()| check_contents(&dir, &self.spec))
                    .unwrap_err();
                assert!(error.contains(expected), "{tar}: {error}");
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[test]
    fn installs_a_tar_xz_bundle() {
        let mut fixture = Fixture::new("install");
        fixture.publish_xz();

        let report = fixture.ensure().unwrap();

        let runtime_dir = &fixture.options.runtime_dir;
        assert_eq!(&report.runtime_dir, runtime_dir);
        assert!(report.bootstrapped);
        assert_eq!(mode(runtime_dir), 0o700);
        for name in REQUIRED_ARTIFACTS {
            let path = runtime_dir.join(name);
            assert_eq!(
                fs::read_to_string(&path).unwrap(),
                format!("{name} content")
            );
            assert_eq!(mode(&path), 0o600);
        }
        assert_eq!(fs::read_dir(runtime_dir).unwrap().count(), 4);
        assert!(fixture.leftovers().is_empty());

        assert!(!fixture.ensure_offline(None).unwrap().bootstrapped);
    }

    #[test]
    fn every_tar_extracts_only_the_runtime() {
        let mut fixture = Fixture::new("tars");
        for prefix in ["", "./"] {
            let mut entries = vec![special("./", DIRECTORY, 0o755)];
            entries.extend(valid_entries());
            for entry in &mut entries[1..] {
                entry.name.insert_str(0, prefix);
            }
            entries.push(entry("README", "ignored"));
            fixture.publish(&make_tar(&entries));

            for tar in tars() {
                let dir = fixture.root.join("extracted");
                fs::create_dir(&dir).unwrap();
                extract(tar, &fixture.bundle, &dir).unwrap();
                check_contents(&dir, &fixture.spec).unwrap();
                fs::remove_dir_all(dir).unwrap();
            }
        }
    }

    #[test]
    fn outdated_or_incomplete_runtime_is_replaced_as_a_whole() {
        let mut fixture = Fixture::new("replace");
        fixture.publish(&make_tar(&valid_entries()));
        let runtime_dir = fixture.options.runtime_dir.clone();
        let rootfs = runtime_dir.join(REQUIRED_ARTIFACTS[2]);

        fixture.install_by_hand("1.2.2", 2);
        fs::write(runtime_dir.join("stale"), "x").unwrap();
        assert!(fixture.ensure().unwrap().bootstrapped);
        assert!(!runtime_dir.join("stale").exists());

        fixture.install_by_hand("1.2.3", 1);
        assert!(fixture.ensure().unwrap().bootstrapped);

        fs::write(&rootfs, "").unwrap();
        assert!(fixture.ensure().unwrap().bootstrapped);

        fs::remove_file(&rootfs).unwrap();
        symlink("/etc/passwd", &rootfs).unwrap();
        assert!(fixture.ensure().unwrap().bootstrapped);
        assert!(fs::symlink_metadata(&rootfs).unwrap().is_file());

        assert!(!fixture.ensure().unwrap().bootstrapped);
        fixture.options.force = true;
        assert!(fixture.ensure().unwrap().bootstrapped);
        assert!(fixture.leftovers().is_empty());
    }

    #[test]
    fn failed_installation_keeps_the_previous_runtime() {
        let mut fixture = Fixture::new("keep");
        fixture.install_by_hand("1.2.2", 2);
        fixture.publish(&make_tar(&entries_for("9.9.9", 2)));

        assert!(fixture.ensure().is_err());

        fixture.spec.version = "1.2.2".to_string();
        fixture.spec.manifest_sha256 = sha256_hex(manifest_json("1.2.2", 2).as_bytes());
        assert!(!fixture.ensure_offline(None).unwrap().bootstrapped);
        assert!(fixture.leftovers().is_empty());
    }

    #[test]
    fn directories_are_replaced_with_and_without_exchange() {
        let fixture = Fixture::new("swap");
        let [new, target, aside] = ["new", "target", "aside"].map(|name| fixture.root.join(name));
        let create = |dir: &Path, content: &str| {
            fs::create_dir(dir).unwrap();
            fs::write(dir.join("file"), content).unwrap();
        };

        create(&new, "1");
        replace_dir(&new, &target, &aside).unwrap();
        assert_eq!(fs::read_to_string(target.join("file")).unwrap(), "1");
        assert!(!new.exists());

        create(&new, "2");
        replace_dir(&new, &target, &aside).unwrap();
        assert_eq!(fs::read_to_string(target.join("file")).unwrap(), "2");

        let _ = fs::remove_dir_all(&new);
        let _ = fs::remove_dir_all(&aside);
        create(&new, "3");
        replace_in_two_steps(&new, &target, &aside).unwrap();
        assert_eq!(fs::read_to_string(target.join("file")).unwrap(), "3");
        assert_eq!(fs::read_to_string(aside.join("file")).unwrap(), "2");

        // Without `new`, both keep the previous directory.
        fs::remove_dir_all(&aside).unwrap();
        assert!(replace_dir(&new, &target, &aside).is_err());
        assert!(replace_in_two_steps(&new, &target, &aside).is_err());
        assert_eq!(fs::read_to_string(target.join("file")).unwrap(), "3");
    }

    #[test]
    fn bundle_for_another_version_or_schema_is_rejected() {
        let mut fixture = Fixture::new("mismatch");
        fixture.assert_rejected(&entries_for("9.9.9", 2), "runtime version is \"9.9.9\"");
        fixture.assert_rejected(&entries_for("1.2.3", 1), "schema version is 1, expected 2");
        fixture.assert_rejected(&entries_for("1.2.3", 3), "schema version is 3, expected 2");

        let mut entries = valid_entries();
        entries[3].content = "{}".to_string();
        fixture.assert_rejected(&entries, "manifest.json: missing field");

        let target = RuntimeTarget::HOST.name();
        entries[3].content =
            format!(r#"{{"schema_version": 2, "runtime_version": "1.2.3", "target": "{target}"}}"#);
        fixture.assert_rejected(&entries, "manifest.json: SHA256 mismatch");
        fixture.spec.manifest_sha256 = sha256_hex(entries[3].content.as_bytes());
        fixture.assert_rejected(&entries, "manifest.json has no entry for");
    }

    #[test]
    fn bundle_for_another_platform_is_rejected() {
        let mut fixture = Fixture::new("platform");
        let other = match RuntimeTarget::HOST {
            RuntimeTarget::DarwinArm64 => RuntimeTarget::LinuxX86_64,
            RuntimeTarget::LinuxX86_64 => RuntimeTarget::DarwinArm64,
        };
        let mut entries = valid_entries();
        entries[3].content = entries[3]
            .content
            .replace(RuntimeTarget::HOST.name(), other.name());
        // Even with a matching hash.
        fixture.spec.manifest_sha256 = sha256_hex(entries[3].content.as_bytes());
        fixture.assert_rejected(&entries, &format!("runtime is for {:?}", other.name()));
    }

    #[test]
    fn installed_runtime_must_have_the_pinned_manifest() {
        let mut fixture = Fixture::new("pinned");
        fixture.publish(&make_tar(&valid_entries()));
        fixture.install_by_hand("1.2.3", 2);
        assert!(!fixture.ensure_offline(None).unwrap().bootstrapped);

        // The same version, but not the published build of it.
        let manifest = fixture.options.runtime_dir.join(MANIFEST_FILE);
        let changed = manifest_json("1.2.3", 2) + "\n";
        fs::write(&manifest, changed).unwrap();
        assert!(fixture.ensure().unwrap().bootstrapped);
        assert_eq!(
            fs::read_to_string(&manifest).unwrap(),
            manifest_json("1.2.3", 2)
        );
    }

    #[test]
    fn this_binary_only_knows_the_runtime_for_its_platform() {
        let spec = RuntimeSpec::current();
        let expected = if cfg!(target_os = "macos") {
            "darwin-arm64"
        } else {
            "linux-x86_64"
        };
        assert_eq!(spec.target.name(), expected);
        if !spec.is_dev_build {
            let name = format!("fend-runtime-{expected}-v{}.tar.xz", spec.version);
            assert_eq!(spec.bundle_name, name);
            assert!(spec.bundle_url.starts_with("https://"));
            assert!(spec.bundle_url.ends_with(&format!("/{name}")));
        }
    }

    #[test]
    fn incomplete_or_tampered_bundle_is_rejected() {
        let mut fixture = Fixture::new("tampered");
        for index in 0..4 {
            let mut entries = valid_entries();
            let name = entries.remove(index).name;
            fixture.assert_rejected(&entries, &format!("{name} is missing"));
        }

        let mut entries = valid_entries();
        entries[0].content = "tampered".to_string();
        fixture.assert_rejected(
            &entries,
            &format!("{}: SHA256 mismatch", REQUIRED_ARTIFACTS[0]),
        );
        entries[0].content.clear();
        fixture.assert_rejected(&entries, &format!("{} is empty", REQUIRED_ARTIFACTS[0]));

        let mut entries = valid_entries();
        entries.push(entry(&format!("./{}", REQUIRED_ARTIFACTS[0]), "again"));
        fixture.assert_rejected(&entries, "occurs more than once");

        let mut entries = valid_entries();
        entries[0] = special(REQUIRED_ARTIFACTS[0], DIRECTORY, 0o755);
        fixture.assert_rejected(&entries, "is not a regular file");
    }

    #[test]
    fn unsafe_archive_entries_are_rejected() {
        let mut fixture = Fixture::new("unsafe");
        for (entry, expected) in [
            (entry("../evil", "x"), "unsafe path"),
            (entry("a/../../evil", "x"), "unsafe path"),
            (entry("/tmp/fend-evil", "x"), "unsafe path"),
            (special("link", SYMLINK, 0o777), "(symbolic link)"),
            (special("link", HARD_LINK, 0o644), "(hard link)"),
            (special("device", CHAR_DEVICE, 0o644), "(device)"),
            (special("device", BLOCK_DEVICE, 0o644), "(device)"),
            (special("fifo", FIFO, 0o644), "(FIFO)"),
            (special("setuid", FILE, 0o4755), "setuid"),
            (special("setuid", FILE, 0o4644), "setuid"),
            (special("setgid", FILE, 0o2755), "setgid"),
            (special("dir", DIRECTORY, 0o2755), "setgid"),
        ] {
            let mut entries = valid_entries();
            entries.push(entry);
            fixture.assert_rejected(&entries, expected);
        }

        // Also if the entry is one of the files we need.
        let mut entries = valid_entries();
        entries[0].kind = SYMLINK;
        entries[0].content.clear();
        fixture.assert_rejected(&entries, "(symbolic link)");
    }

    #[test]
    fn entry_names_and_details_are_checked() {
        for name in ["./", "vmlinuz", "./a/b", "foo..bar", "..."] {
            check_entry_name(name).unwrap();
        }
        for name in ["/", "/etc/passwd", "..", "../a", "a/..", "a/../b", "./../a"] {
            assert!(check_entry_name(name).is_err(), "{name}");
        }

        let rest = "0 root   root        5 Jan  1  1970 name";
        for details in ["-rw-r--r--", "drwxr-xr-x", "-rw-r--r--+"] {
            check_entry_details(&format!("{details}  {rest}")).unwrap();
        }
        for details in [
            "lrwxr-xr-x",
            "hrw-r--r--",
            "crw-r--r--",
            "brw-r--r--",
            "prw-r--r--",
            "srw-r--r--",
            "?rw-r--r--",
            "Vrw-r--r--",
            "-rwsr-xr-x",
            "-rwSr--r--",
            "-rwxr-sr-x",
            "drwxrwxrwt",
        ] {
            let error = check_entry_details(&format!("{details}  {rest}"));
            assert!(error.is_err(), "{details}");
        }
        for details in ["", "-", "-rw"] {
            assert!(check_entry_details(details).is_err(), "{details:?}");
        }
        assert!(check_entry_details(&format!("-rw-r--r-- {rest} link to x")).is_err());
        assert!(check_entry_details(&format!("-rw-r--r-- {rest} -> x")).is_err());

        let error = inspect_entries("a\nb\n", "-rw-r--r-- a\n").unwrap_err();
        assert!(error.contains("inconsistently"), "{error}");
    }

    #[test]
    fn bundle_is_downloaded_over_https_and_verified() {
        let mut fixture = Fixture::new("download");
        for url in ["http://example.invalid/b", "file:///tmp/b", ""] {
            fixture.spec.bundle_url = url.to_string();
            let error =
                install(&fixture.options, None, &fixture.spec, download_verified).unwrap_err();
            assert!(error.contains("only HTTPS"), "{error}");
        }

        fixture.publish(&make_tar(&valid_entries()));
        fixture.spec.bundle_sha256 = "a".repeat(64);
        let error = fixture.ensure().unwrap_err();
        assert!(error.contains("SHA256 mismatch"), "{error}");
        assert!(!fixture.options.runtime_dir.exists());
        assert!(fixture.leftovers().is_empty());
    }

    #[test]
    fn dev_build_only_uses_an_existing_runtime() {
        let mut fixture = Fixture::new("dev");
        fixture.spec = RuntimeSpec::current();
        assert!(fixture.spec.is_dev_build);

        let error = fixture.ensure_offline(None).unwrap_err();
        assert!(error.contains("development build"), "{error}");
        assert!(error.contains("set FEND_RUNTIME_DIR"), "{error}");
        assert!(!fixture.root.join("home").exists());

        assert!(error.contains(RuntimeTarget::HOST.build_script()));

        fixture.install_by_hand("dev", SCHEMA_VERSION);
        assert!(!fixture.ensure_offline(None).unwrap().bootstrapped);
    }

    #[test]
    fn override_replaces_the_installed_runtime() {
        let fixture = Fixture::new("override");
        let dir = fixture.root.join("custom");
        let dir = dir.to_str().unwrap();
        fs::create_dir(dir).unwrap();

        for name in REQUIRED_ARTIFACTS {
            let error = fixture.ensure_offline(Some(dir)).unwrap_err();
            assert!(error.contains(&format!("{name} is missing")), "{error}");
            fs::write(Path::new(dir).join(name), "x").unwrap();
        }
        let report = fixture.ensure_offline(Some(dir)).unwrap();
        assert_eq!(report.runtime_dir, Path::new(dir));
        assert!(!report.bootstrapped);
        assert!(!fixture.root.join("home").exists());

        for relative in ["custom", "./custom", "../custom"] {
            let error = fixture.ensure_offline(Some(relative)).unwrap_err();
            assert!(error.contains("must be an absolute path"), "{error}");
        }

        // Empty counts as unset.
        fixture.install_by_hand("1.2.3", 2);
        let report = fixture.ensure_offline(Some("")).unwrap();
        assert_eq!(report.runtime_dir, fixture.options.runtime_dir);
    }

    #[test]
    fn relative_runtime_dir_is_refused() {
        let mut fixture = Fixture::new("relative");
        for dir in ["runtime", "", "/", "/tmp/.."] {
            fixture.options.runtime_dir = PathBuf::from(dir);
            let error = fixture.ensure_offline(None).unwrap_err();
            assert!(error.contains("must be an absolute path"), "{error}");
        }
    }

    #[test]
    fn staging_directories_of_interrupted_installations_are_removed() {
        let mut fixture = Fixture::new("abandoned");
        fixture.publish(&make_tar(&valid_entries()));
        let home = fixture.root.join("home");
        fs::create_dir_all(home.join(".runtime.staging-1-0/contents")).unwrap();
        fs::create_dir_all(home.join("unrelated")).unwrap();

        fixture.ensure().unwrap();

        assert_eq!(fixture.leftovers(), ["unrelated"]);
    }

    #[test]
    fn lock_file_is_never_followed_through_a_symlink() {
        let mut fixture = Fixture::new("lock-symlink");
        fixture.publish(&make_tar(&valid_entries()));
        fs::create_dir(fixture.root.join("home")).unwrap();
        let outside = fixture.root.join("outside");
        symlink(&outside, fixture.root.join("home/.runtime.lock")).unwrap();

        let error = fixture.ensure().unwrap_err();

        assert!(error.contains("failed to lock"), "{error}");
        assert!(!outside.exists());
    }

    #[test]
    fn lock_is_exclusive_until_dropped() {
        let fixture = Fixture::new("lock");
        let path = fixture.root.join("lock");
        let waited = Cell::new(false);
        let lock = lock_exclusively(&path, || waited.set(true)).unwrap();
        assert!(!waited.get());

        let (sender, events) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let on_wait = || sender.send("waiting").unwrap();
            let _lock = lock_exclusively(&path, on_wait).unwrap();
            sender.send("locked").unwrap();
        });
        let timeout = Duration::from_secs(10);
        assert_eq!(events.recv_timeout(timeout), Ok("waiting"));
        assert!(events.recv_timeout(Duration::from_millis(100)).is_err());
        drop(lock);
        assert_eq!(events.recv_timeout(timeout), Ok("locked"));
        waiter.join().unwrap();
    }

    #[test]
    fn concurrent_calls_install_once() {
        let mut fixture = Fixture::new("concurrent");
        fixture.publish(&make_tar(&valid_entries()));
        let fixture = &fixture;
        let (started, download_started) = mpsc::channel();
        let (finish, may_finish) = mpsc::channel();

        thread::scope(|scope| {
            let first = scope.spawn(move || {
                install(&fixture.options, None, &fixture.spec, |url, path, sha| {
                    started.send(()).unwrap();
                    may_finish.recv_timeout(Duration::from_secs(10)).unwrap();
                    fixture.download(url, path, sha)
                })
            });
            download_started
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            let second = scope.spawn(|| fixture.ensure_offline(None));
            thread::sleep(Duration::from_millis(100));
            assert!(!second.is_finished());
            finish.send(()).unwrap();

            assert!(first.join().unwrap().unwrap().bootstrapped);
            assert!(!second.join().unwrap().unwrap().bootstrapped);
        });
        assert!(fixture.leftovers().is_empty());
    }
}
