//! How the project gets into the VM, as chosen by the host with
//! `fend.storage=` and `fend.ro_shares=` on the kernel command line.

use crate::disks;
use crate::init::{
    bind_mount_readonly, load_overlay, mount, mount_share, mount_with_data,
    needs_readonly_protection, remount_readonly, unique_param, with_path, USER_GID, USER_UID,
};
use crate::process::unprivileged_identity;
use crate::protocol::base64_decode;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// Tag of the virtiofs share holding the project.
const WORKSPACE_TAG: &str = "workspace";

pub const RO_SHARES_DIR: &str = "/mnt/fend-ro";

/// The project itself in staged mode. Never written to.
pub const LOWER_DIR: &str = "/mnt/workspace-ro";
/// Mount point of the data disk in staged mode.
pub const SCRATCH_DIR: &str = "/mnt/scratch";
pub const UPPER_DIR: &str = "/mnt/scratch/upper";
const WORK_DIR: &str = "/mnt/scratch/work";

/// Most tags accepted in `fend.ro_shares`.
const MAX_RO_SHARES: usize = 16;
const MAX_TAG_LEN: usize = 32;

const NODEV_NOSUID: libc::c_ulong = libc::MS_NODEV | libc::MS_NOSUID;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorageMode {
    /// The project is shared read-write.
    #[default]
    DirectRw,
    /// The workspace lives on the data disk; the project is not shared.
    PersistentDisk,
    /// The project is shared read-only, and changes go to the data disk.
    Staged,
}

#[derive(Debug, PartialEq, Eq, Default)]
pub struct StorageConfig {
    pub mode: StorageMode,
    /// Tags of extra shares, mounted below [`RO_SHARES_DIR`].
    pub ro_shares: Vec<String>,
}

impl StorageConfig {
    pub fn from_kernel() -> io::Result<Self> {
        let cmdline = std::fs::read_to_string("/proc/cmdline")?;
        Self::parse(&cmdline).map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))
    }

    /// Anything invalid is an error: falling back to a default could expose the
    /// project to writes the host meant to prevent.
    fn parse(cmdline: &str) -> Result<Self, String> {
        let mode = match unique_param(cmdline, "fend.storage=")? {
            None | Some("direct-rw") => StorageMode::DirectRw,
            Some("persistent-disk") => StorageMode::PersistentDisk,
            Some("staged") => StorageMode::Staged,
            Some(other) => return Err(format!("fend.storage: unknown mode {other:?}")),
        };
        let ro_shares = match unique_param(cmdline, "fend.ro_shares=")? {
            None => Vec::new(),
            Some(value) => {
                parse_ro_shares(value).map_err(|reason| format!("fend.ro_shares: {reason}"))?
            }
        };
        Ok(StorageConfig { mode, ro_shares })
    }
}

fn parse_ro_shares(value: &str) -> Result<Vec<String>, String> {
    let json = base64_decode(value).ok_or("invalid base64")?;
    let tags: Vec<String> =
        serde_json::from_slice(&json).map_err(|error| format!("invalid JSON: {error}"))?;
    if tags.len() > MAX_RO_SHARES {
        return Err(format!("more than {MAX_RO_SHARES} shares"));
    }
    for (index, tag) in tags.iter().enumerate() {
        if !is_valid_tag(tag) {
            return Err(format!("invalid tag {tag:?}"));
        }
        if tags[..index].contains(tag) {
            return Err(format!("duplicate tag {tag:?}"));
        }
    }
    Ok(tags)
}

/// Tags become directory names, so this must rule out separators and "..".
fn is_valid_tag(tag: &str) -> bool {
    (1..=MAX_TAG_LEN).contains(&tag.len())
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Provide the project at `workspace`. Must not fail silently: the protection
/// of .git and .fend.toml would then find nothing to protect.
pub fn mount_workspace(mode: StorageMode, workspace: &str) -> io::Result<()> {
    match mode {
        StorageMode::DirectRw => {
            mount_share(WORKSPACE_TAG, workspace, 0)?;
            protect_project_files(workspace)?;
        }
        StorageMode::PersistentDisk => {
            mount_data_disk(workspace)?;
            chown(Path::new(workspace), USER_UID, USER_GID)?;
        }
        StorageMode::Staged => {
            mount_staged(workspace)?;
            protect_project_files(workspace)?;
        }
    }
    eprintln!("fendd: workspace at {workspace} ({mode:?})");
    Ok(())
}

pub fn mount_ro_shares(tags: &[String]) -> io::Result<()> {
    for tag in tags {
        let target = format!("{RO_SHARES_DIR}/{tag}");
        mount_share(tag, &target, libc::MS_RDONLY | NODEV_NOSUID)?;
    }
    Ok(())
}

/// Make the project's .git and .fend.toml read-only inside the sandbox so
/// malicious code can't rewrite git history/hooks or loosen .fend.toml
/// sandbox policy (e.g. flipping network mode from off to on) for future runs.
fn protect_project_files(workspace: &str) -> io::Result<()> {
    for protected in [".git", ".fend.toml"] {
        let path = Path::new(workspace).join(protected);
        if needs_readonly_protection(&path)? {
            bind_mount_readonly(&path)?;
        }
    }
    Ok(())
}

fn mount_data_disk(target: &str) -> io::Result<()> {
    let device = disks::wait_for(disks::DATA_SERIAL, None)
        .map_err(|error| io::Error::new(error.kind(), format!("data disk: {error}")))?;
    disks::ensure_ext4(&device)?;
    create_dir(target)?;
    mount(&device.to_string_lossy(), target, "ext4", NODEV_NOSUID)
}

fn mount_staged(workspace: &str) -> io::Result<()> {
    mount_share(WORKSPACE_TAG, LOWER_DIR, libc::MS_RDONLY | NODEV_NOSUID)?;
    mount_data_disk(SCRATCH_DIR)?;
    create_dir(UPPER_DIR)?;
    create_dir(WORK_DIR)?;

    // The top of an overlay has the owner and mode of the upper directory.
    // Commands run as that owner, so it has to match the project's.
    let project =
        std::fs::metadata(LOWER_DIR).map_err(|error| with_path("inspect", LOWER_DIR, error))?;
    let (uid, gid) = unprivileged_identity(project.uid(), project.gid());
    chown(Path::new(UPPER_DIR), uid, gid)?;
    let mode = std::fs::Permissions::from_mode(project.mode() & 0o1777);
    std::fs::set_permissions(UPPER_DIR, mode)
        .map_err(|error| with_path("chmod", UPPER_DIR, error))?;

    load_overlay();
    create_dir(workspace)?;
    let layers = format!(
        "lowerdir={LOWER_DIR},upperdir={UPPER_DIR},workdir={WORK_DIR},redirect_dir=off,metacopy=off"
    );
    // Overlayfs captures the mounter's credentials and uses their fsuid/fsgid
    // for all lowerdir lookups. Apple Virtualization's virtiofs stamps every
    // inode with the FUSE caller's fsuid/fsgid, so mounting with fsuid=0 would
    // make lowerdir files appear root-owned and unwritable by the unprivileged
    // workload user. Mount with fsuid/fsgid matching the workload identity
    // while retaining permitted capabilities for whiteouts and xattrs.
    with_fs_identity(uid, gid, || {
        mount_with_data("overlay", workspace, "overlay", NODEV_NOSUID, &layers)
    })?;

    // Commands own the upper directory. Without this they could write to it
    // directly and bypass the protection of .git and .fend.toml. The overlay
    // has its own private mount of the disk and stays writable.
    remount_readonly(Path::new(SCRATCH_DIR))
}

#[cfg(target_os = "linux")]
fn with_fs_identity<T>(
    uid: u32,
    gid: u32,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut caps = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    let have_caps =
        unsafe { libc::syscall(libc::SYS_capget, &mut header as *mut _, caps.as_mut_ptr()) } == 0;

    unsafe {
        libc::setfsgid(gid);
        libc::setfsuid(uid);
    }
    if have_caps {
        // setfsuid(non-zero) clears CAP_FS_MASK from the effective set; restore
        // effective capabilities so overlayfs creator_cred can create whiteouts
        // (CAP_MKNOD) and copy up metadata while keeping fsuid/fsgid = uid/gid.
        let mut restored = caps;
        for word in &mut restored {
            word.effective = word.permitted;
        }
        unsafe {
            libc::syscall(libc::SYS_capset, &mut header as *mut _, restored.as_ptr());
        }
    }

    let result = action();

    unsafe {
        libc::setfsuid(0);
        libc::setfsgid(0);
    }
    if have_caps {
        unsafe {
            libc::syscall(libc::SYS_capset, &mut header as *mut _, caps.as_ptr());
        }
    }
    result
}

#[cfg(not(target_os = "linux"))]
fn with_fs_identity<T>(
    _uid: u32,
    _gid: u32,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    action()
}

fn create_dir(path: &str) -> io::Result<()> {
    std::fs::create_dir_all(path).map_err(|error| with_path("create", path, error))
}

fn chown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::lchown(path, Some(uid), Some(gid))
        .map_err(|error| with_path("chown", path, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::base64_encode;

    fn parse_shares(json: &str) -> Result<Vec<String>, String> {
        let value = base64_encode(json.as_bytes());
        StorageConfig::parse(&format!("quiet fend.ro_shares={value} fend.auth=1\n"))
            .map(|config| config.ro_shares)
    }

    #[test]
    fn storage_defaults_to_direct_rw_without_shares() {
        for cmdline in [
            "",
            "console=hvc0 quiet fend.auth=1\n",
            "xfend.storage=staged",
        ] {
            assert_eq!(StorageConfig::parse(cmdline), Ok(StorageConfig::default()));
        }
        assert_eq!(StorageMode::default(), StorageMode::DirectRw);
    }

    #[test]
    fn parses_storage_modes() {
        for (value, mode) in [
            ("direct-rw", StorageMode::DirectRw),
            ("persistent-disk", StorageMode::PersistentDisk),
            ("staged", StorageMode::Staged),
        ] {
            let cmdline = format!("quiet fend.storage={value} fend.auth=1\n");
            assert_eq!(StorageConfig::parse(&cmdline).unwrap().mode, mode);
        }
    }

    #[test]
    fn rejects_invalid_storage_modes() {
        for value in ["", "Staged", "staged,direct-rw", "direct_rw", "disk"] {
            let cmdline = format!("fend.storage={value}");
            assert!(StorageConfig::parse(&cmdline).is_err(), "{value:?}");
        }
        assert!(StorageConfig::parse("fend.storage=staged fend.storage=staged").is_err());
    }

    #[test]
    fn parses_ro_shares() {
        // Fixed encoding of ["docs","lib_2-x"], as sent by the host.
        let config =
            StorageConfig::parse("fend.storage=staged fend.ro_shares=WyJkb2NzIiwibGliXzIteCJd");
        assert_eq!(
            config,
            Ok(StorageConfig {
                mode: StorageMode::Staged,
                ro_shares: vec!["docs".to_string(), "lib_2-x".to_string()],
            })
        );
        assert_eq!(parse_shares("[]"), Ok(Vec::new()));
        let longest = "t".repeat(32);
        assert_eq!(
            parse_shares(&format!("[\"{longest}\"]")),
            Ok(vec![longest.clone()])
        );
    }

    #[test]
    fn rejects_invalid_ro_shares() {
        for json in [
            "",
            "docs",
            "\"docs\"",
            "{}",
            "[1]",
            "[null]",
            "[\"docs\"] x",
            "[\"\"]",
            "[\"..\"]",
            "[\"a/b\"]",
            "[\"a b\"]",
            "[\"a\\u0000\"]",
            "[\"ö\"]",
            "[\"docs\",\"docs\"]",
        ] {
            assert!(parse_shares(json).is_err(), "{json:?}");
        }
        assert!(parse_shares(&format!("[\"{}\"]", "t".repeat(33))).is_err());

        for value in ["", "docs", "WyJkb2NzIl0", "WyJkb2NzIl0=,WyJkb2NzIl0="] {
            let cmdline = format!("fend.ro_shares={value}");
            assert!(StorageConfig::parse(&cmdline).is_err(), "{value:?}");
        }
        assert!(StorageConfig::parse("fend.ro_shares=W10= fend.ro_shares=W10=").is_err());
    }

    #[test]
    fn limits_number_of_ro_shares() {
        let json = |count: usize| {
            let tags: Vec<_> = (0..count).map(|index| format!("share-{index}")).collect();
            serde_json::to_string(&tags).unwrap()
        };
        assert_eq!(parse_shares(&json(16)).unwrap().len(), 16);
        assert!(parse_shares(&json(17)).is_err());
    }
}
