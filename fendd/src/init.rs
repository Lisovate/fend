use crate::auth;
use crate::cgroup;
use crate::egress_proxy::{self, Bridge, EgressConfig, PROXY_GUEST_PORT};
use crate::protocol::base64_decode;
use crate::storage::{self, StorageConfig};
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

const DEFAULT_WORKSPACE: &str = "/workspace";
const TOOLS_DIR: &str = "/opt/tools";
const HOME_DIR: &str = "/home/user";
const CACHE_DIR: &str = "/home/user/.npm";

/// Identity that owns the home directory.
pub const USER_UID: u32 = 1000;
pub const USER_GID: u32 = 1000;

const MIB: u64 = 1024 * 1024;
/// Upper bound for /tmp, which is held in memory.
const MAX_TMP_SIZE: u64 = 256 * MIB;
/// Size of /tmp if the amount of memory is unknown.
const DEFAULT_TMP_SIZE: u64 = 64 * MIB;

/// Most entries accepted in `fend.bridges`.
const MAX_BRIDGES: usize = 16;

/// Guest directories the workspace must never be mounted over or inside of.
const PROTECTED_PATHS: &[&str] = &[
    "/etc",
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/proc",
    "/sys",
    "/dev",
    "/tmp",
    "/root",
    "/opt",
    CACHE_DIR,
    storage::RO_SHARES_DIR,
    storage::LOWER_DIR,
    storage::SCRATCH_DIR,
];

/// Initialize the guest environment (PID 1 duties). An error means a security
/// precondition failed and the VM must not accept work.
pub fn initialize() -> io::Result<()> {
    init_filesystems();
    set_hostname("fend");
    set_clock_from_cmdline();
    load_modules();
    create_own_dirs(Path::new("/"));
    let storage = StorageConfig::from_kernel()?;
    auth::initialize()?;
    configure_egress_from_cmdline()?;
    let workspace = resolve_workspace(read_cwd_from_cmdline());
    storage::mount_workspace(storage.mode, &workspace)?;
    storage::mount_ro_shares(&storage.ro_shares)?;
    mount_share("tools", TOOLS_DIR, libc::MS_RDONLY)?;
    setup_networking();
    setup_environment();
    // Only after setup_environment() has walked the home directory: the cache
    // persists on the host and may be too large to walk on every boot.
    mount_cache();
    Ok(())
}

/// Stop after a fatal error: power off the VM, or just exit if not PID 1.
pub fn halt() -> ! {
    if std::process::id() == 1 {
        unsafe {
            libc::sync();
            libc::reboot(libc::RB_POWER_OFF);
        }
        eprintln!("fendd: power off failed: {}", io::Error::last_os_error());
    }
    std::process::exit(1)
}

/// Mount the kernel's filesystems. Best effort: whatever depends on a missing
/// one fails by itself.
fn init_filesystems() {
    for (source, target) in [
        ("proc", "/proc"),
        ("sysfs", "/sys"),
        ("devtmpfs", "/dev"),
        ("devpts", "/dev/pts"),
    ] {
        std::fs::create_dir_all(target).ok();
        if let Err(error) = mount(source, target, source, 0) {
            eprintln!("fendd: {error}");
        }
    }

    let mem_total = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|meminfo| cgroup::parse_mem_total(&meminfo));
    mount_tmp(mem_total);
    mount_cgroup();
    cgroup::initialize(mem_total);
}

/// Create the directories that fend uses, as minimal root filesystems made from
/// stock OCI images have none of them. Best effort, like [`init_filesystems`].
fn create_own_dirs(root: &Path) {
    for dir in [
        DEFAULT_WORKSPACE,
        TOOLS_DIR,
        HOME_DIR,
        storage::RO_SHARES_DIR,
    ] {
        let path = root.join(dir.trim_start_matches('/'));
        if let Err(error) = std::fs::create_dir_all(&path) {
            eprintln!("fendd: {}", with_path("create", &path, error));
        }
    }
}

/// Mount a size-limited /tmp. If that fails, /tmp stays on the root disk, where
/// it can't use up memory either.
fn mount_tmp(mem_total: Option<u64>) {
    std::fs::create_dir_all("/tmp").ok();
    let flags = libc::MS_NOSUID | libc::MS_NODEV;
    let options = tmp_options(mem_total);
    if let Err(error) = mount_with_data("tmpfs", "/tmp", "tmpfs", flags, &options) {
        eprintln!("fendd: {error}");
    }
}

fn tmp_options(mem_total: Option<u64>) -> String {
    let size = mem_total.map_or(DEFAULT_TMP_SIZE, |total| (total / 4).min(MAX_TMP_SIZE));
    format!("size={size},mode=1777")
}

fn mount_cgroup() {
    const FSTYPE: &str = "cgroup2";
    if current_mount_fstype(cgroup::CGROUP_ROOT).as_deref() == Some(FSTYPE) {
        return;
    }
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if let Err(error) = mount(FSTYPE, cgroup::CGROUP_ROOT, FSTYPE, flags) {
        eprintln!("fendd: {error}");
    }
}

/// Mount a filesystem, unless one of the same type is mounted there already.
pub fn mount(source: &str, target: &str, fstype: &str, flags: libc::c_ulong) -> io::Result<()> {
    mount_with_data(source, target, fstype, flags, "")
}

/// Like [`mount`], with filesystem-specific options.
pub fn mount_with_data(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: &str,
) -> io::Result<()> {
    let src = CString::new(source)?;
    let tgt = CString::new(target)?;
    let fst = CString::new(fstype)?;
    let data = CString::new(data)?;

    let ret = unsafe {
        libc::mount(
            src.as_ptr(),
            tgt.as_ptr(),
            fst.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };

    if ret == 0 {
        eprintln!("fendd: mounted {} ({})", target, fstype);
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EBUSY)
        && current_mount_fstype(target).as_deref() == Some(fstype)
    {
        eprintln!("fendd: {} already mounted ({})", target, fstype);
        return Ok(());
    }
    let action = format!("mount {source} on");
    Err(with_path(&action, Path::new(target), error))
}

fn current_mount_fstype(target: &str) -> Option<String> {
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    mount_fstype_from_proc_mounts(&mounts, target)
}

fn mount_fstype_from_proc_mounts(mounts: &str, target: &str) -> Option<String> {
    mounts.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let _source = fields.next()?;
        let mount_point = unescape_mount_field(fields.next()?);
        let fstype = fields.next()?;
        (mount_point == target).then(|| fstype.to_string())
    })
}

fn unescape_mount_field(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let octal = &value[index + 1..index + 4];
            if octal.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
                if let Ok(decoded) = u8::from_str_radix(octal, 8) {
                    output.push(decoded as char);
                    index += 4;
                    continue;
                }
            }
        }

        output.push(bytes[index] as char);
        index += 1;
    }

    output
}

fn set_clock_from_cmdline() {
    let cmdline = match std::fs::read_to_string("/proc/cmdline") {
        Ok(s) => s,
        Err(_) => return,
    };

    for param in cmdline.split_whitespace() {
        if let Some(epoch_str) = param.strip_prefix("fend.epoch=") {
            if let Ok(epoch) = epoch_str.parse::<i64>() {
                let tv = libc::timeval {
                    tv_sec: epoch,
                    tv_usec: 0,
                };
                let ret = unsafe { libc::settimeofday(&tv, std::ptr::null()) };
                if ret == 0 {
                    eprintln!("fendd: clock set to epoch {}", epoch);
                } else {
                    eprintln!(
                        "fendd: settimeofday failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
        }
    }
}

fn read_cwd_from_cmdline() -> Option<String> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok()?;
    for param in cmdline.split_whitespace() {
        if let Some(b64) = param.strip_prefix("fend.cwd=") {
            if let Some(bytes) = base64_decode(b64) {
                return String::from_utf8(bytes).ok();
            }
        }
    }
    None
}

fn configure_egress_from_cmdline() -> io::Result<()> {
    let cmdline = std::fs::read_to_string("/proc/cmdline")?;
    let config = parse_egress_config(&cmdline)
        .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
    egress_proxy::configure(config)
}

/// Parse `fend.egress_port=<host port>` and
/// `fend.bridges=<guest port>:<host port>,...`. Any invalid entry rejects the
/// whole configuration, so a VM never runs with only part of its tunnels.
fn parse_egress_config(cmdline: &str) -> Result<EgressConfig, String> {
    let mut config = EgressConfig::default();

    if let Some(value) = unique_param(cmdline, "fend.egress_port=")? {
        let port = parse_host_port(value)
            .ok_or_else(|| format!("fend.egress_port: invalid port {value:?}"))?;
        config.proxy_host_port = Some(port);
    }

    let Some(value) = unique_param(cmdline, "fend.bridges=")? else {
        return Ok(config);
    };
    for entry in value.split(',') {
        let bridge =
            parse_bridge(entry).ok_or_else(|| format!("fend.bridges: invalid entry {entry:?}"))?;
        let taken = config
            .bridges
            .iter()
            .any(|other| other.guest_port == bridge.guest_port)
            || (config.proxy_host_port.is_some() && bridge.guest_port == PROXY_GUEST_PORT);
        if taken {
            return Err(format!(
                "fend.bridges: duplicate guest port {}",
                bridge.guest_port
            ));
        }
        if config.bridges.len() == MAX_BRIDGES {
            return Err(format!("fend.bridges: more than {MAX_BRIDGES} bridges"));
        }
        config.bridges.push(bridge);
    }
    Ok(config)
}

/// Value of a parameter that may be given at most once.
pub fn unique_param<'a>(cmdline: &'a str, prefix: &str) -> Result<Option<&'a str>, String> {
    let mut values = cmdline
        .split_whitespace()
        .filter_map(|param| param.strip_prefix(prefix));
    let value = values.next();
    if values.next().is_some() {
        return Err(format!("{prefix} given more than once"));
    }
    Ok(value)
}

fn parse_bridge(entry: &str) -> Option<Bridge> {
    let (guest_port, host_port) = entry.split_once(':')?;
    Some(Bridge {
        guest_port: guest_port.parse().ok().filter(|&port| port >= 1024)?,
        host_port: parse_host_port(host_port)?,
    })
}

fn parse_host_port(value: &str) -> Option<u32> {
    value.parse().ok().filter(|&port| port >= 1024)
}

/// Mount point for the project, falling back when the requested one is unsafe.
fn resolve_workspace(requested: Option<String>) -> String {
    match requested {
        Some(path) if is_safe_workspace(&path) => path,
        Some(path) => {
            eprintln!(
                "fendd: unsafe workspace path {:?}, using {}",
                path, DEFAULT_WORKSPACE
            );
            DEFAULT_WORKSPACE.to_string()
        }
        None => DEFAULT_WORKSPACE.to_string(),
    }
}

fn is_safe_workspace(path: &str) -> bool {
    // Comparing by component also covers spellings like "//etc" and "/./etc".
    let candidate = Path::new(path);
    candidate.is_absolute()
        && !path.contains('\0')
        && candidate != Path::new("/")
        && !candidate
            .components()
            .any(|component| component == Component::ParentDir)
        && !PROTECTED_PATHS
            .iter()
            .any(|protected| candidate.starts_with(protected))
}

fn set_hostname(name: &str) {
    unsafe {
        libc::sethostname(name.as_ptr() as *const _, name.len());
    }
}

fn load_modules() {
    for name in &[
        "fuse",
        "virtiofs",
        "virtio_net",
        "vsock",
        "vmw_vsock_virtio_transport_common",
        "vmw_vsock_virtio_transport",
    ] {
        if !modprobe_module(name) {
            let path = format!("/lib/modules/{}.ko", name);
            if std::path::Path::new(&path).exists() {
                load_module(&path, name);
            }
        }
    }
}

/// Load overlayfs unless the kernel has it already. Mounting reports a failure.
pub fn load_overlay() {
    let is_available = || {
        std::fs::read_to_string("/proc/filesystems").is_ok_and(|list| {
            list.lines()
                .any(|line| line.split_whitespace().next_back() == Some("overlay"))
        })
    };
    if is_available() {
        return;
    }
    // modprobe needs a module index, which not every root filesystem has.
    modprobe_module("overlay");
    if !is_available() {
        load_module("/lib/modules/overlay.ko", "overlay");
    }
}

fn modprobe_module(name: &str) -> bool {
    let Some(modprobe) = ["/usr/sbin/modprobe", "/sbin/modprobe", "/bin/modprobe"]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
    else {
        return false;
    };

    let output = match std::process::Command::new(modprobe).arg(name).output() {
        Ok(output) => output,
        Err(error) => {
            eprintln!("fendd: modprobe {} failed: {}", name, error);
            return true;
        }
    };

    if output.status.success() {
        eprintln!("fendd: loaded {}", name);
        return true;
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.trim().is_empty() {
        eprintln!(
            "fendd: modprobe {} failed with status {}",
            name, output.status
        );
    } else {
        eprintln!("fendd: modprobe {} failed: {}", name, stderr.trim());
    }
    true
}

fn load_module(path: &str, name: &str) {
    use std::os::fd::AsRawFd;

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("fendd: open {} failed: {}", path, e);
            return;
        }
    };

    let empty = CString::new("").unwrap();
    let ret = unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), empty.as_ptr(), 0) };

    if ret == 0 {
        eprintln!("fendd: loaded {}", name);
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            eprintln!("fendd: load {} failed: {}", name, err);
        }
    }
}

/// Mount the host directory shared as `tag`, creating the mount point.
pub fn mount_share(tag: &str, target: &str, flags: libc::c_ulong) -> io::Result<()> {
    std::fs::create_dir_all(target).map_err(|error| with_path("create", target, error))?;
    mount(tag, target, "virtiofs", flags)
}

/// Mount the package cache. Without it packages are merely downloaded again,
/// so a failure is not fatal.
fn mount_cache() {
    if let Err(error) = mount_share("cache", CACHE_DIR, 0) {
        eprintln!("fendd: continuing without a persistent cache: {error}");
        return;
    }
    // A cache directory that root created on the host would not be writable for
    // commands. What is inside of it was created by them.
    if std::fs::symlink_metadata(CACHE_DIR).is_ok_and(|metadata| metadata.uid() == 0) {
        chown(Path::new(CACHE_DIR), USER_UID, USER_GID);
    }
}

/// Whether a protected workspace entry (.git or .fend.toml) exists and can be
/// bind-mounted read-only. A symlink is an error: the bind mount would cover
/// its target and leave the link itself replaceable.
pub fn needs_readonly_protection(path: &Path) -> io::Result<bool> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(with_path("inspect", path, error)),
    };
    if metadata.is_dir() || metadata.is_file() {
        return Ok(true);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} must be a directory or regular file", path.display()),
    ))
}

/// Bind-mount a path over itself read-only. Requires two mount() calls on Linux:
/// first MS_BIND, then MS_REMOUNT|MS_BIND|MS_RDONLY.
pub fn bind_mount_readonly(path: &Path) -> io::Result<()> {
    let target = CString::new(path.as_os_str().as_bytes())?;

    let bound = unsafe {
        libc::mount(
            target.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    };
    if bound != 0 {
        return Err(with_path("bind-mount", path, io::Error::last_os_error()));
    }
    remount_readonly(path)
}

/// Make one mount point read-only. Other mounts of the same filesystem stay
/// writable.
pub fn remount_readonly(path: &Path) -> io::Result<()> {
    let target = CString::new(path.as_os_str().as_bytes())?;
    // A remount clears the flags it doesn't repeat.
    let flags =
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID;

    let remounted = unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    };
    if remounted != 0 {
        return Err(with_path("remount-ro", path, io::Error::last_os_error()));
    }

    eprintln!("fendd: {} mounted read-only", path.display());
    Ok(())
}

pub fn with_path(action: &str, path: impl AsRef<Path>, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{} {}: {}", action, path.as_ref().display(), error),
    )
}

fn setup_networking() {
    run_quiet(&["/bin/ip", "link", "set", "lo", "up"]);
    let Some(interface) = primary_network_interface() else {
        eprintln!("fendd: no non-loopback network interface found");
        return;
    };

    eprintln!("fendd: configuring network on {}", interface);
    run_quiet(&["/bin/ip", "link", "set", interface.as_str(), "up"]);

    if std::path::Path::new("/sbin/dhclient").exists() {
        match std::process::Command::new("/sbin/dhclient")
            .args(["-1", "-q", interface.as_str()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(_) => eprintln!("fendd: started dhclient on {}", interface),
            Err(error) => eprintln!("fendd: dhclient {} failed: {}", interface, error),
        }
    } else if std::path::Path::new("/bin/udhcpc").exists() {
        match std::process::Command::new("/bin/udhcpc")
            .args(["-i", interface.as_str(), "-q", "-s", "/bin/simple_dhcp.sh"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(_) => eprintln!("fendd: started udhcpc on {}", interface),
            Err(error) => eprintln!("fendd: udhcpc {} failed: {}", interface, error),
        }
    } else {
        eprintln!("fendd: no DHCP client available for {}", interface);
    }
}

fn primary_network_interface() -> Option<String> {
    let entries = std::fs::read_dir("/sys/class/net").ok()?;
    let names = entries.flatten().filter_map(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let name = name.trim();
        (!name.is_empty()).then(|| name.to_string())
    });

    select_primary_network_interface(names)
}

fn select_primary_network_interface(
    names: impl IntoIterator<Item = impl AsRef<str>>,
) -> Option<String> {
    let mut candidates = names
        .into_iter()
        .map(|name| name.as_ref().trim().to_string())
        .filter(|name| !name.is_empty() && name != "lo")
        .collect::<Vec<_>>();

    candidates.sort_by_key(|name| (network_interface_priority(name), name.clone()));
    candidates.into_iter().next()
}

fn network_interface_priority(name: &str) -> u8 {
    if name.starts_with("en") || name.starts_with("eth") {
        0
    } else if name.starts_with("wl") || name.starts_with("ww") {
        1
    } else {
        2
    }
}

fn setup_environment() {
    std::fs::create_dir_all("/home/user").ok();
    std::fs::create_dir_all("/etc").ok();

    let needs_user = match std::fs::read_to_string("/etc/passwd") {
        Ok(content) => !content.contains("user:x:1000:"),
        Err(_) => true,
    };
    if needs_user {
        std::fs::write(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1000::/home/user:/bin/bash\n",
        )
        .ok();
        std::fs::write("/etc/group", "root:x:0:\nuser:x:1000:\n").ok();
    }

    let needs_hosts = match std::fs::read_to_string("/etc/hosts") {
        Ok(content) => !content.contains("localhost"),
        Err(_) => true,
    };
    if needs_hosts {
        std::fs::write(
            "/etc/hosts",
            "127.0.0.1 localhost fend\n::1 localhost ip6-localhost ip6-loopback\n",
        )
        .ok();
    }

    unsafe {
        libc::chmod(CString::new("/tmp").unwrap().as_ptr(), 0o1777);
    }

    if let Some(claude_path) = find_claude_bin() {
        std::fs::create_dir_all("/home/user/.local/bin").ok();
        std::os::unix::fs::symlink(claude_path, "/home/user/.local/bin/claude").ok();
    }
    std::fs::create_dir_all("/home/user/.cache").ok();
    // Still a plain directory here; the cache is mounted over it later.
    std::fs::create_dir_all(CACHE_DIR).ok();

    chown_recursive(Path::new(HOME_DIR), USER_UID, USER_GID);

    let tools_path = build_tools_path();
    std::env::set_var("PATH", &tools_path);
    std::env::set_var("HOME", "/home/user");
    std::env::set_var("TERM", "xterm-256color");
    std::env::set_var("LANG", "C.UTF-8");

    let corepack = find_tool_bin("corepack");
    if let Some(corepack_path) = corepack {
        std::fs::create_dir_all("/usr/local/bin").ok();
        run_quiet(&[
            &corepack_path,
            "enable",
            "--install-directory",
            "/usr/local/bin",
        ]);
        chown_recursive(Path::new(HOME_DIR), USER_UID, USER_GID);
    }
}

fn build_tools_path() -> String {
    let mut paths = Vec::new();

    if let Ok(entries) = std::fs::read_dir("/opt/tools") {
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();

            if name_str.starts_with("node-") {
                let bin = entry.path().join("bin");
                if bin.exists() {
                    paths.push(bin.to_string_lossy().to_string());
                }
            } else if name_str.starts_with("bun-") {
                if entry.path().join("bun").exists() {
                    paths.push(entry.path().to_string_lossy().to_string());
                }
            } else if (name_str == "claude" || name_str.starts_with("claude-"))
                && entry.path().join("claude").exists()
            {
                paths.push(entry.path().to_string_lossy().to_string());
            }
        }
    }

    paths.extend([
        "/usr/local/sbin".to_string(),
        "/usr/local/bin".to_string(),
        "/usr/sbin".to_string(),
        "/usr/bin".to_string(),
        "/sbin".to_string(),
        "/bin".to_string(),
    ]);
    paths.join(":")
}

fn find_claude_bin() -> Option<String> {
    if let Ok(entries) = std::fs::read_dir("/opt/tools") {
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str == "claude" || name_str.starts_with("claude-") {
                let candidate = entry.path().join("claude");
                if candidate.exists() {
                    return Some(candidate.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

fn find_tool_bin(name: &str) -> Option<String> {
    if let Ok(entries) = std::fs::read_dir("/opt/tools") {
        for entry in entries.flatten() {
            let candidate = entry.path().join("bin").join(name);
            if candidate.exists() {
                return Some(candidate.to_string_lossy().to_string());
            }
        }
    }
    None
}

/// Best-effort recursive chown that never follows symlinks. The project may be
/// mounted inside of this tree, so earlier workloads control its contents.
fn chown_recursive(path: &Path, uid: u32, gid: u32) {
    walk_no_symlinks(path, &mut |entry| chown(entry, uid, gid));
}

/// Best-effort chown of `path` itself, even if it is a symlink.
fn chown(path: &Path, uid: u32, gid: u32) {
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            libc::lchown(c_path.as_ptr(), uid, gid);
        }
    }
}

fn walk_no_symlinks(path: &Path, visit: &mut impl FnMut(&Path)) {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    visit(path);

    if metadata.file_type().is_dir() {
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                walk_no_symlinks(&entry.path(), visit);
            }
        }
    }
}

fn run_quiet(args: &[&str]) {
    if let Some((cmd, rest)) = args.split_first() {
        std::process::Command::new(cmd)
            .args(rest)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn missing_directories_are_created_and_others_kept() {
        let root = TempDir::new("own-dirs");
        std::fs::create_dir_all(root.path().join("home/user")).unwrap();
        std::fs::write(root.path().join("home/user/file"), "x").unwrap();
        create_own_dirs(root.path());
        create_own_dirs(root.path());
        for dir in ["workspace", "opt/tools", "home/user", "mnt/fend-ro"] {
            assert!(root.path().join(dir).is_dir(), "{dir}");
        }
        assert!(root.path().join("home/user/file").exists());
    }

    #[test]
    fn finds_mount_type_for_existing_mount_point() {
        let mounts = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
devtmpfs /dev devtmpfs rw,nosuid,size=1234k,nr_inodes=1,mode=755,inode64 0 0\n";

        assert_eq!(
            mount_fstype_from_proc_mounts(mounts, "/sys").as_deref(),
            Some("sysfs")
        );
        assert_eq!(
            mount_fstype_from_proc_mounts(mounts, "/dev").as_deref(),
            Some("devtmpfs")
        );
    }

    #[test]
    fn decodes_escaped_mount_points() {
        let mounts = "workspace /workspace\\040dir virtiofs rw,relatime 0 0\n";

        assert_eq!(
            mount_fstype_from_proc_mounts(mounts, "/workspace dir").as_deref(),
            Some("virtiofs")
        );
    }

    #[test]
    fn tmp_is_bounded_by_memory() {
        assert_eq!(tmp_options(Some(256 * MIB)), "size=67108864,mode=1777");
        assert_eq!(tmp_options(Some(1024 * MIB)), "size=268435456,mode=1777");
        assert_eq!(tmp_options(Some(65536 * MIB)), "size=268435456,mode=1777");
        assert_eq!(tmp_options(None), "size=67108864,mode=1777");
    }

    #[test]
    fn failed_mounts_are_reported() {
        let base = std::env::temp_dir().join(format!("fendd-mount-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // Fails with or without root, as no such filesystem type exists.
        let target = base.to_str().unwrap();
        let error = mount("workspace", target, "fendd-no-such-fs", 0).unwrap_err();
        let prefix = format!("mount workspace on {target}: ");
        assert!(error.to_string().starts_with(&prefix), "{error}");

        assert!(mount("workspace", "/nul\0byte", "virtiofs", 0).is_err());

        let file = base.join("file");
        std::fs::write(&file, "").unwrap();
        let below_file = file.join("workspace");
        let error = mount_share("workspace", below_file.to_str().unwrap(), 0).unwrap_err();
        assert!(error.to_string().starts_with("create "), "{error}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn picks_first_non_loopback_network_interface() {
        let names = ["lo", "enp0s6", "docker0"];

        assert_eq!(
            select_primary_network_interface(names.iter().copied()),
            Some("enp0s6".to_string())
        );
    }

    #[test]
    fn returns_none_when_only_loopback_exists() {
        let names = ["lo"];

        assert_eq!(
            select_primary_network_interface(names.iter().copied()),
            None
        );
    }

    #[test]
    fn egress_is_off_by_default() {
        for cmdline in [
            "",
            "console=ttyS0 quiet fend.auth=1\n",
            "xfend.egress_port=5000",
        ] {
            assert_eq!(parse_egress_config(cmdline), Ok(EgressConfig::default()));
        }
    }

    #[test]
    fn parses_egress_port_and_bridges() {
        assert_eq!(
            parse_egress_config(
                "quiet fend.egress_port=5000 fend.bridges=5432:6000,1024:4294967295 fend.auth=1\n"
            ),
            Ok(EgressConfig {
                proxy_host_port: Some(5000),
                bridges: vec![
                    Bridge {
                        guest_port: 5432,
                        host_port: 6000,
                    },
                    Bridge {
                        guest_port: 1024,
                        host_port: u32::MAX,
                    },
                ],
            })
        );
        assert_eq!(
            parse_egress_config("fend.egress_port=1024")
                .unwrap()
                .proxy_host_port,
            Some(1024)
        );
    }

    #[test]
    fn rejects_invalid_egress_ports() {
        for value in ["", "0", "1023", "-1", "4294967296", "5000x", "5000,5001"] {
            let cmdline = format!("fend.egress_port={value}");
            assert!(parse_egress_config(&cmdline).is_err(), "{value:?}");
        }
        assert!(parse_egress_config("fend.egress_port=5000 fend.egress_port=5001").is_err());
    }

    #[test]
    fn rejects_invalid_bridges() {
        for value in [
            "",
            "5432",
            "5432:",
            ":6000",
            "1023:6000",
            "5432:1023",
            "65536:6000",
            "5432:4294967296",
            "5432:6000:7000",
            "5432:6000,",
            "5432:6000,,5433:6001",
            "5432:6000,bad",
        ] {
            let cmdline = format!("fend.bridges={value}");
            assert!(parse_egress_config(&cmdline).is_err(), "{value:?}");
        }
        assert!(parse_egress_config("fend.bridges=2000:6000 fend.bridges=2001:6000").is_err());
    }

    #[test]
    fn rejects_duplicate_guest_ports_only() {
        assert!(parse_egress_config("fend.bridges=5432:6000,5432:6001").is_err());
        assert!(parse_egress_config("fend.bridges=5432:6000,5433:6000").is_ok());

        // The proxy's port is only reserved while the proxy is enabled.
        assert!(parse_egress_config("fend.bridges=18080:6000").is_ok());
        assert!(parse_egress_config("fend.bridges=18080:6000 fend.egress_port=5000").is_err());
    }

    #[test]
    fn limits_number_of_bridges() {
        let cmdline = |count: usize| {
            let entries: Vec<_> = (0..count).map(|i| format!("{}:6000", 2000 + i)).collect();
            format!("fend.bridges={}", entries.join(","))
        };
        assert_eq!(parse_egress_config(&cmdline(16)).unwrap().bridges.len(), 16);
        assert!(parse_egress_config(&cmdline(17)).is_err());
    }

    #[test]
    fn rejects_unsafe_workspace_paths() {
        assert_eq!(resolve_workspace(None), "/workspace");
        assert_eq!(
            resolve_workspace(Some("/workspace/app".into())),
            "/workspace/app"
        );
        assert_eq!(
            resolve_workspace(Some("/Users/dev/project".into())),
            "/Users/dev/project"
        );

        for bad in [
            "",
            "relative/path",
            "/",
            "/etc",
            "/etc/passwd",
            "//etc",
            "/./tmp/foo",
            "/workspace/../etc",
            "/home/user/.npm/cache",
            "/opt/tools",
            "/usr/bin",
            "/mnt/scratch/upper",
            "/mnt/workspace-ro",
            "/mnt/fend-ro/docs",
        ] {
            assert_eq!(
                resolve_workspace(Some(bad.into())),
                "/workspace",
                "expected {bad:?} to fall back to /workspace"
            );
        }
    }

    #[test]
    fn needs_readonly_protection_accepts_dir_and_file_but_rejects_symlink() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("fendd-git-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        assert!(!needs_readonly_protection(&base.join("missing/.git")).unwrap());

        let dir_git = base.join("repo/.git");
        std::fs::create_dir_all(&dir_git).unwrap();
        assert!(needs_readonly_protection(&dir_git).unwrap());

        let wt_git = base.join("worktree/.git");
        std::fs::create_dir_all(wt_git.parent().unwrap()).unwrap();
        std::fs::write(&wt_git, "gitdir: /somewhere\n").unwrap();
        assert!(needs_readonly_protection(&wt_git).unwrap());

        let fend_toml = base.join("repo/.fend.toml");
        std::fs::write(&fend_toml, "[network]\nmode = \"off\"\n").unwrap();
        assert!(needs_readonly_protection(&fend_toml).unwrap());

        let link_git = base.join("sym/.git");
        std::fs::create_dir_all(link_git.parent().unwrap()).unwrap();
        symlink(&dir_git, &link_git).unwrap();
        assert!(needs_readonly_protection(&link_git).is_err());

        let link_toml = base.join("sym/.fend.toml");
        symlink(&fend_toml, &link_toml).unwrap();
        assert!(needs_readonly_protection(&link_toml).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn walk_no_symlinks_does_not_traverse_symlinked_directories() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("fendd-chown-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("home");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = outside.join("secret.txt");
        std::fs::write(&secret, "do not touch").unwrap();
        let link = root.join("escape");
        symlink(&outside, &link).unwrap();

        let mut visited = Vec::new();
        walk_no_symlinks(&root, &mut |p| visited.push(p.to_path_buf()));

        assert!(visited.contains(&root));
        assert!(visited.contains(&link));
        assert!(!visited.contains(&secret));

        let _ = std::fs::remove_dir_all(&base);
    }
}
