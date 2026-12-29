use crate::auth;
use crate::protocol::base64_decode;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

const DEFAULT_WORKSPACE: &str = "/workspace";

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
    "/home/user/.npm",
];

/// Initialize the guest environment (PID 1 duties). An error means a security
/// precondition failed and the VM must not accept work.
pub fn initialize() -> io::Result<()> {
    init_filesystems();
    set_hostname("fend");
    set_clock_from_cmdline();
    load_modules();
    auth::initialize()?;
    mount_virtiofs()?;
    setup_networking();
    setup_environment();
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

fn init_filesystems() {
    mount("proc", "/proc", "proc", 0);
    mount("sysfs", "/sys", "sysfs", 0);
    mount("devtmpfs", "/dev", "devtmpfs", 0);

    std::fs::create_dir_all("/dev/pts").ok();
    mount("devpts", "/dev/pts", "devpts", 0);

    std::fs::create_dir_all("/tmp").ok();
}

fn mount(source: &str, target: &str, fstype: &str, flags: libc::c_ulong) {
    let src = CString::new(source).unwrap();
    let tgt = CString::new(target).unwrap();
    let fst = CString::new(fstype).unwrap();

    let ret = unsafe {
        libc::mount(
            src.as_ptr(),
            tgt.as_ptr(),
            fst.as_ptr(),
            flags,
            std::ptr::null(),
        )
    };

    if ret == 0 {
        eprintln!("fendd: mounted {} ({})", target, fstype);
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBUSY)
            && current_mount_fstype(target).as_deref() == Some(fstype)
        {
            eprintln!("fendd: {} already mounted ({})", target, fstype);
        } else {
            eprintln!("fendd: mount {} failed: {}", target, err);
        }
    }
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

fn mount_virtiofs() -> io::Result<()> {
    let workspace = resolve_workspace(read_cwd_from_cmdline());
    std::fs::create_dir_all(&workspace).ok();
    mount("workspace", &workspace, "virtiofs", 0);
    eprintln!("fendd: workspace at {}", workspace);

    // Make the project's .git and .fend.toml read-only inside the sandbox so
    // malicious code can't rewrite git history/hooks or loosen .fend.toml
    // sandbox policy (e.g. flipping network mode from off to on) for future runs.
    for protected in [".git", ".fend.toml"] {
        let protected_path = Path::new(&workspace).join(protected);
        if needs_readonly_protection(&protected_path)? {
            bind_mount_readonly(&protected_path)?;
        }
    }

    std::fs::create_dir_all("/home/user/.npm").ok();
    mount("cache", "/home/user/.npm", "virtiofs", 0);

    std::fs::create_dir_all("/opt/tools").ok();
    mount("tools", "/opt/tools", "virtiofs", libc::MS_RDONLY);
    Ok(())
}

/// Whether a protected workspace entry (.git or .fend.toml) exists and can be
/// bind-mounted read-only. A symlink is an error: the bind mount would cover
/// its target and leave the link itself replaceable.
fn needs_readonly_protection(path: &Path) -> io::Result<bool> {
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
fn bind_mount_readonly(path: &Path) -> io::Result<()> {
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

    let remounted = unsafe {
        libc::mount(
            std::ptr::null(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    if remounted != 0 {
        return Err(with_path("remount-ro", path, io::Error::last_os_error()));
    }

    eprintln!("fendd: {} mounted read-only", path.display());
    Ok(())
}

fn with_path(action: &str, path: &Path, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{} {}: {}", action, path.display(), error),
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

    chown_recursive(Path::new("/home/user"), 1000, 1000);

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
        chown_recursive(Path::new("/home/user"), 1000, 1000);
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

/// Best-effort recursive chown that never follows symlinks. The npm cache in
/// this tree persists across runs, so earlier workloads control its contents.
fn chown_recursive(path: &Path, uid: u32, gid: u32) {
    walk_no_symlinks(path, &mut |entry| {
        if let Ok(c_path) = CString::new(entry.as_os_str().as_bytes()) {
            unsafe {
                libc::lchown(c_path.as_ptr(), uid, gid);
            }
        }
    });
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
