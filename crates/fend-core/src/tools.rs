//! Locating the host programs that run a VM.
//!
//! Compiled on every host: which of them a VM needs is up to the backend.

use std::env;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const KNOWN_VIRTIOFSD_PATHS: &[&str] = &[
    "/usr/lib/virtiofsd",
    "/usr/libexec/virtiofsd",
    "/usr/lib/qemu/virtiofsd",
];

pub const VZ_HELPER_NAME: &str = "fend-vz-helper";
/// Overrides where `fend-vz-helper` is looked for.
pub const VZ_HELPER_ENV: &str = "FEND_VZ_HELPER";

/// How virtiofsd has to be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtiofsdMode {
    /// The Rust virtiofsd, run by root.
    Direct,
    /// The Rust virtiofsd, run by anyone else: as root of a user namespace.
    RootlessUnshare,
    /// The C virtiofsd that came with QEMU before version 8.
    LegacyC,
}

impl VirtiofsdMode {
    /// Tell the implementations apart by their help text, as distributions
    /// install either one under the same paths. An unreadable text counts as
    /// Rust: the C version exits when it is given that one's options.
    fn from_help(help: &str, is_root: bool) -> Self {
        let is_rust = help.contains("--shared-dir") || help.contains("--sandbox");
        if !is_rust && help.contains("source=") {
            Self::LegacyC
        } else if is_root {
            Self::Direct
        } else {
            Self::RootlessUnshare
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVirtiofsd {
    pub path: PathBuf,
    pub mode: VirtiofsdMode,
}

impl ResolvedVirtiofsd {
    pub fn direct(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            mode: VirtiofsdMode::Direct,
        }
    }

    pub fn requires_unshare(&self) -> bool {
        self.mode == VirtiofsdMode::RootlessUnshare
    }

    pub fn display_value(&self) -> String {
        if self.requires_unshare() {
            format!("{} (rootless via unshare)", self.path.display())
        } else {
            self.path.display().to_string()
        }
    }

    /// Flags fend relies on for isolation that this virtiofsd is too old to
    /// know. Empty if its help text cannot be read; an unknown flag then still
    /// makes virtiofsd exit instead of sharing files without protection.
    pub fn unsupported_flags(&self) -> Vec<&'static str> {
        self.flags_missing_from(&help_text(&self.path))
    }

    fn flags_missing_from(&self, help: &str) -> Vec<&'static str> {
        if !help.contains("--socket-path") {
            return Vec::new();
        }
        let required: &[&str] = match self.mode {
            VirtiofsdMode::Direct | VirtiofsdMode::LegacyC => &["--readonly"],
            VirtiofsdMode::RootlessUnshare => &["--readonly", "--translate-uid", "--translate-gid"],
        };
        required
            .iter()
            .copied()
            .filter(|flag| !help.contains(flag))
            .collect()
    }

    /// Program and arguments that share `source` through `socket`. Fails if
    /// this virtiofsd cannot be told about `source` safely.
    pub fn command(
        &self,
        socket: &Path,
        source: &Path,
        readonly: bool,
    ) -> io::Result<(String, Vec<String>)> {
        let (program, mut args) = match self.mode {
            VirtiofsdMode::Direct => (
                self.path.display().to_string(),
                vec![
                    format!("--socket-path={}", socket.display()),
                    "--cache=auto".to_string(),
                    "--shared-dir".to_string(),
                    source.display().to_string(),
                ],
            ),
            VirtiofsdMode::LegacyC => {
                let source = source.display().to_string();
                // Whatever follows a comma would be taken as another option.
                if source.contains(',') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "{} cannot share {source}, because the path contains a comma; \
                             rename it or install the Rust virtiofsd",
                            self.path.display()
                        ),
                    ));
                }
                (
                    self.path.display().to_string(),
                    vec![
                        format!("--socket-path={}", socket.display()),
                        "-o".to_string(),
                        format!("source={source}"),
                    ],
                )
            }
            VirtiofsdMode::RootlessUnshare => (
                "unshare".to_string(),
                vec![
                    "-r".to_string(),
                    "--map-auto".to_string(),
                    "--".to_string(),
                    self.path.display().to_string(),
                    format!("--socket-path={}", socket.display()),
                    "--shared-dir".to_string(),
                    source.display().to_string(),
                    "--sandbox".to_string(),
                    "chroot".to_string(),
                    // The host user is root inside the user namespace. Present
                    // its files to the guest as the unprivileged guest user.
                    "--translate-uid=map:1000:0:1".to_string(),
                    "--translate-gid=map:1000:0:1".to_string(),
                ],
            ),
        };
        if readonly {
            // The C version does not know this flag, and exits instead of
            // sharing the directory writable.
            args.push("--readonly".to_string());
        }
        Ok((program, args))
    }
}

/// What `program --help` prints, or nothing if it cannot be run.
fn help_text(program: &Path) -> String {
    let Ok(output) = Command::new(program)
        .arg("--help")
        .stdin(Stdio::null())
        .output()
    else {
        return String::new();
    };
    let mut help = output.stdout;
    help.extend(output.stderr);
    String::from_utf8_lossy(&help).into_owned()
}

pub fn resolve_virtiofsd() -> Option<ResolvedVirtiofsd> {
    // SAFETY: geteuid() has no preconditions and cannot fail.
    let is_root = unsafe { libc::geteuid() } == 0;
    resolve_virtiofsd_with(
        env::var_os("FEND_VIRTIOFSD").as_deref(),
        env::var_os("PATH").as_deref(),
        KNOWN_VIRTIOFSD_PATHS,
        is_root,
        help_text,
    )
}

fn resolve_virtiofsd_with(
    override_value: Option<&OsStr>,
    path_value: Option<&OsStr>,
    known_paths: &[&str],
    is_root: bool,
    help_text: impl FnOnce(&Path) -> String,
) -> Option<ResolvedVirtiofsd> {
    let path = locate_virtiofsd(override_value, path_value, known_paths)?;
    Some(ResolvedVirtiofsd {
        mode: VirtiofsdMode::from_help(&help_text(&path), is_root),
        path,
    })
}

fn locate_virtiofsd(
    override_value: Option<&OsStr>,
    path_value: Option<&OsStr>,
    known_paths: &[&str],
) -> Option<PathBuf> {
    if let Some(candidate) = override_value.filter(|value| *value != OsStr::new("")) {
        return resolve_candidate(candidate, path_value);
    }

    locate_in_path("virtiofsd", path_value).or_else(|| {
        known_paths
            .iter()
            .map(PathBuf::from)
            .find(|candidate| candidate.is_file())
    })
}

/// The QEMU that emulates the host's own architecture, as KVM requires.
pub fn qemu_binary_name() -> String {
    format!("qemu-system-{}", env::consts::ARCH)
}

pub fn resolve_qemu() -> Option<PathBuf> {
    find_in_path(&qemu_binary_name())
}

pub fn resolve_passt() -> Option<PathBuf> {
    find_in_path("passt")
}

/// Options that make `systemd-run` become the program that follows them, in a
/// new scope of the user's systemd.
pub const SYSTEMD_SCOPE_ARGS: [&str; 4] = ["--user", "--scope", "--quiet", "--collect"];

/// How long creating a scope may take before it counts as unavailable.
const SYSTEMD_SCOPE_TIMEOUT: Duration = Duration::from_secs(2);

/// `systemd-run`, if it can create scopes for this user right now. That takes a
/// running systemd user instance, which containers and `su` sessions lack.
pub fn resolve_systemd_scope() -> Option<PathBuf> {
    find_in_path("systemd-run").filter(|program| can_create_scope(program, SYSTEMD_SCOPE_TIMEOUT))
}

/// Try it: whether a bus socket exists does not tell whether it works.
fn can_create_scope(systemd_run: &Path, timeout: Duration) -> bool {
    let mut command = Command::new(systemd_run);
    command
        .args(SYSTEMD_SCOPE_ARGS)
        .args(["--", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = command.spawn() else {
        return false;
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub fn find_in_path(program: &str) -> Option<PathBuf> {
    locate_in_path(program, env::var_os("PATH").as_deref())
}

/// The macOS VM helper: `$FEND_VZ_HELPER` if set, else the one installed next
/// to this program. `PATH` is not searched, because the helper carries the
/// virtualization entitlement and receives the VM's configuration.
pub fn resolve_vz_helper() -> Option<PathBuf> {
    resolve_vz_helper_from(
        env::var_os(VZ_HELPER_ENV).as_deref(),
        env::current_exe().ok().as_deref(),
    )
}

fn resolve_vz_helper_from(
    override_value: Option<&OsStr>,
    current_exe: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(path) = override_value.filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(path)).filter(|path| path.is_file());
    }
    let current_exe = current_exe?;
    // A package manager may have linked the program into a bin directory
    // without linking the helper, so also look next to the link's target.
    let real_exe = current_exe.canonicalize().ok();
    std::iter::once(current_exe)
        .chain(real_exe.as_deref())
        .map(|exe| exe.with_file_name(VZ_HELPER_NAME))
        .find(|candidate| candidate.is_file())
}

fn resolve_candidate(candidate: &OsStr, path_value: Option<&OsStr>) -> Option<PathBuf> {
    let candidate_path = PathBuf::from(candidate);
    if candidate_path.components().count() > 1 {
        candidate_path.is_file().then_some(candidate_path)
    } else {
        locate_in_path(candidate.to_str()?, path_value)
            .or_else(|| candidate_path.is_file().then_some(candidate_path))
    }
}

fn locate_in_path(program: &str, path_value: Option<&OsStr>) -> Option<PathBuf> {
    let path_value = path_value?;
    env::split_paths(path_value)
        .map(|dir| dir.join(program))
        .find(|candidate| candidate.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn resolver_prefers_override_before_path_lookup() {
        let temp = TestDir::new("override");
        let path_dir = temp.path().join("path");
        let override_dir = temp.path().join("override");
        fs::create_dir_all(&path_dir).unwrap();
        fs::create_dir_all(&override_dir).unwrap();
        fs::write(path_dir.join("virtiofsd"), b"").unwrap();
        fs::write(override_dir.join("virtiofsd"), b"").unwrap();
        let path_value = env::join_paths([path_dir]).unwrap();

        let located = locate_virtiofsd(
            Some(override_dir.join("virtiofsd").as_os_str()),
            Some(path_value.as_os_str()),
            &[],
        );

        assert_eq!(located, Some(override_dir.join("virtiofsd")));
    }

    #[test]
    fn scopes_are_only_used_if_creating_one_works() {
        let temp = TestDir::new("scope");
        // Like `systemd-run`, this runs what follows "--".
        let script = |name: &str, body: &str| {
            use std::os::unix::fs::PermissionsExt;
            let path = temp.path().join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let long = Duration::from_secs(20);
        let works = script(
            "works",
            r#"[ "$*" = "--user --scope --quiet --collect -- true" ]"#,
        );
        assert!(can_create_scope(&works, long));
        assert!(!can_create_scope(&script("no-bus", "exit 1"), long));
        assert!(!can_create_scope(&temp.path().join("missing"), long));
        let hangs = script("hangs", "exec sleep 60");
        assert!(!can_create_scope(&hangs, Duration::from_millis(50)));
    }

    #[test]
    fn vz_helper_is_the_override_or_a_sibling_of_the_executable() {
        let temp = TestDir::new("vz");
        let bin = temp.path().join("bin");
        let linked = temp.path().join("linked");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&linked).unwrap();
        let exe = bin.join("fend");
        fs::write(&exe, b"").unwrap();
        assert_eq!(resolve_vz_helper_from(None, Some(&exe)), None);

        let sibling = bin.join(VZ_HELPER_NAME);
        fs::write(&sibling, b"").unwrap();
        assert_eq!(
            resolve_vz_helper_from(None, Some(&exe)),
            Some(sibling.clone())
        );
        assert_eq!(
            resolve_vz_helper_from(Some(OsStr::new("")), Some(&exe)),
            Some(sibling.clone())
        );

        let link = linked.join("fend");
        std::os::unix::fs::symlink(&exe, &link).unwrap();
        assert_eq!(
            resolve_vz_helper_from(None, Some(&link)),
            Some(sibling.canonicalize().unwrap())
        );

        let custom = temp.path().join("custom-helper");
        // A wrong override is an error, not a reason to use another helper.
        assert_eq!(
            resolve_vz_helper_from(Some(custom.as_os_str()), Some(&exe)),
            None
        );
        fs::write(&custom, b"").unwrap();
        assert_eq!(
            resolve_vz_helper_from(Some(custom.as_os_str()), Some(&exe)),
            Some(custom)
        );
    }

    const RUST_HELP: &str = "\
Usage: virtiofsd [OPTIONS]
      --shared-dir <SHARED_DIR>    Shared directory path
      --socket-path <SOCKET_PATH>  vhost-user socket path
  -o <COMPAT_OPTIONS>              Options in a format compatible with the legacy implementation
      --sandbox <SANDBOX>          Sandbox mechanism [default: namespace]
      --readonly
";
    const C_HELP: &str = "\
usage: virtiofsd [options]
    --socket-path=PATH         path for the vhost-user socket
    -o sandbox=namespace|chroot
    -o source=PATH             shared directory tree
";

    /// Install a stand-in at `path` below `temp` and resolve it there.
    fn resolve_known(temp: &TestDir, path: &str, help: &str, is_root: bool) -> ResolvedVirtiofsd {
        let known_path = temp.path().join(path);
        fs::create_dir_all(known_path.parent().unwrap()).unwrap();
        fs::write(&known_path, b"").unwrap();
        let resolved = resolve_virtiofsd_with(
            None,
            None,
            &["/nonexistent/virtiofsd", known_path.to_str().unwrap()],
            is_root,
            |probed| {
                assert_eq!(probed, known_path);
                help.to_string()
            },
        )
        .unwrap();
        assert_eq!(resolved.path, known_path);
        resolved
    }

    #[test]
    fn mode_depends_on_implementation_and_user_but_not_on_path() {
        let temp = TestDir::new("mode");
        for path in [
            "usr/lib/virtiofsd",
            "usr/libexec/virtiofsd",
            "usr/lib/qemu/virtiofsd",
        ] {
            for (help, is_root, expected) in [
                (RUST_HELP, false, VirtiofsdMode::RootlessUnshare),
                (RUST_HELP, true, VirtiofsdMode::Direct),
                (C_HELP, false, VirtiofsdMode::LegacyC),
                (C_HELP, true, VirtiofsdMode::LegacyC),
                ("", false, VirtiofsdMode::RootlessUnshare),
                ("", true, VirtiofsdMode::Direct),
            ] {
                let resolved = resolve_known(&temp, path, help, is_root);
                assert_eq!(resolved.mode, expected, "{path} {is_root} {help:?}");
            }
        }
    }

    #[test]
    fn help_text_is_read_from_the_program() {
        // Prints its arguments, or its own help.
        assert!(help_text(Path::new("echo")).contains("--help"));
        assert_eq!(help_text(Path::new("/nonexistent/virtiofsd")), "");
    }

    #[test]
    fn libexec_virtiofsd_runs_rootless() {
        let temp = TestDir::new("libexec");
        let resolved = resolve_known(&temp, "usr/libexec/virtiofsd", RUST_HELP, false);

        assert!(resolved.display_value().contains("rootless via unshare"));
        assert_eq!(
            resolved
                .command(Path::new("/tmp/share.sock"), Path::new("/workspace"), true)
                .unwrap(),
            (
                "unshare".to_string(),
                vec![
                    "-r".to_string(),
                    "--map-auto".to_string(),
                    "--".to_string(),
                    resolved.path.display().to_string(),
                    "--socket-path=/tmp/share.sock".to_string(),
                    "--shared-dir".to_string(),
                    "/workspace".to_string(),
                    "--sandbox".to_string(),
                    "chroot".to_string(),
                    "--translate-uid=map:1000:0:1".to_string(),
                    "--translate-gid=map:1000:0:1".to_string(),
                    "--readonly".to_string(),
                ]
            )
        );
    }

    #[test]
    fn commas_in_the_source_cannot_add_options() {
        let socket = Path::new("/tmp/share.sock");
        let with_comma = Path::new("/work,sandbox=none");
        let virtiofsd = |mode| ResolvedVirtiofsd {
            path: PathBuf::from("/usr/libexec/virtiofsd"),
            mode,
        };

        for mode in [VirtiofsdMode::Direct, VirtiofsdMode::RootlessUnshare] {
            let (_, args) = virtiofsd(mode).command(socket, with_comma, false).unwrap();
            assert!(
                args.windows(2)
                    .any(|args| args == ["--shared-dir", "/work,sandbox=none"]),
                "{args:?}"
            );
            assert!(!args.contains(&"-o".to_string()));
        }

        let legacy = virtiofsd(VirtiofsdMode::LegacyC);
        let error = legacy.command(socket, with_comma, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("comma"), "{error}");
        let (_, args) = legacy.command(socket, Path::new("/work"), false).unwrap();
        assert_eq!(
            args,
            ["--socket-path=/tmp/share.sock", "-o", "source=/work"]
        );
    }

    #[test]
    fn direct_mode_adds_readonly_only_when_requested() {
        let virtiofsd = ResolvedVirtiofsd::direct("virtiofsd");
        let socket = Path::new("/tmp/share.sock");
        let source = Path::new("/tools");

        let (program, writable) = virtiofsd.command(socket, source, false).unwrap();
        let (_, readonly) = virtiofsd.command(socket, source, true).unwrap();

        assert_eq!(program, "virtiofsd");
        assert_eq!(
            writable,
            [
                "--socket-path=/tmp/share.sock",
                "--cache=auto",
                "--shared-dir",
                "/tools"
            ]
        );
        assert_eq!(readonly[..4], writable[..]);
        assert_eq!(readonly[4..], ["--readonly"]);
    }

    #[test]
    fn unsupported_flags_depend_on_mode_and_readable_help() {
        let direct = ResolvedVirtiofsd::direct("virtiofsd");
        let rootless = ResolvedVirtiofsd {
            path: PathBuf::from("/usr/lib/virtiofsd"),
            mode: VirtiofsdMode::RootlessUnshare,
        };
        let old = "--socket-path <PATH>\n--readonly\n";

        assert!(direct.flags_missing_from(old).is_empty());
        assert_eq!(
            rootless.flags_missing_from(old),
            ["--translate-uid", "--translate-gid"]
        );
        assert_eq!(direct.flags_missing_from("--socket-path"), ["--readonly"]);
        assert!(direct.flags_missing_from("permission denied").is_empty());
    }

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
            let path = PathBuf::from("/tmp").join(format!(
                "fend-core-tools-{name}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}
