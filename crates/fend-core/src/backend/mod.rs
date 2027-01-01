//! Starting and stopping the VM that a project runs in.
//!
//! A [`LaunchRequest`] says what to run; [`launch`] hands it to the host's
//! backend: [`linux_qemu`] or [`macos_vz`]. Both are compiled on every host, so
//! that their plans can be tested anywhere.
//!
//! What the guest is told goes through the kernel command line, which any guest
//! process can read. It is never given secrets: the auth token travels on a
//! disk of its own (see [`crate::auth`]).

mod capped_log;
pub mod linux_qemu;
pub mod macos_vz;
pub mod supervisor;

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::policy::NetworkMode;
use crate::storage::{ExtraShare, StorageMode};
use crate::transport::GuestTransport;
use crate::wire::base64_encode;

use supervisor::SupervisorError;

/// Limits enforced by the guest, which refuses to boot if they are violated.
const MIN_BRIDGE_PORT: u32 = 1024;
const MAX_EXTRA_BRIDGES: usize = 16;
/// Guest port of the agent's own proxy listener.
const PROXY_GUEST_PORT: u16 = 18080;

/// Longest command line that x86-64 and arm64 kernels keep; they silently cut
/// off the rest, which would drop the egress settings.
const MAX_KERNEL_CMDLINE: usize = 2047;

/// Makes the service behind a Unix socket on the host reachable on
/// `127.0.0.1:guest_port` in the guest, through vsock port `host_vsock_port`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraBridgeSpec {
    pub guest_port: u16,
    pub host_vsock_port: u32,
    pub host_unix_sock: PathBuf,
}

/// Everything a backend needs to start a VM. All paths must be absolute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchRequest {
    /// Shared with the guest as its workspace, as `storage_mode` says.
    pub project: PathBuf,
    /// Holds the kernel, initrd and root filesystem.
    pub runtime_dir: PathBuf,
    pub cache_dir: PathBuf,
    /// Shared with the guest read-only.
    pub tools_dir: PathBuf,
    /// Private to this VM: sockets, auth disk and logs.
    pub run_dir: PathBuf,
    pub guest_workspace: String,
    pub cpus: u16,
    pub memory_mib: u32,
    pub storage_mode: StorageMode,
    /// Used instead of the root filesystem in `runtime_dir`, and never modified.
    pub rootfs_path: Option<PathBuf>,
    /// Raw disk that the guest can write to. Required by the storage modes that
    /// use a disk.
    pub data_disk_path: Option<PathBuf>,
    /// More directories to share with the guest read-only.
    pub extra_shares: Vec<ExtraShare>,
    pub network: NetworkMode,
    /// Host vsock port of the egress proxy. Required for
    /// [`NetworkMode::Proxy`], not allowed for [`NetworkMode::Off`].
    pub egress_port: Option<u32>,
    /// Unix socket of the egress proxy, which the macOS helper relays
    /// `egress_port` to. Unused on Linux, where the proxy itself listens on
    /// vsock (see [`crate::egress`]).
    pub egress_bridge_sock: Option<PathBuf>,
    /// On macOS the helper relays these to their Unix sockets. On Linux the
    /// caller has to listen on each `host_vsock_port`.
    pub extra_bridges: Vec<ExtraBridgeSpec>,
    /// Vsock context ID of the guest, unique among the host's VMs. Linux only.
    pub cid: Option<u32>,
    /// Initial guest clock, in seconds since the Unix epoch.
    pub epoch: i64,
}

/// A VM started by a backend. Dropping it stops the VM and removes its files.
pub trait RunningVmHandle {
    /// Secret that authenticates host connections to this VM's guest agent.
    fn auth_token(&self) -> &str;
    fn transport(&self) -> GuestTransport;
    /// Whether the process running the VM is still alive.
    fn is_running(&mut self) -> bool;
}

#[derive(Debug)]
pub enum LaunchError {
    InvalidRequest(String),
    /// A program or file that has to be installed first.
    MissingRequirement(String),
    Supervisor(SupervisorError),
    /// The macOS VM helper did not start the VM.
    Helper(String),
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => write!(f, "invalid VM configuration: {message}"),
            Self::MissingRequirement(message) | Self::Helper(message) => write!(f, "{message}"),
            Self::Supervisor(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for LaunchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Supervisor(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SupervisorError> for LaunchError {
    fn from(error: SupervisorError) -> Self {
        Self::Supervisor(error)
    }
}

/// Start a VM with this host's backend and default options.
pub fn launch(request: &LaunchRequest) -> Result<Box<dyn RunningVmHandle + Send>, LaunchError> {
    #[cfg(target_os = "macos")]
    {
        let vm = macos_vz::launch(request, &macos_vz::VzOptions::default())?;
        Ok(Box::new(vm))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let vm = linux_qemu::launch(request, linux_qemu::default_options(request))?;
        Ok(Box::new(vm))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeArtifacts {
    pub kernel: PathBuf,
    pub initrd: PathBuf,
    pub rootfs: PathBuf,
}

impl RuntimeArtifacts {
    pub fn from_runtime_dir(runtime_dir: impl AsRef<Path>) -> Self {
        let runtime_dir = runtime_dir.as_ref();
        Self {
            kernel: runtime_dir.join("vmlinuz"),
            initrd: runtime_dir.join("initrd"),
            rootfs: runtime_dir.join("rootfs.img"),
        }
    }

    pub fn paths(&self) -> [&Path; 3] {
        [&self.kernel, &self.initrd, &self.rootfs]
    }

    /// Fail with advice if a file is missing.
    fn require(&self) -> Result<(), LaunchError> {
        match self.paths().into_iter().find(|path| !path.is_file()) {
            None => Ok(()),
            Some(path) => Err(LaunchError::MissingRequirement(format!(
                "VM runtime file {} is missing; run `fend setup`",
                path.display()
            ))),
        }
    }
}

/// A host directory that the guest mounts by `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub name: String,
    pub source: PathBuf,
    /// Enforced by the host, whatever the guest's mount options are.
    pub readonly: bool,
    /// Whether this is one of [`LaunchRequest::extra_shares`].
    pub is_extra: bool,
}

impl LaunchRequest {
    fn shares(&self) -> Vec<Share> {
        let share = |name: &str, source: &Path, readonly| Share {
            name: name.to_string(),
            source: source.to_path_buf(),
            readonly,
            is_extra: false,
        };
        let workspace = match self.storage_mode {
            StorageMode::DirectRw => Some(share("workspace", &self.project, false)),
            StorageMode::Staged => Some(share("workspace", &self.project, true)),
            StorageMode::PersistentDisk => None,
        };
        let extra = self.extra_shares.iter().map(|extra| Share {
            is_extra: true,
            ..share(&extra.tag, &extra.host_path, true)
        });
        workspace
            .into_iter()
            .chain([
                share("cache", &self.cache_dir, false),
                share("tools", &self.tools_dir, true),
            ])
            .chain(extra)
            .collect()
    }

    /// The files that the VM boots from.
    fn artifacts(&self) -> RuntimeArtifacts {
        let mut artifacts = RuntimeArtifacts::from_runtime_dir(&self.runtime_dir);
        if let Some(rootfs) = &self.rootfs_path {
            artifacts.rootfs.clone_from(rootfs);
        }
        artifacts
    }

    /// Fail if a file that the VM needs is missing or cannot be used.
    fn require_files(&self) -> Result<(), LaunchError> {
        for (name, path) in [
            ("root filesystem", &self.rootfs_path),
            ("data disk", &self.data_disk_path),
        ] {
            if let Some(path) = path {
                require_readable_file(path).map_err(|problem| {
                    LaunchError::InvalidRequest(format!("{name} {}: {problem}", path.display()))
                })?;
            }
        }
        self.artifacts().require()
    }

    fn log_dir(&self) -> PathBuf {
        self.run_dir.join("logs")
    }

    /// Check everything that does not depend on the backend. What passes here
    /// is accepted by the guest agent.
    fn validate(&self) -> Result<(), LaunchError> {
        self.find_problem()
            .map_or(Ok(()), |problem| Err(LaunchError::InvalidRequest(problem)))
    }

    fn find_problem(&self) -> Option<String> {
        if self.cpus == 0 {
            return Some("the CPU count must be positive".to_string());
        }
        if self.memory_mib == 0 {
            return Some("the memory size must be positive".to_string());
        }
        if !self.guest_workspace.starts_with('/') || self.guest_workspace.contains('\0') {
            return Some(format!(
                "the guest workspace must be an absolute path, got {:?}",
                self.guest_workspace
            ));
        }
        let extra_dirs = self.extra_shares.iter().map(|share| &share.host_path);
        let bridge_socks = self.extra_bridges.iter().map(|b| &b.host_unix_sock);
        let paths = [
            &self.project,
            &self.runtime_dir,
            &self.cache_dir,
            &self.tools_dir,
            &self.run_dir,
        ];
        if let Some(path) = paths
            .into_iter()
            .chain(&self.rootfs_path)
            .chain(&self.data_disk_path)
            .chain(extra_dirs)
            .chain(&self.egress_bridge_sock)
            .chain(bridge_socks)
            .find(|path| !is_usable_path(path))
        {
            return Some(format!("{path:?} is not an absolute UTF-8 path"));
        }
        self.find_storage_problem()
            .or_else(|| self.find_network_problem())
    }

    fn find_storage_problem(&self) -> Option<String> {
        if self.storage_mode.uses_disk() && self.data_disk_path.is_none() {
            return Some(format!(
                "storage mode {} requires a data disk",
                self.storage_mode.as_str()
            ));
        }
        if let Some(rootfs) = &self.rootfs_path {
            // Files there are replaced and removed along with the VM.
            if rootfs.starts_with(&self.run_dir) {
                return Some(format!(
                    "root filesystem {} is in the VM's run directory",
                    rootfs.display()
                ));
            }
        }
        let mut tags = Vec::new();
        for ExtraShare { tag, .. } in &self.extra_shares {
            if let Err(problem) = ExtraShare::check_tag(tag) {
                return Some(problem);
            }
            if tags.contains(&tag) {
                return Some(format!("share tag {tag:?} is used twice"));
            }
            tags.push(tag);
        }
        None
    }

    fn find_network_problem(&self) -> Option<String> {
        match (self.network, self.egress_port) {
            (NetworkMode::Off, Some(_)) => {
                return Some("network \"off\" does not allow an egress proxy".to_string());
            }
            (NetworkMode::Proxy, None) => {
                return Some("network \"proxy\" requires an egress port".to_string());
            }
            _ => {}
        }
        if self.extra_bridges.len() > MAX_EXTRA_BRIDGES {
            return Some(format!("more than {MAX_EXTRA_BRIDGES} extra bridges"));
        }

        let mut host_ports = Vec::from_iter(self.egress_port);
        let mut guest_ports = Vec::from_iter(self.egress_port.map(|_| PROXY_GUEST_PORT));
        for bridge in &self.extra_bridges {
            if u32::from(bridge.guest_port) < MIN_BRIDGE_PORT {
                return Some(format!(
                    "bridge guest port {} is below {MIN_BRIDGE_PORT}",
                    bridge.guest_port
                ));
            }
            if guest_ports.contains(&bridge.guest_port) {
                return Some(format!(
                    "bridge guest port {} is already in use",
                    bridge.guest_port
                ));
            }
            guest_ports.push(bridge.guest_port);
            if host_ports.contains(&bridge.host_vsock_port) {
                return Some(format!(
                    "host vsock port {} is used twice",
                    bridge.host_vsock_port
                ));
            }
            host_ports.push(bridge.host_vsock_port);
        }
        host_ports
            .into_iter()
            .find(|port| !(MIN_BRIDGE_PORT..u32::MAX).contains(port))
            .map(|port| format!("invalid host vsock port {port}"))
    }

    /// `prefix` followed by the settings the guest agent reads.
    fn kernel_cmdline(&self, prefix: &str) -> Result<String, LaunchError> {
        let mut cmdline = format!(
            "{prefix} fend.epoch={} fend.cwd={} fend.auth=1 fend.storage={}",
            self.epoch,
            base64_encode(self.guest_workspace.as_bytes()),
            self.storage_mode.as_str()
        );
        if let Some(port) = self.egress_port {
            cmdline.push_str(&format!(" fend.egress_port={port}"));
        }
        if !self.extra_bridges.is_empty() {
            let bridges: Vec<String> = self
                .extra_bridges
                .iter()
                .map(|bridge| format!("{}:{}", bridge.guest_port, bridge.host_vsock_port))
                .collect();
            cmdline.push_str(&format!(" fend.bridges={}", bridges.join(",")));
        }
        if !self.extra_shares.is_empty() {
            let tags: Vec<_> = self.extra_shares.iter().map(|share| &share.tag).collect();
            let json = serde_json::json!(tags).to_string();
            cmdline.push_str(&format!(
                " fend.ro_shares={}",
                base64_encode(json.as_bytes())
            ));
        }
        if cmdline.len() > MAX_KERNEL_CMDLINE {
            return Err(LaunchError::InvalidRequest(
                "the guest workspace path is too long, or there are too many extra shares"
                    .to_string(),
            ));
        }
        Ok(cmdline)
    }
}

/// The problem with using `path` as a disk image, if there is one.
fn require_readable_file(path: &Path) -> Result<(), String> {
    // Opening something else, such as a FIFO, could block.
    match path.metadata() {
        Ok(metadata) if !metadata.is_file() => return Err("not a regular file".to_string()),
        Ok(_) => {}
        Err(error) => return Err(error.to_string()),
    }
    File::open(path)
        .map(drop)
        .map_err(|error| error.to_string())
}

fn is_usable_path(path: &Path) -> bool {
    path.is_absolute() && path.to_str().is_some_and(|path| !path.contains('\0'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    /// A valid request without network access.
    pub(super) fn sample_request(root: &Path) -> LaunchRequest {
        LaunchRequest {
            project: root.join("project with spaces"),
            runtime_dir: root.join("runtime"),
            cache_dir: root.join("cache"),
            tools_dir: root.join("tools"),
            run_dir: root.join("run"),
            guest_workspace: "/workspace".to_string(),
            cpus: 4,
            memory_mib: 4096,
            storage_mode: StorageMode::DirectRw,
            rootfs_path: None,
            data_disk_path: None,
            extra_shares: Vec::new(),
            network: NetworkMode::Off,
            egress_port: None,
            egress_bridge_sock: None,
            extra_bridges: Vec::new(),
            cid: Some(42),
            epoch: 12345,
        }
    }

    pub(super) fn extra_share(tag: &str, path: &str) -> ExtraShare {
        ExtraShare {
            tag: tag.to_string(),
            host_path: path.into(),
        }
    }

    pub(super) fn bridge(guest_port: u16, host_vsock_port: u32) -> ExtraBridgeSpec {
        ExtraBridgeSpec {
            guest_port,
            host_vsock_port,
            host_unix_sock: format!("/run/{host_vsock_port}.sock").into(),
        }
    }

    fn problem(change: impl FnOnce(&mut LaunchRequest)) -> String {
        let mut request = sample_request(Path::new("/fend"));
        change(&mut request);
        request.find_problem().unwrap_or_default()
    }

    #[test]
    fn requests_the_guest_would_refuse_are_rejected() {
        type Change = fn(&mut LaunchRequest);
        let cases: [(Change, &str); 24] = [
            (|r| r.cpus = 0, "CPU count"),
            (|r| r.memory_mib = 0, "memory size"),
            (|r| r.guest_workspace.clear(), "guest workspace"),
            (|r| r.guest_workspace = "work".into(), "guest workspace"),
            (|r| r.project = "relative".into(), "absolute UTF-8"),
            (
                |r| r.project = OsStr::from_bytes(b"/a\xff").into(),
                "absolute UTF-8",
            ),
            (
                |r| r.egress_bridge_sock = Some("x.sock".into()),
                "absolute UTF-8",
            ),
            (|r| r.rootfs_path = Some("x.img".into()), "absolute UTF-8"),
            (|r| r.data_disk_path = Some("x".into()), "absolute UTF-8"),
            (
                |r| r.rootfs_path = Some(r.run_dir.join("rootfs.img")),
                "in the VM's run directory",
            ),
            (
                |r| r.extra_shares = vec![extra_share("docs", "docs")],
                "absolute UTF-8",
            ),
            (
                |r| r.storage_mode = StorageMode::Staged,
                "staged requires a data disk",
            ),
            (
                |r| r.extra_shares = vec![extra_share("tools", "/docs")],
                "reserved",
            ),
            (
                |r| r.extra_shares = vec![extra_share("a", "/a"), extra_share("a", "/b")],
                "\"a\" is used twice",
            ),
            (|r| r.egress_port = Some(1028), "\"off\" does not allow"),
            (|r| r.network = NetworkMode::Proxy, "requires an egress"),
            (
                |r| {
                    r.network = NetworkMode::Proxy;
                    r.egress_port = Some(1023);
                },
                "invalid host vsock port 1023",
            ),
            (
                |r| r.extra_bridges = vec![bridge(5000, u32::MAX)],
                "invalid host vsock port",
            ),
            (|r| r.extra_bridges = vec![bridge(80, 2000)], "below 1024"),
            (
                |r| r.extra_bridges = vec![bridge(5000, 2000), bridge(5000, 2001)],
                "guest port 5000 is already in use",
            ),
            (
                |r| r.extra_bridges = vec![bridge(5000, 2000), bridge(5001, 2000)],
                "2000 is used twice",
            ),
            (
                |r| {
                    r.network = NetworkMode::Direct;
                    r.egress_port = Some(1028);
                    r.extra_bridges = vec![bridge(18080, 2000)];
                },
                "guest port 18080 is already in use",
            ),
            (
                |r| {
                    r.network = NetworkMode::Proxy;
                    r.egress_port = Some(1028);
                    r.extra_bridges = vec![bridge(5000, 1028)];
                },
                "1028 is used twice",
            ),
            (
                |r| {
                    r.extra_bridges = (0..17)
                        .map(|n| bridge(5000 + n, 2000 + u32::from(n)))
                        .collect()
                },
                "more than 16",
            ),
        ];
        for (change, expected) in cases {
            let problem = problem(change);
            assert!(problem.contains(expected), "{expected}: {problem:?}");
        }
    }

    #[test]
    fn valid_requests_pass() {
        assert_eq!(problem(|_| {}), "");
        assert_eq!(problem(|r| r.network = NetworkMode::Direct), "");
        // Without an egress proxy, its guest port is free.
        assert_eq!(problem(|r| r.extra_bridges = vec![bridge(18080, 2000)]), "");
        assert_eq!(
            problem(|r| {
                r.network = NetworkMode::Proxy;
                r.egress_port = Some(1028);
                r.extra_bridges = vec![bridge(5432, 2000), bridge(6379, 2001)];
            }),
            ""
        );
    }

    #[test]
    fn kernel_cmdline_carries_the_guest_settings() {
        let mut request = sample_request(Path::new("/fend"));
        request.guest_workspace = "/workspace/project a".to_string();
        assert_eq!(
            request.kernel_cmdline("quiet").unwrap(),
            "quiet fend.epoch=12345 fend.cwd=L3dvcmtzcGFjZS9wcm9qZWN0IGE= fend.auth=1 \
             fend.storage=direct-rw"
        );

        request.egress_port = Some(1028);
        request.extra_bridges = vec![bridge(5432, 2000), bridge(6379, 2001)];
        assert!(request
            .kernel_cmdline("quiet")
            .unwrap()
            .ends_with(" fend.egress_port=1028 fend.bridges=5432:2000,6379:2001"));

        request.guest_workspace = format!("/{}", "a".repeat(2000));
        assert!(request.kernel_cmdline("quiet").is_err());
    }

    #[test]
    fn kernel_cmdline_carries_the_storage_settings() {
        let mut request = sample_request(Path::new("/fend"));
        let common = "quiet fend.epoch=12345 fend.cwd=L3dvcmtzcGFjZQ== fend.auth=1";
        for (mode, expected) in [
            (StorageMode::DirectRw, "fend.storage=direct-rw"),
            (StorageMode::PersistentDisk, "fend.storage=persistent-disk"),
            (StorageMode::Staged, "fend.storage=staged"),
        ] {
            request.storage_mode = mode;
            assert_eq!(
                request.kernel_cmdline("quiet").unwrap(),
                format!("{common} {expected}")
            );
        }

        request.extra_shares = vec![extra_share("docs", "/d"), extra_share("a_B-1", "/a")];
        // The base64 form of ["docs","a_B-1"].
        assert_eq!(
            request.kernel_cmdline("quiet").unwrap(),
            format!("{common} fend.storage=staged fend.ro_shares=WyJkb2NzIiwiYV9CLTEiXQ==")
        );

        request.extra_shares = (0..60)
            .map(|n| extra_share(&format!("{n:032}"), "/d"))
            .collect();
        assert!(request.kernel_cmdline("quiet").is_err());
    }

    #[test]
    fn storage_modes_decide_how_the_workspace_is_shared() {
        for (mode, expected) in [
            (StorageMode::DirectRw, Some(false)),
            (StorageMode::Staged, Some(true)),
            (StorageMode::PersistentDisk, None),
        ] {
            let mut request = sample_request(Path::new("/fend"));
            request.storage_mode = mode;
            request.extra_shares = vec![extra_share("docs", "/docs")];
            let shares = request.shares();
            let readonly = |name: &str| {
                let share = shares.iter().find(|share| share.name == name);
                share.map(|share| share.readonly)
            };
            assert_eq!(readonly("workspace"), expected, "{mode:?}");
            assert_eq!(readonly("cache"), Some(false));
            assert_eq!(readonly("tools"), Some(true));
            assert_eq!(readonly("docs"), Some(true));
        }
    }

    #[test]
    fn disk_images_must_be_readable_files() {
        let mut request = sample_request(Path::new("/fend"));
        for (path, expected) in [
            ("/nonexistent/x.img", "No such file"),
            ("/", "not a regular file"),
            ("/dev/null", "not a regular file"),
        ] {
            request.rootfs_path = Some(path.into());
            let error = request.require_files().unwrap_err().to_string();
            assert!(error.contains("root filesystem"), "{error}");
            assert!(error.contains(expected), "{error}");
        }
        // With a usable replacement, only the kernel and the initrd are missing.
        request.rootfs_path = Some(std::env::current_exe().unwrap());
        assert_eq!(request.artifacts().rootfs, std::env::current_exe().unwrap());
        let error = request.require_files().unwrap_err();
        assert!(matches!(error, LaunchError::MissingRequirement(_)));
    }
}
