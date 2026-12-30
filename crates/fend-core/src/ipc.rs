//! Protocol between fend's clients and `fend-daemon`, version 3.
//!
//! A message is a big-endian `u32` length followed by that much JSON. A
//! connection carries one [`Request`]. What follows depends on the request:
//!
//! - [`Request::EnsureVm`] and [`Request::ForwardPort`]: one [`Response`]. The
//!   session or the port forward then lasts until the client disconnects.
//! - [`Request::Exec`] and [`Request::Pty`]: [`StreamEvent`]s, the last one
//!   being `Exit` or `Error`. Meanwhile the client may send
//!   [`PtyClientFrame`]s. Closing the connection, even if only for writing,
//!   ends the command.
//! - [`Request::StagedDiff`] and [`Request::StagedApply`]:
//!   [`Response::StagedChanges`], until one of them says that there is no more.
//! - Everything else: one [`Response`].
//!
//! `Response::Error` and `StreamEvent::Error` look the same on the wire, so a
//! request can be refused before it is known which of the two applies.

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::backend::ExtraBridgeSpec;
use crate::egress::{EgressAuditEvent, EgressStats};
use crate::policy::{EgressPolicy, NetworkMode};
use crate::storage::staged::StagedChange;
use crate::storage::{ExtraShare, StorageMode};
use crate::transport::GuestTransport;
use crate::wire::OutputStream;

pub const PROTOCOL_VERSION: u32 = 3;
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// The VM a client wants. All paths must be absolute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmConfig {
    pub project: PathBuf,
    pub runtime_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub tools_dir: PathBuf,
    pub guest_workspace: String,
    pub cpus: u16,
    pub memory_mib: u32,
    pub network: NetworkMode,
    /// Enforced by the built-in proxy, so only for [`NetworkMode::Proxy`].
    #[serde(default)]
    pub egress_policy: EgressPolicy,
    /// Unix socket of a proxy the user runs. It takes the place of the built-in
    /// proxy and its policy. Only used with [`NetworkMode::Proxy`].
    #[serde(default)]
    pub egress_proxy_sock: Option<PathBuf>,
    /// PEM file with CA certificates that the guest should trust.
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub extra_bridges: Vec<ExtraBridgeSpec>,
    #[serde(default)]
    pub storage_mode: StorageMode,
    /// Size of the data disk, for the storage modes that have one. 0 asks for
    /// [`DEFAULT_DISK_MIB`](crate::storage::DEFAULT_DISK_MIB).
    #[serde(default)]
    pub disk_mib: u64,
    /// Raw image of a root filesystem to use instead of the one in
    /// `runtime_dir`. It is never modified.
    #[serde(default)]
    pub rootfs_path: Option<PathBuf>,
    /// More directories for the guest to read.
    #[serde(default)]
    pub extra_shares: Vec<ExtraShare>,
    /// Get a VM of its own, which is destroyed at the end of the session. It uses
    /// an empty cache of its own instead of `cache_dir`.
    #[serde(default)]
    pub isolated: bool,
    /// Initial guest clock, in seconds since the Unix epoch.
    pub epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Request {
    /// Get the project's VM, booting it if necessary.
    EnsureVm {
        version: u32,
        config: VmConfig,
    },
    /// Run a command without a terminal.
    Exec {
        version: u32,
        vm_id: String,
        cmd: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        cwd: String,
        timeout_secs: Option<u64>,
        /// Whether the client sends the standard input, with
        /// [`PtyClientFrame::ExecStdin`]. Otherwise it is empty.
        #[serde(default)]
        stdin: bool,
    },
    /// Run a command on a terminal.
    Pty {
        version: u32,
        vm_id: String,
        cmd: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        cwd: String,
        rows: u16,
        cols: u16,
    },
    /// Make a guest port reachable on the host's loopback interface.
    ForwardPort {
        version: u32,
        vm_id: String,
        guest_port: u16,
        /// `None` lets the system pick a free port.
        host_port: Option<u16>,
    },
    /// Replace the egress policy of a running VM.
    SyncPolicy {
        version: u32,
        vm_id: String,
        policy: EgressPolicy,
    },
    /// Resource and network usage of one VM or of all.
    Stats {
        version: u32,
        vm_id: Option<String>,
    },
    /// Stop the VMs matching every given field; all VMs if there is none.
    Stop {
        version: u32,
        vm_id: Option<String>,
        project: Option<PathBuf>,
    },
    /// Like `Stop`, and with `wipe_cache` also empty their cache directories.
    Destroy {
        version: u32,
        vm_id: Option<String>,
        project: Option<PathBuf>,
        wipe_cache: bool,
    },
    /// What `StagedApply` would do.
    StagedDiff {
        version: u32,
        vm_id: Option<String>,
        project: Option<PathBuf>,
    },
    /// Make the changes in the project that a VM with [`StorageMode::Staged`] has
    /// kept to itself. Only one running VM may match every given field.
    StagedApply {
        version: u32,
        vm_id: Option<String>,
        project: Option<PathBuf>,
    },
    /// Move files out of the way that VMs with [`StorageMode::DirectRw`] have
    /// planted in the project, or in any if there is none given.
    CheckWorkspace {
        version: u32,
        project: Option<PathBuf>,
    },
    Status {
        version: u32,
    },
    /// Stop all VMs and the daemon.
    Shutdown {
        version: u32,
    },
}

impl Request {
    /// The protocol version the client speaks.
    pub fn version(&self) -> u32 {
        match self {
            Self::EnsureVm { version, .. }
            | Self::Exec { version, .. }
            | Self::Pty { version, .. }
            | Self::ForwardPort { version, .. }
            | Self::SyncPolicy { version, .. }
            | Self::Stats { version, .. }
            | Self::Stop { version, .. }
            | Self::Destroy { version, .. }
            | Self::StagedDiff { version, .. }
            | Self::StagedApply { version, .. }
            | Self::CheckWorkspace { version, .. }
            | Self::Status { version }
            | Self::Shutdown { version } => *version,
        }
    }
}

/// Sent by the client while a command runs. `Input` and `Resize` are for `Pty`,
/// `ExecStdin` and `ExecStdinEof` for `Exec` with `stdin`, and `Signal` is for
/// both. Frames that do not apply are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PtyClientFrame {
    Input {
        data_b64: String,
    },
    Resize {
        rows: u16,
        cols: u16,
    },
    Signal {
        signal: i32,
    },
    ExecStdin {
        data_b64: String,
    },
    /// Close the standard input. What follows is ignored.
    ExecStdinEof,
}

/// Sent by the daemon while a command runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StreamEvent {
    /// `Pty` has a single stream, `stdout`.
    Output {
        stream: OutputStream,
        data_b64: String,
    },
    Exit {
        code: i32,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Response {
    VmReady {
        vm_id: String,
        transport: GuestTransport,
        run_dir: PathBuf,
        /// False if the VM was already running.
        booted: bool,
        /// Secret that authenticates connections to the guest agent.
        auth_token: String,
        /// Whether the guest has a proxy to reach the network through.
        egress_active: bool,
        /// Host vsock port of that proxy.
        egress_port: Option<u32>,
        /// What the VM has, which may differ from the request where that left
        /// the choice to the daemon.
        #[serde(default)]
        cpus: u16,
        #[serde(default)]
        memory_mib: u32,
        /// 0 without a data disk.
        #[serde(default)]
        disk_mib: u64,
        #[serde(default)]
        storage_mode: StorageMode,
    },
    PortForwarded {
        host_port: u16,
        guest_port: u16,
    },
    PolicySynced,
    Stats {
        vms: Vec<VmStats>,
    },
    Stopped {
        count: usize,
    },
    Destroyed {
        count: usize,
    },
    StagedChanges {
        vm_id: String,
        project: PathBuf,
        changes: Vec<StagedChange>,
        /// Whether another message with changes follows.
        more: bool,
    },
    WorkspaceChecked {
        /// What was found since the last check, for the user to read.
        warnings: Vec<String>,
    },
    Status {
        vms: Vec<VmStatus>,
    },
    ShuttingDown,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    Booting,
    Running,
    /// Stopped by itself. The daemon cleans up after it before long.
    Exited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmStatus {
    pub vm_id: String,
    pub project: PathBuf,
    pub network: NetworkMode,
    pub isolated: bool,
    pub state: VmState,
    pub active_sessions: usize,
    pub uptime_secs: u64,
    /// Time since the last session ended; 0 while there is one.
    pub idle_secs: u64,
    pub cpus: u16,
    pub memory_mib: u32,
    /// 0 without a data disk.
    #[serde(default)]
    pub disk_mib: u64,
    #[serde(default)]
    pub storage_mode: StorageMode,
    pub run_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmStats {
    pub vm_id: String,
    pub project: PathBuf,
    pub network: NetworkMode,
    pub isolated: bool,
    pub state: VmState,
    pub active_sessions: usize,
    pub uptime_secs: u64,
    /// Time since the last session ended; 0 while there is one.
    pub idle_secs: u64,
    pub cpus: u16,
    pub memory_mib: u32,
    /// 0 without a data disk.
    #[serde(default)]
    pub disk_mib: u64,
    #[serde(default)]
    pub storage_mode: StorageMode,
    /// `None` without an egress proxy.
    pub egress_stats: Option<EgressStats>,
    /// Oldest first. Shortened if the message would get too large.
    pub recent_egress_events: Vec<EgressAuditEvent>,
}

pub fn write_message(writer: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    // Leave room for the length, so that everything goes out in one write.
    let mut bytes = vec![0u8; 4];
    serde_json::to_writer(&mut bytes, message)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let len = bytes.len() - 4;
    if len > MAX_MESSAGE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ipc message too large ({len} bytes)"),
        ));
    }
    bytes[..4].copy_from_slice(&(len as u32).to_be_bytes());
    writer.write_all(&bytes)?;
    writer.flush()
}

/// Read one message. An `InvalidData` error means that the peer sent something
/// else than a `T`; other errors come from the connection.
pub fn read_message<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<T> {
    let mut len = [0u8; 4];
    reader.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_MESSAGE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ipc message too large ({len} bytes)"),
        ));
    }
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Refuse to talk to a process running as another user. Both ends check this:
/// the daemon starts VMs and hands out guest auth tokens, and the client acts
/// on what the daemon tells it.
pub fn verify_peer(stream: &UnixStream) -> io::Result<()> {
    let peer = peer_uid(stream)?;
    // SAFETY: geteuid() cannot fail and touches no memory.
    let own = unsafe { libc::geteuid() };
    if peer == own {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("daemon socket peer runs as uid {peer}, expected {own}"),
        ))
    }
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: both out-pointers are valid for the sizes passed.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(credentials.uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both out-pointers are valid for the duration of the call.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } == 0 {
        Ok(uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Where the daemon listens: `$FEND_DAEMON_SOCKET`, or else `daemon.sock` in
/// the first of these directories whose variable is an absolute path:
///
/// 1. `$XDG_RUNTIME_DIR/fend`
/// 2. `$FEND_HOME/run`
/// 3. `$HOME/.fend/run`
/// 4. `/tmp/fend-<uid>`
///
/// A relative path would put the socket in the current directory, which is
/// usually the untrusted project.
pub fn default_socket_path() -> PathBuf {
    socket_path_from(|name| env::var_os(name))
}

/// Where the daemon keeps its pidfile and the VMs' run directories:
/// `$FEND_DAEMON_STATE_DIR`, or else the directory of [`default_socket_path`].
pub fn default_state_dir() -> PathBuf {
    state_dir_from(|name| env::var_os(name))
}

/// Where the daemon keeps what outlives it, such as the disks of projects:
/// `$FEND_HOME`, or else `$HOME/.fend`. Relative paths do not count.
pub fn default_home_dir() -> PathBuf {
    home_dir_from(|name| env::var_os(name))
}

fn home_dir_from(var: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    let absolute_dir = |name| {
        var(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    absolute_dir("FEND_HOME")
        .or_else(|| Some(absolute_dir("HOME")?.join(".fend")))
        .unwrap_or_else(|| default_run_base(var))
}

fn socket_path_from(var: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    match var("FEND_DAEMON_SOCKET") {
        Some(path) => path.into(),
        None => default_run_base(var).join("daemon.sock"),
    }
}

fn state_dir_from(var: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    match var("FEND_DAEMON_STATE_DIR") {
        Some(path) => path.into(),
        None => default_run_base(var),
    }
}

fn default_run_base(var: impl Fn(&str) -> Option<OsString>) -> PathBuf {
    let absolute_dir = |name| {
        var(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    if let Some(xdg) = absolute_dir("XDG_RUNTIME_DIR") {
        return xdg.join("fend");
    }
    if let Some(fend_home) = absolute_dir("FEND_HOME") {
        return fend_home.join("run");
    }
    if let Some(home) = absolute_dir("HOME") {
        return home.join(".fend").join("run");
    }
    // SAFETY: getuid() cannot fail and touches no memory.
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/tmp/fend-{uid}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::AuditDecision;
    use crate::storage::staged::ChangeKind;
    use serde_json::json;
    use std::fmt::Debug;

    fn round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(message: &T) {
        let mut bytes = Vec::new();
        write_message(&mut bytes, message).unwrap();
        let mut reader = bytes.as_slice();
        assert_eq!(&read_message::<T>(&mut reader).unwrap(), message);
        assert!(reader.is_empty());
    }

    fn config() -> VmConfig {
        VmConfig {
            project: "/home/u/proj".into(),
            runtime_dir: "/home/u/.fend/runtime".into(),
            cache_dir: "/home/u/.fend/cache".into(),
            tools_dir: "/home/u/.fend/tools".into(),
            guest_workspace: "/workspace".into(),
            cpus: 2,
            memory_mib: 2048,
            network: NetworkMode::Proxy,
            egress_policy: EgressPolicy::from_preset("npm").unwrap(),
            egress_proxy_sock: Some("/run/proxy.sock".into()),
            ca_cert_path: Some("/etc/ca.pem".into()),
            extra_bridges: vec![ExtraBridgeSpec {
                guest_port: 5432,
                host_vsock_port: 2000,
                host_unix_sock: "/run/pg.sock".into(),
            }],
            storage_mode: StorageMode::Staged,
            disk_mib: 1024,
            rootfs_path: Some("/images/root.img".into()),
            extra_shares: vec![ExtraShare {
                tag: "docs".into(),
                host_path: "/docs".into(),
            }],
            isolated: true,
            epoch: 12345,
        }
    }

    #[test]
    fn every_request_round_trips_and_has_a_stable_name() {
        let version = PROTOCOL_VERSION;
        let vm_id = "vm-1".to_string();
        let env = BTreeMap::from([("A".to_string(), "b".to_string())]);
        let requests = [
            (
                "ensure_vm",
                Request::EnsureVm {
                    version,
                    config: config(),
                },
            ),
            (
                "exec",
                Request::Exec {
                    version,
                    vm_id: vm_id.clone(),
                    cmd: "npm".into(),
                    args: vec!["test".into()],
                    env: env.clone(),
                    cwd: "/workspace".into(),
                    timeout_secs: Some(60),
                    stdin: true,
                },
            ),
            (
                "pty",
                Request::Pty {
                    version,
                    vm_id: vm_id.clone(),
                    cmd: "bash".into(),
                    args: vec![],
                    env,
                    cwd: "/workspace".into(),
                    rows: 24,
                    cols: 80,
                },
            ),
            (
                "forward_port",
                Request::ForwardPort {
                    version,
                    vm_id: vm_id.clone(),
                    guest_port: 3000,
                    host_port: None,
                },
            ),
            (
                "sync_policy",
                Request::SyncPolicy {
                    version,
                    vm_id: vm_id.clone(),
                    policy: EgressPolicy::from_preset("npm").unwrap(),
                },
            ),
            (
                "stats",
                Request::Stats {
                    version,
                    vm_id: Some(vm_id.clone()),
                },
            ),
            (
                "stop",
                Request::Stop {
                    version,
                    vm_id: None,
                    project: Some("/p".into()),
                },
            ),
            (
                "destroy",
                Request::Destroy {
                    version,
                    vm_id: Some(vm_id.clone()),
                    project: None,
                    wipe_cache: true,
                },
            ),
            (
                "staged_diff",
                Request::StagedDiff {
                    version,
                    vm_id: Some(vm_id),
                    project: None,
                },
            ),
            (
                "staged_apply",
                Request::StagedApply {
                    version,
                    vm_id: None,
                    project: Some("/p".into()),
                },
            ),
            (
                "check_workspace",
                Request::CheckWorkspace {
                    version,
                    project: Some("/p".into()),
                },
            ),
            ("status", Request::Status { version }),
            ("shutdown", Request::Shutdown { version }),
        ];
        for (kind, request) in requests {
            round_trip(&request);
            assert_eq!(request.version(), 3);
            let json = serde_json::to_value(&request).unwrap();
            assert_eq!(json["kind"], kind);
            assert_eq!(json["version"], 3);
        }
    }

    #[test]
    fn every_response_round_trips() {
        let stats = VmStats {
            vm_id: "vm-1".into(),
            project: "/p".into(),
            network: NetworkMode::Proxy,
            isolated: false,
            state: VmState::Running,
            active_sessions: 1,
            uptime_secs: 10,
            idle_secs: 0,
            cpus: 2,
            memory_mib: 2048,
            disk_mib: 1024,
            storage_mode: StorageMode::PersistentDisk,
            egress_stats: Some(EgressStats {
                denied: 1,
                ..EgressStats::default()
            }),
            recent_egress_events: vec![EgressAuditEvent {
                timestamp_ms: 1,
                method: "CONNECT".into(),
                host: "example.com".into(),
                port: 443,
                decision: AuditDecision::Deny,
                reason: "not in the allowlist".into(),
                bytes_in: 0,
                bytes_out: 0,
            }],
        };
        let status = VmStatus {
            vm_id: "vm-1".into(),
            project: "/p".into(),
            network: NetworkMode::Off,
            isolated: true,
            state: VmState::Booting,
            active_sessions: 1,
            uptime_secs: 10,
            idle_secs: 0,
            cpus: 2,
            memory_mib: 2048,
            disk_mib: 0,
            storage_mode: StorageMode::DirectRw,
            run_dir: "/run/vm-1".into(),
        };
        for response in [
            Response::VmReady {
                vm_id: "vm-1".into(),
                transport: GuestTransport::LinuxVsock { cid: 42 },
                run_dir: "/run/vm-1".into(),
                booted: true,
                auth_token: "ab".repeat(32),
                egress_active: true,
                egress_port: Some(1028),
                cpus: 2,
                memory_mib: 2048,
                disk_mib: 1024,
                storage_mode: StorageMode::Staged,
            },
            Response::PortForwarded {
                host_port: 4000,
                guest_port: 3000,
            },
            Response::PolicySynced,
            Response::Stats { vms: vec![stats] },
            Response::Stopped { count: 1 },
            Response::Destroyed { count: 2 },
            Response::StagedChanges {
                vm_id: "vm-1".into(),
                project: "/p".into(),
                changes: vec![
                    StagedChange {
                        path: "a".into(),
                        kind: ChangeKind::Added,
                        detail: None,
                    },
                    StagedChange {
                        path: ".git".into(),
                        kind: ChangeKind::Blocked,
                        detail: Some("no".into()),
                    },
                ],
                more: true,
            },
            Response::WorkspaceChecked {
                warnings: vec!["planted".into()],
            },
            Response::Status { vms: vec![status] },
            Response::ShuttingDown,
            Response::Error {
                message: "no".into(),
            },
        ] {
            round_trip(&response);
        }
    }

    #[test]
    fn stream_messages_have_a_stable_json_form() {
        for (frame, json) in [
            (
                PtyClientFrame::Input {
                    data_b64: "ZmVuZA==".into(),
                },
                json!({"kind": "input", "data_b64": "ZmVuZA=="}),
            ),
            (
                PtyClientFrame::Resize { rows: 24, cols: 80 },
                json!({"kind": "resize", "rows": 24, "cols": 80}),
            ),
            (
                PtyClientFrame::Signal { signal: 2 },
                json!({"kind": "signal", "signal": 2}),
            ),
            (
                PtyClientFrame::ExecStdin {
                    data_b64: "ZmVuZA==".into(),
                },
                json!({"kind": "exec_stdin", "data_b64": "ZmVuZA=="}),
            ),
            (
                PtyClientFrame::ExecStdinEof,
                json!({"kind": "exec_stdin_eof"}),
            ),
        ] {
            round_trip(&frame);
            assert_eq!(serde_json::to_value(frame).unwrap(), json);
        }
        for (event, json) in [
            (
                StreamEvent::Output {
                    stream: OutputStream::Stderr,
                    data_b64: "ZmVuZA==".into(),
                },
                json!({"kind": "output", "stream": "stderr", "data_b64": "ZmVuZA=="}),
            ),
            (
                StreamEvent::Exit { code: -1 },
                json!({"kind": "exit", "code": -1}),
            ),
        ] {
            round_trip(&event);
            assert_eq!(serde_json::to_value(event).unwrap(), json);
        }
    }

    #[test]
    fn refusals_can_be_read_as_a_response_or_as_a_stream_event() {
        let message = "too many connections".to_string();
        let mut bytes = Vec::new();
        let refusal = Response::Error {
            message: message.clone(),
        };
        write_message(&mut bytes, &refusal).unwrap();
        let event: StreamEvent = read_message(&mut bytes.as_slice()).unwrap();
        assert_eq!(event, StreamEvent::Error { message });
    }

    #[test]
    fn optional_configuration_may_be_left_out() {
        let config: VmConfig = serde_json::from_value(json!({
            "project": "/p", "runtime_dir": "/r", "cache_dir": "/c", "tools_dir": "/t",
            "guest_workspace": "/workspace", "cpus": 1, "memory_mib": 512,
            "network": "proxy", "epoch": 0,
        }))
        .unwrap();
        // Without a policy nothing is allowed.
        assert_eq!(config.egress_policy, EgressPolicy::default());
        assert_eq!(config.egress_proxy_sock, None);
        assert!(!config.isolated);
        assert_eq!(config.storage_mode, StorageMode::DirectRw);
        assert_eq!((config.disk_mib, config.rootfs_path), (0, None));
        assert!(config.extra_shares.is_empty());

        let exec: Request = serde_json::from_value(json!({
            "kind": "exec", "version": 3, "vm_id": "vm-1", "cmd": "true", "args": [],
            "env": {}, "cwd": "/", "timeout_secs": null,
        }))
        .unwrap();
        assert!(matches!(exec, Request::Exec { stdin: false, .. }));
    }

    #[test]
    fn oversized_messages_are_rejected_in_both_directions() {
        let mut written = Vec::new();
        let message = "a".repeat(MAX_MESSAGE_SIZE);
        let error = write_message(&mut written, &message).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(written.is_empty());

        let len = (MAX_MESSAGE_SIZE as u32 + 1).to_be_bytes();
        let error = read_message::<Request>(&mut len.as_slice()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn verify_peer_accepts_own_user() {
        let (stream, _other) = UnixStream::pair().unwrap();
        verify_peer(&stream).unwrap();
    }

    fn env_of<'a>(vars: &'a [(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn default_locations_are_never_relative() {
        let home = ("HOME", "/home/u");
        for (vars, expected) in [
            (
                &[("XDG_RUNTIME_DIR", "/run/user/1000"), home][..],
                "/run/user/1000/fend",
            ),
            (&[("XDG_RUNTIME_DIR", ""), home], "/home/u/.fend/run"),
            (&[("XDG_RUNTIME_DIR", "./run"), home], "/home/u/.fend/run"),
            (&[("FEND_HOME", "/fend"), home], "/fend/run"),
        ] {
            assert_eq!(state_dir_from(env_of(vars)), PathBuf::from(expected));
            assert_eq!(
                socket_path_from(env_of(vars)),
                PathBuf::from(expected).join("daemon.sock")
            );
        }
        let unusable = [("XDG_RUNTIME_DIR", ""), ("FEND_HOME", ""), ("HOME", "")];
        for vars in [&unusable[..], &[]] {
            assert!(state_dir_from(env_of(vars)).starts_with("/tmp"));
        }
    }

    #[test]
    fn the_home_directory_is_not_a_temporary_one() {
        let home = ("HOME", "/home/u");
        let xdg = ("XDG_RUNTIME_DIR", "/run/user/1000");
        for (vars, expected) in [
            (&[xdg, home][..], "/home/u/.fend"),
            (&[xdg, home, ("FEND_HOME", "/fend")], "/fend"),
            (&[home, ("FEND_HOME", "./fend")], "/home/u/.fend"),
            // There is no better place then.
            (&[xdg, ("HOME", "")], "/run/user/1000/fend"),
        ] {
            assert_eq!(home_dir_from(env_of(vars)), PathBuf::from(expected));
        }
    }

    #[test]
    fn locations_can_be_overridden() {
        let vars = [
            ("FEND_DAEMON_SOCKET", "/a/b.sock"),
            ("FEND_DAEMON_STATE_DIR", "/c"),
            ("HOME", "/home/u"),
        ];
        assert_eq!(socket_path_from(env_of(&vars)), PathBuf::from("/a/b.sock"));
        assert_eq!(state_dir_from(env_of(&vars)), PathBuf::from("/c"));
    }
}
