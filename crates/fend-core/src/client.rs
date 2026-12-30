//! Talks to `fend-daemon`.
//!
//! Every method of [`DaemonClient`] opens a connection of its own. Those that
//! start something that lasts return a handle; dropping it ends that.

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs::OpenOptions;
use std::io;
use std::net::Shutdown;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;

use crate::ipc::{
    self, PtyClientFrame, Request, Response, StreamEvent, VmConfig, VmStats, VmStatus,
    PROTOCOL_VERSION,
};
use crate::policy::EgressPolicy;
use crate::private_dir::ensure_private_dir;
use crate::storage::staged::StagedChange;
use crate::storage::StorageMode;
use crate::transport::GuestAccess;
use crate::wire::{self, CommandEvent};

const START_TIMEOUT: Duration = Duration::from_secs(5);
const START_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Pause before starting the daemon again after it exited, which it does while
/// a previous one is still shutting down.
const RESTART_DELAY: Duration = Duration::from_secs(1);

const DAEMON_LOG_NAME: &str = "daemon.log";

/// Input sent in one message.
const MAX_INPUT_CHUNK: usize = 64 * 1024;

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    /// Nothing listens on the daemon's socket.
    NotRunning(PathBuf),
    /// The daemon could not do what it was asked to.
    Daemon(String),
    UnexpectedResponse,
    /// The daemon runs an older version that ignored a part of the request.
    OutdatedDaemon {
        missing: &'static str,
    },
    /// The daemon hung up without an answer.
    Disconnected,
    DaemonBinaryMissing(PathBuf),
    DaemonStartTimeout {
        log_path: PathBuf,
    },
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::NotRunning(path) => {
                write!(f, "fend-daemon is not running on {}", path.display())
            }
            Self::Daemon(message) => write!(f, "daemon error: {message}"),
            Self::UnexpectedResponse => {
                write!(f, "fend-daemon sent an unexpected kind of response")
            }
            Self::OutdatedDaemon { missing } => write!(
                f,
                "the running fend-daemon is too old for {missing}; stop it, so that the \
                 installed version is started"
            ),
            Self::Disconnected => write!(f, "fend-daemon closed the connection"),
            Self::DaemonBinaryMissing(path) => {
                write!(f, "fend-daemon binary not found at {}", path.display())
            }
            Self::DaemonStartTimeout { log_path } => write!(
                f,
                "fend-daemon did not become reachable within {}s; see {}",
                START_TIMEOUT.as_secs(),
                log_path.display()
            ),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Self::Disconnected
        } else {
            Self::Io(error)
        }
    }
}

/// A command to run in a VM.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteCommand {
    pub cmd: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Working directory in the guest.
    pub cwd: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonClient {
    socket_path: PathBuf,
    state_dir: PathBuf,
}

impl DaemonClient {
    /// `state_dir` only matters for [`ensure_running`](Self::ensure_running).
    pub fn new(socket_path: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            state_dir: state_dir.into(),
        }
    }

    /// A client for the daemon at the default location, see
    /// [`ipc::default_socket_path`].
    pub fn from_env() -> Self {
        Self::new(ipc::default_socket_path(), ipc::default_state_dir())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Start the daemon in the background unless it is running already.
    ///
    /// The program is `$FEND_DAEMON_BINARY`, or else `fend-daemon` next to the
    /// current executable or in `$PATH`.
    pub fn ensure_running(&self) -> Result<(), ClientError> {
        match self.connect() {
            Err(ClientError::NotRunning(_)) => {}
            result => return result.map(drop),
        }
        let start = Instant::now();
        let mut child = self.spawn_daemon()?;
        let mut spawned = Instant::now();
        while start.elapsed() < START_TIMEOUT {
            thread::sleep(START_POLL_INTERVAL);
            match self.connect() {
                Err(ClientError::NotRunning(_)) => {}
                result => return result.map(drop),
            }
            let has_exited = !matches!(child.try_wait(), Ok(None));
            if has_exited && spawned.elapsed() >= RESTART_DELAY {
                child = self.spawn_daemon()?;
                spawned = Instant::now();
            }
        }
        Err(ClientError::DaemonStartTimeout {
            log_path: self.state_dir.join(DAEMON_LOG_NAME),
        })
    }

    fn spawn_daemon(&self) -> Result<Child, ClientError> {
        ensure_private_dir(&self.state_dir).map_err(|error| {
            let message = format!("state directory {}: {error}", self.state_dir.display());
            io::Error::new(error.kind(), message)
        })?;
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.state_dir.join(DAEMON_LOG_NAME))?;

        let binary = daemon_binary();
        let mut command = Command::new(&binary);
        command
            .arg("--socket")
            .arg(&self.socket_path)
            .arg("--state-dir")
            .arg(&self.state_dir)
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        // In a session of its own, Ctrl-C and the end of this terminal do not
        // affect the daemon.
        // SAFETY: setsid() is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn().map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                ClientError::DaemonBinaryMissing(binary)
            } else {
                ClientError::Io(error)
            }
        })
    }

    fn connect(&self) -> Result<UnixStream, ClientError> {
        let stream =
            UnixStream::connect(&self.socket_path).map_err(|error| match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    ClientError::NotRunning(self.socket_path.clone())
                }
                _ => ClientError::Io(error),
            })?;
        ipc::verify_peer(&stream)?;
        Ok(stream)
    }

    fn send(&self, request: &Request) -> Result<UnixStream, ClientError> {
        let mut stream = self.connect()?;
        match ipc::write_message(&mut stream, request) {
            // A daemon at its connection limit answers and hangs up without
            // reading the request. Its answer is still there to be read.
            Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error.into()),
            _ => Ok(stream),
        }
    }

    /// Send a request and return its response together with the connection.
    fn request(&self, request: &Request) -> Result<(Response, UnixStream), ClientError> {
        let stream = self.send(request)?;
        match read(&stream)? {
            Response::Error { message } => Err(ClientError::Daemon(message)),
            response => Ok((response, stream)),
        }
    }

    /// Get the project's VM, booting it if necessary. It counts as used while
    /// the returned session exists.
    pub fn ensure_vm(&self, config: VmConfig) -> Result<VmSession, ClientError> {
        let wanted_mode = config.storage_mode;
        let wants_files = config.rootfs_path.is_some() || !config.extra_shares.is_empty();
        let request = Request::EnsureVm {
            version: PROTOCOL_VERSION,
            config,
        };
        match self.request(&request)? {
            (
                Response::VmReady {
                    vm_id,
                    transport,
                    run_dir,
                    booted,
                    auth_token,
                    egress_active,
                    egress_port,
                    cpus,
                    memory_mib,
                    disk_mib,
                    storage_mode,
                },
                connection,
            ) => {
                // Must not go unnoticed: the VM can write to the project then.
                if storage_mode != wanted_mode {
                    let missing = "this storage mode";
                    return Err(ClientError::OutdatedDaemon { missing });
                }
                // Daemons that know of these also report the CPUs.
                if wants_files && cpus == 0 {
                    let missing = "extra shares and root filesystems";
                    return Err(ClientError::OutdatedDaemon { missing });
                }
                Ok(VmSession {
                    vm_id,
                    guest: GuestAccess {
                        transport,
                        auth_token,
                    },
                    run_dir,
                    booted,
                    egress_active,
                    egress_port,
                    cpus,
                    memory_mib,
                    disk_mib,
                    storage_mode,
                    _connection: connection,
                })
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Run a command without a terminal and without input. With a timeout, it
    /// is ended after that many seconds, which is reported as an error.
    pub fn exec(
        &self,
        vm_id: &str,
        command: RemoteCommand,
        timeout_secs: Option<u64>,
    ) -> Result<RunningCommand, ClientError> {
        self.start_exec(vm_id, command, timeout_secs, false)
    }

    /// Like [`exec`](Self::exec), but the command reads what is sent with
    /// [`CommandControl::stdin`] until [`CommandControl::close_stdin`].
    pub fn exec_with_stdin(
        &self,
        vm_id: &str,
        command: RemoteCommand,
        timeout_secs: Option<u64>,
    ) -> Result<RunningCommand, ClientError> {
        self.start_exec(vm_id, command, timeout_secs, true)
    }

    fn start_exec(
        &self,
        vm_id: &str,
        command: RemoteCommand,
        timeout_secs: Option<u64>,
        stdin: bool,
    ) -> Result<RunningCommand, ClientError> {
        let RemoteCommand {
            cmd,
            args,
            env,
            cwd,
        } = command;
        let stream = self.send(&Request::Exec {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.to_string(),
            cmd,
            args,
            env,
            cwd,
            timeout_secs,
            stdin,
        })?;
        RunningCommand::new(stream)
    }

    /// Run a command on a terminal of the given size.
    pub fn pty(
        &self,
        vm_id: &str,
        command: RemoteCommand,
        rows: u16,
        cols: u16,
    ) -> Result<RunningCommand, ClientError> {
        let RemoteCommand {
            cmd,
            args,
            env,
            cwd,
        } = command;
        let stream = self.send(&Request::Pty {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.to_string(),
            cmd,
            args,
            env,
            cwd,
            rows,
            cols,
        })?;
        RunningCommand::new(stream)
    }

    /// Make a guest port reachable on the host's loopback interface while the
    /// returned handle exists. Without `host_port`, a free one is used.
    pub fn forward_port(
        &self,
        vm_id: &str,
        guest_port: u16,
        host_port: Option<u16>,
    ) -> Result<PortForward, ClientError> {
        let request = Request::ForwardPort {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.to_string(),
            guest_port,
            host_port,
        };
        match self.request(&request)? {
            (
                Response::PortForwarded {
                    host_port,
                    guest_port,
                },
                connection,
            ) => Ok(PortForward {
                host_port,
                guest_port,
                _connection: connection,
            }),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Replace the egress policy of a running VM.
    pub fn sync_policy(&self, vm_id: &str, policy: EgressPolicy) -> Result<(), ClientError> {
        let request = Request::SyncPolicy {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.to_string(),
            policy,
        };
        match self.request(&request)?.0 {
            Response::PolicySynced => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Usage of one VM, or of all.
    pub fn stats(&self, vm_id: Option<&str>) -> Result<Vec<VmStats>, ClientError> {
        let request = Request::Stats {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.map(str::to_string),
        };
        match self.request(&request)?.0 {
            Response::Stats { vms } => Ok(vms),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Stop the VMs matching every given argument, or all VMs if there is
    /// none. Returns how many there were.
    pub fn stop(&self, vm_id: Option<&str>, project: Option<&Path>) -> Result<usize, ClientError> {
        let request = Request::Stop {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.map(str::to_string),
            project: project.map(Path::to_path_buf),
        };
        match self.request(&request)?.0 {
            Response::Stopped { count } => Ok(count),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Like [`stop`](Self::stop), and with `wipe_cache` also empty the cache
    /// directories of these VMs.
    pub fn destroy(
        &self,
        vm_id: Option<&str>,
        project: Option<&Path>,
        wipe_cache: bool,
    ) -> Result<usize, ClientError> {
        let request = Request::Destroy {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.map(str::to_string),
            project: project.map(Path::to_path_buf),
            wipe_cache,
        };
        match self.request(&request)?.0 {
            Response::Destroyed { count } => Ok(count),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// What [`staged_apply`](Self::staged_apply) would do.
    pub fn staged_diff(
        &self,
        vm_id: Option<&str>,
        project: Option<&Path>,
    ) -> Result<StagedChanges, ClientError> {
        self.staged_changes(&Request::StagedDiff {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.map(str::to_string),
            project: project.map(Path::to_path_buf),
        })
    }

    /// Make the changes in the project that its VM with [`StorageMode::Staged`] has
    /// kept to itself, except for those that are
    /// [blocked](crate::storage::staged::ChangeKind::Blocked). Exactly one running
    /// VM with that mode must match every given argument.
    pub fn staged_apply(
        &self,
        vm_id: Option<&str>,
        project: Option<&Path>,
    ) -> Result<StagedChanges, ClientError> {
        self.staged_changes(&Request::StagedApply {
            version: PROTOCOL_VERSION,
            vm_id: vm_id.map(str::to_string),
            project: project.map(Path::to_path_buf),
        })
    }

    fn staged_changes(&self, request: &Request) -> Result<StagedChanges, ClientError> {
        let (mut response, stream) = self.request(request)?;
        let mut all = Vec::new();
        loop {
            match response {
                Response::StagedChanges {
                    vm_id,
                    project,
                    changes,
                    more,
                } => {
                    all.extend(changes);
                    if !more {
                        return Ok(StagedChanges {
                            vm_id,
                            project,
                            changes: all,
                        });
                    }
                }
                Response::Error { message } => return Err(ClientError::Daemon(message)),
                _ => return Err(ClientError::UnexpectedResponse),
            }
            response = read(&stream)?;
        }
    }

    /// Move files out of the way that VMs with [`StorageMode::DirectRw`] have
    /// planted in the project, or in any if there is none given. Returns warnings
    /// for the user to read, about these and what was found since the last call.
    ///
    /// To be called after [`stop`](Self::stop), [`destroy`](Self::destroy), and
    /// commands that were run without the daemon. The output of
    /// [`exec`](Self::exec) and [`pty`](Self::pty) already ends with the warnings,
    /// which are not repeated here.
    pub fn check_workspace(&self, project: Option<&Path>) -> Result<Vec<String>, ClientError> {
        let request = Request::CheckWorkspace {
            version: PROTOCOL_VERSION,
            project: project.map(Path::to_path_buf),
        };
        match self.request(&request)?.0 {
            Response::WorkspaceChecked { warnings } => Ok(warnings),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    pub fn status(&self) -> Result<Vec<VmStatus>, ClientError> {
        let version = PROTOCOL_VERSION;
        match self.request(&Request::Status { version })?.0 {
            Response::Status { vms } => Ok(vms),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Have the daemon stop all VMs and exit. Returns before it has done so.
    pub fn shutdown(&self) -> Result<(), ClientError> {
        let version = PROTOCOL_VERSION;
        match self.request(&Request::Shutdown { version })?.0 {
            Response::ShuttingDown => Ok(()),
            _ => Err(ClientError::UnexpectedResponse),
        }
    }
}

fn read<T: DeserializeOwned>(mut stream: &UnixStream) -> Result<T, ClientError> {
    Ok(ipc::read_message(&mut stream)?)
}

fn daemon_binary() -> PathBuf {
    if let Some(path) = env::var_os("FEND_DAEMON_BINARY") {
        return path.into();
    }
    env::current_exe()
        .ok()
        .map(|current| current.with_file_name("fend-daemon"))
        .filter(|sibling| sibling.is_file())
        // `Command` looks this up in $PATH.
        .unwrap_or_else(|| "fend-daemon".into())
}

/// A VM that is in use.
#[derive(Debug)]
pub struct VmSession {
    pub vm_id: String,
    pub guest: GuestAccess,
    pub run_dir: PathBuf,
    /// False if the VM was already running.
    pub booted: bool,
    /// Whether the guest has a proxy to reach the network through.
    pub egress_active: bool,
    /// Host vsock port of that proxy.
    pub egress_port: Option<u32>,
    /// What the VM has. 0 if the daemon is too old to tell.
    pub cpus: u16,
    pub memory_mib: u32,
    /// 0 without a data disk.
    pub disk_mib: u64,
    pub storage_mode: StorageMode,
    _connection: UnixStream,
}

/// How the project of a VM differs from what the VM has staged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedChanges {
    pub vm_id: String,
    pub project: PathBuf,
    pub changes: Vec<StagedChange>,
}

/// A guest port that is reachable on `127.0.0.1:host_port`.
#[derive(Debug)]
pub struct PortForward {
    pub host_port: u16,
    pub guest_port: u16,
    _connection: UnixStream,
}

/// A command in a VM. Dropping this ends the command.
#[derive(Debug)]
pub struct RunningCommand {
    stream: UnixStream,
    control: CommandControl,
}

impl RunningCommand {
    fn new(stream: UnixStream) -> Result<Self, ClientError> {
        let writer = Arc::new(Mutex::new(stream.try_clone()?));
        Ok(Self {
            stream,
            control: CommandControl { writer },
        })
    }

    /// Wait for output or the exit of the command. After the exit or an error,
    /// there is nothing more to wait for.
    pub fn next_event(&mut self) -> Result<CommandEvent, ClientError> {
        match read(&self.stream)? {
            StreamEvent::Output { stream, data_b64 } => {
                let data = wire::base64_decode(&data_b64).ok_or(ClientError::UnexpectedResponse)?;
                Ok(CommandEvent::Output { stream, data })
            }
            StreamEvent::Exit { code } => Ok(CommandEvent::Exit { code }),
            StreamEvent::Error { message } => Err(ClientError::Daemon(message)),
        }
    }

    /// A handle to control the command with, also from other threads.
    pub fn control(&self) -> CommandControl {
        self.control.clone()
    }
}

impl Drop for RunningCommand {
    fn drop(&mut self) {
        // Closing is not enough, as there may be copies of `control`.
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Controls a [`RunningCommand`]. What does not apply to how it was started has
/// no effect.
#[derive(Debug, Clone)]
pub struct CommandControl {
    writer: Arc<Mutex<UnixStream>>,
}

impl CommandControl {
    /// Type `data` on the command's terminal.
    pub fn input(&self, data: &[u8]) -> io::Result<()> {
        data.chunks(MAX_INPUT_CHUNK).try_for_each(|chunk| {
            self.send(&PtyClientFrame::Input {
                data_b64: wire::base64_encode(chunk),
            })
        })
    }

    /// Send `data` to the standard input of a command started with
    /// [`DaemonClient::exec_with_stdin`]. Blocks while the command does not read,
    /// and signals have to wait until then.
    pub fn stdin(&self, data: &[u8]) -> io::Result<()> {
        data.chunks(MAX_INPUT_CHUNK).try_for_each(|chunk| {
            self.send(&PtyClientFrame::ExecStdin {
                data_b64: wire::base64_encode(chunk),
            })
        })
    }

    /// End that standard input.
    pub fn close_stdin(&self) -> io::Result<()> {
        self.send(&PtyClientFrame::ExecStdinEof)
    }

    pub fn resize(&self, rows: u16, cols: u16) -> io::Result<()> {
        self.send(&PtyClientFrame::Resize { rows, cols })
    }

    /// Send a signal, by its Linux number, to the command's process group.
    pub fn signal(&self, signal: i32) -> io::Result<()> {
        self.send(&PtyClientFrame::Signal { signal })
    }

    fn send(&self, frame: &PtyClientFrame) -> io::Result<()> {
        let mut writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        ipc::write_message(&mut *writer, frame)
    }
}
