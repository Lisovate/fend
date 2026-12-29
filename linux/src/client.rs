//! Host CLI → daemon client. Connects to the Unix socket, auto-spawning
//! the daemon if it isn't already running.

use std::env;
use std::fmt;
use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::ipc::{self, Request, Response, VmConfig, VmStatus};
use crate::private_dir::ensure_private_dir;

const AUTO_SPAWN_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Daemon(String),
    UnexpectedResponse,
    DaemonStartTimeout,
    DaemonBinaryMissing(PathBuf),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Daemon(message) => write!(f, "daemon error: {message}"),
            Self::UnexpectedResponse => {
                write!(f, "fend-daemon sent an unexpected kind of response")
            }
            Self::DaemonStartTimeout => write!(
                f,
                "fend-daemon did not become reachable within {}s",
                AUTO_SPAWN_TIMEOUT.as_secs()
            ),
            Self::DaemonBinaryMissing(path) => {
                write!(f, "fend-daemon binary not found at {}", path.display())
            }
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
        Self::Io(error)
    }
}

/// A session connection held open for the lifetime of a CLI command. When
/// dropped, the daemon detects the close and decrements its active-session
/// counter for the project.
pub struct Session {
    pub cid: u32,
    pub run_dir: PathBuf,
    pub booted: bool,
    pub auth_token: String,
    _keepalive: UnixStream,
}

/// Open an EnsureVm session. The returned [`Session`] holds the daemon
/// connection until dropped; the daemon treats the open socket as an active
/// session and will not reap the VM while it is held.
pub fn ensure_vm(socket_path: &Path, config: VmConfig) -> Result<Session, ClientError> {
    let mut stream = connect_or_spawn(socket_path)?;
    let request = Request::EnsureVm {
        version: ipc::PROTOCOL_VERSION,
        config,
    };
    match round_trip(&mut stream, &request)? {
        Response::VmReady {
            cid,
            run_dir,
            booted,
            auth_token,
        } => Ok(Session {
            cid,
            run_dir,
            booted,
            auth_token,
            _keepalive: stream,
        }),
        _ => Err(ClientError::UnexpectedResponse),
    }
}

pub fn stop(socket_path: &Path, project: Option<PathBuf>) -> Result<usize, ClientError> {
    match round_trip(&mut connect(socket_path)?, &Request::Stop { project })? {
        Response::Stopped { count } => Ok(count),
        _ => Err(ClientError::UnexpectedResponse),
    }
}

pub fn status(socket_path: &Path) -> Result<Vec<VmStatus>, ClientError> {
    match round_trip(&mut connect(socket_path)?, &Request::Status)? {
        Response::Status { vms } => Ok(vms),
        _ => Err(ClientError::UnexpectedResponse),
    }
}

fn round_trip(stream: &mut UnixStream, request: &Request) -> Result<Response, ClientError> {
    match ipc::write_message(stream, request) {
        // A daemon at its connection limit replies and hangs up without
        // reading the request; its reply is still there to be read.
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => return Err(error.into()),
        _ => {}
    }
    match ipc::read_message(stream)? {
        Response::Error { message } => Err(ClientError::Daemon(message)),
        response => Ok(response),
    }
}

fn connect(socket_path: &Path) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(socket_path)?;
    ipc::verify_peer(&stream)?;
    Ok(stream)
}

/// Connect to the daemon, spawning it in the background if no listener is
/// running on the socket.
fn connect_or_spawn(socket_path: &Path) -> Result<UnixStream, ClientError> {
    match connect(socket_path) {
        Ok(stream) => return Ok(stream),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            // Fall through to spawn.
        }
        Err(error) => return Err(ClientError::Io(error)),
    }

    auto_spawn()?;
    wait_for_daemon(socket_path)
}

fn auto_spawn() -> Result<(), ClientError> {
    let state_dir = ipc::default_state_dir();
    ensure_private_dir(&state_dir).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("state directory {}: {error}", state_dir.display()),
        )
    })?;
    let stdout = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(state_dir.join("daemon.log"))?;
    let stderr = stdout.try_clone()?;

    let binary = locate_daemon_binary();
    let mut command = Command::new(&binary);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    // Detach the daemon from the CLI's process group so SIGINT (Ctrl-C) on
    // the CLI does not also kill the daemon.
    // SAFETY: setsid() is async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    // Deliberately never waited on: the daemon outlives this process.
    command.spawn().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            ClientError::DaemonBinaryMissing(binary)
        } else {
            ClientError::Io(error)
        }
    })?;
    Ok(())
}

fn wait_for_daemon(socket_path: &Path) -> Result<UnixStream, ClientError> {
    let start = Instant::now();
    while start.elapsed() < AUTO_SPAWN_TIMEOUT {
        match connect(socket_path) {
            Ok(stream) => return Ok(stream),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(ClientError::Io(error));
            }
            Err(_) => std::thread::sleep(POLL_INTERVAL),
        }
    }
    Err(ClientError::DaemonStartTimeout)
}

fn locate_daemon_binary() -> PathBuf {
    if let Some(path) = env::var_os("FEND_DAEMON_BINARY") {
        return PathBuf::from(path);
    }
    env::current_exe()
        .ok()
        .and_then(|current| Some(current.parent()?.join("fend-daemon")))
        .filter(|candidate| candidate.exists())
        // Left to a PATH lookup by Command::new.
        .unwrap_or_else(|| PathBuf::from("fend-daemon"))
}
