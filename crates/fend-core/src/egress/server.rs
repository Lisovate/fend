//! Accepting connections, and the Unix socket server.

use std::fs::{self, Permissions};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::audit::AuditDecision;
use super::relay::Socket;
use super::service::EgressService;
use super::tracker::{Tracker, MAX_CONNECTIONS};

/// How long stopping waits for connections to wind down.
const STOP_GRACE: Duration = Duration::from_secs(2);

/// Pause after a failed accept, e.g. when out of file descriptors.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// A non-blocking listening socket.
pub(super) trait Listener: AsFd + Send + 'static {
    /// Accept a connection and check who is on the other end.
    fn accept(&self) -> io::Result<Accepted>;
}

pub(super) enum Accepted {
    Trusted(Socket),
    /// The peer is not who this listener is for.
    Untrusted(String),
}

/// A running accept loop. Stops when dropped.
pub(super) struct Server {
    tracker: Arc<Tracker>,
    /// Closing this end wakes the accept loop up and ends it.
    alive: Option<UnixStream>,
    accept_loop: Option<JoinHandle<()>>,
}

impl Server {
    pub(super) fn start(listener: impl Listener, service: EgressService) -> io::Result<Self> {
        let tracker = Arc::new(Tracker::default());
        let (alive, stopped) = UnixStream::pair()?;
        let accept_loop = thread::Builder::new()
            .name("egress-accept".to_string())
            .spawn({
                let tracker = tracker.clone();
                move || run(&listener, &stopped, &service, &tracker)
            })?;
        Ok(Self {
            tracker,
            alive: Some(alive),
            accept_loop: Some(accept_loop),
        })
    }

    pub(super) fn stop(&mut self) {
        self.alive = None;
        if let Some(accept_loop) = self.accept_loop.take() {
            let _ = accept_loop.join();
            self.tracker.stop(STOP_GRACE);
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(
    listener: &impl Listener,
    stopped: &UnixStream,
    service: &EgressService,
    tracker: &Arc<Tracker>,
) {
    let poll_fd = |fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let mut fds = [
            poll_fd(listener.as_fd().as_raw_fd()),
            poll_fd(stopped.as_raw_fd()),
        ];
        // SAFETY: `fds` is valid for its length, and both descriptors are open.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if ready >= 0 && fds[1].revents != 0 {
            return;
        }
        match listener.accept() {
            Ok(Accepted::Trusted(client)) => dispatch(client, service, tracker),
            Ok(Accepted::Untrusted(reason)) => service.refuse(AuditDecision::Deny, reason),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) => {}
            Err(_) => thread::sleep(ACCEPT_RETRY_DELAY),
        }
    }
}

fn dispatch(client: Socket, service: &EgressService, tracker: &Arc<Tracker>) {
    let Some(slot) = tracker.admit() else {
        let reason = format!("too many connections (limit {MAX_CONNECTIONS})");
        return service.refuse(AuditDecision::Error, reason);
    };
    let spawned = thread::Builder::new()
        .name("egress-connection".to_string())
        .spawn({
            let service = service.clone();
            move || service.serve(client, &slot)
        });
    if let Err(error) = spawned {
        let reason = format!("cannot start a thread: {error}");
        service.refuse(AuditDecision::Error, reason);
    }
}

/// A socket file, which is removed when this is dropped.
struct SocketFile {
    path: PathBuf,
    /// Identifies the file, to not remove one that replaced it.
    file_id: (u64, u64),
}

impl SocketFile {
    fn remove(&self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| file_id(&m) == self.file_id) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        self.remove();
    }
}

/// The socket of an [`EgressUnixServer`] that does not serve yet.
///
/// The socket has to exist when a VM starts, but the VM's token is only known
/// afterwards. Connections made in between wait until [`serve`](Self::serve).
/// Dropping this removes the socket.
pub struct EgressUnixListener {
    listener: UnixListener,
    socket: SocketFile,
}

impl EgressUnixListener {
    /// Listen on `path`. A socket that a dead process left there is replaced,
    /// anything else is an error.
    pub fn bind(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        remove_stale_socket(&path)?;
        let listener = UnixListener::bind(&path)?;
        let file_id = file_id(&fs::symlink_metadata(&path)?);
        let socket = SocketFile { path, file_id };
        // Whoever connects before this takes effect fails the peer check.
        fs::set_permissions(&socket.path, Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, socket })
    }

    pub fn path(&self) -> &Path {
        &self.socket.path
    }

    pub fn serve(self, service: EgressService) -> io::Result<EgressUnixServer> {
        Ok(EgressUnixServer {
            server: Server::start(self.listener, service)?,
            socket: self.socket,
        })
    }
}

/// Serves egress on a Unix socket that only the current user can connect to.
pub struct EgressUnixServer {
    server: Server,
    socket: SocketFile,
}

impl EgressUnixServer {
    /// Listen on `path` like [`EgressUnixListener::bind`], and serve at once.
    pub fn bind(path: impl Into<PathBuf>, service: EgressService) -> io::Result<Self> {
        EgressUnixListener::bind(path)?.serve(service)
    }

    pub fn path(&self) -> &Path {
        &self.socket.path
    }

    /// Stop listening, close all connections and remove the socket. Dropping
    /// the server does the same.
    pub fn stop(&mut self) {
        self.server.stop();
        self.socket.remove();
    }
}

fn file_id(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

fn remove_stale_socket(path: &Path) -> io::Result<()> {
    let is_socket = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata.file_type().is_socket(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let is_stale = is_socket
        && UnixStream::connect(path)
            .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused);
    if is_stale {
        fs::remove_file(path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("{} is in use", path.display()),
        ))
    }
}

impl Listener for UnixListener {
    fn accept(&self) -> io::Result<Accepted> {
        let (stream, _) = UnixListener::accept(self)?;
        // Some systems pass the listener's mode on to accepted sockets.
        stream.set_nonblocking(false)?;
        let peer = peer_uid(&stream)?;
        // SAFETY: geteuid() cannot fail and touches no memory.
        let own = unsafe { libc::geteuid() };
        Ok(if peer == own {
            Accepted::Trusted(stream)
        } else {
            Accepted::Untrusted(format!("peer runs as uid {peer}, expected {own}"))
        })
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
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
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
