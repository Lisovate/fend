//! `fend-daemon`: owns a [`VmPool`] and serves it on a Unix socket, using the
//! protocol in [`crate::ipc`]. Only processes of the same user are served.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::egress::MAX_EVENTS;
use crate::ipc::{self, PtyClientFrame, Request, Response, StreamEvent, VmConfig};
use crate::policy::CeilingSource;
use crate::pool::{
    NativeLauncher, VmLauncher, VmPool, DEFAULT_GUEST_TIMEOUT, DEFAULT_IDLE_TTL, VMS_DIR,
};
use crate::port_forward::{wait_readable, PortListener};
use crate::private_dir::{ensure_private_dir, remove_guest_dir};
use crate::session::GuestCommand;
use crate::signals::{self, SignalCapture};
use crate::transport::GuestStream;
use crate::wire::{self, CommandEvent, OutputStream, COMMAND_ID};

pub const DEFAULT_REAP_INTERVAL: Duration = Duration::from_secs(60);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Connections served at a time. Sessions, commands and port forwards keep
/// theirs open.
pub const MAX_CONNECTIONS: usize = 64;

const PIDFILE_NAME: &str = "daemon.pid";
const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];
const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Pause after a failed accept, e.g. when out of file descriptors.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// How long clients may take to receive their last message at shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// Output sent in one message. Encoded, it stays well below
/// [`ipc::MAX_MESSAGE_SIZE`], whatever the guest sends.
const MAX_OUTPUT_CHUNK: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Must be absolute. Its directory is made private to the user.
    pub socket_path: PathBuf,
    /// Must be absolute. Holds the pidfile and the VMs' run directories.
    pub state_dir: PathBuf,
    pub reap_interval: Duration,
    /// How long a VM may be without a session before it is stopped.
    pub idle_ttl: Duration,
    /// How long a client may take to send its request.
    pub request_timeout: Duration,
    /// How long a guest may take to boot.
    pub guest_timeout: Duration,
    /// The org and user policies, which no request may exceed.
    pub ceilings: CeilingSource,
}

impl DaemonConfig {
    pub fn new(socket_path: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            socket_path,
            state_dir,
            reap_interval: DEFAULT_REAP_INTERVAL,
            idle_ttl: DEFAULT_IDLE_TTL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            guest_timeout: DEFAULT_GUEST_TIMEOUT,
            ceilings: CeilingSource::default(),
        }
    }

    /// The default locations, see [`ipc::default_socket_path`].
    pub fn from_env() -> Self {
        Self::new(ipc::default_socket_path(), ipc::default_state_dir())
    }
}

/// Run a daemon until a client or a signal asks it to shut down. All VMs are
/// down when this returns.
pub fn run(config: DaemonConfig) -> io::Result<()> {
    run_with_launcher(config, Box::new(NativeLauncher))
}

/// Like [`run`], but start VMs with `launcher`.
pub fn run_with_launcher(config: DaemonConfig, launcher: Box<dyn VmLauncher>) -> io::Result<()> {
    raise_nofile_limit();
    let socket_dir = config.socket_path.parent().unwrap_or(Path::new("/"));
    for dir in [&config.state_dir, socket_dir] {
        prepare_dir(dir)?;
    }
    // Held until this function returns, after the socket has been removed.
    let _pid_lock = PidLock::acquire(&config.state_dir.join(PIDFILE_NAME))?;
    let _signals = SignalCapture::start(&STOP_SIGNALS)?;
    // No other daemon uses this directory, so nobody owns the VMs in it.
    sweep_orphans(&config.state_dir.join(VMS_DIR));

    let mut pool = VmPool::with_launcher(config.state_dir.clone(), launcher);
    pool.set_idle_ttl(config.idle_ttl);
    pool.set_guest_timeout(config.guest_timeout);
    pool.set_ceilings(config.ceilings);
    let daemon = Arc::new(Daemon {
        pool,
        stop: Event::new()?,
        closing: Event::new()?,
        connections: AtomicUsize::new(0),
        request_timeout: config.request_timeout,
        guest_timeout: config.guest_timeout,
    });

    let listener = bind_socket(&config.socket_path)?;
    let reaper = thread::Builder::new().name("reaper".to_string()).spawn({
        let daemon = daemon.clone();
        let interval = config.reap_interval;
        move || daemon.reap(interval)
    });
    let result = reaper.map(|reaper| {
        daemon.accept(&listener);
        daemon.stop.trigger();
        let _ = reaper.join();
    });
    drop(listener);

    let stopped = daemon.pool.shut_down();
    if stopped > 0 {
        log(format_args!("stopped {stopped} VM(s) on shutdown"));
    }
    daemon.close_connections();
    let _ = fs::remove_file(&config.socket_path);
    result
}

/// Raise the soft open-file limit when the host default is too low (macOS
/// defaults to 256, which `fend-daemon` can exhaust under concurrent sessions,
/// port forwards, and egress proxy tunnels). Best-effort; ignores failures.
fn raise_nofile_limit() {
    const TARGET_NOFILE: libc::rlim_t = 4096;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid writable `rlimit` struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    let desired = if limit.rlim_max == libc::RLIM_INFINITY {
        TARGET_NOFILE
    } else {
        TARGET_NOFILE.min(limit.rlim_max)
    };
    if limit.rlim_cur < desired {
        limit.rlim_cur = desired;
        // SAFETY: `limit` is a valid `rlimit` struct with `rlim_cur <= rlim_max`.
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

/// Not `eprintln!`, which panics if the log cannot be written.
fn log(message: fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr(), "fend-daemon: {message}");
}

fn prepare_dir(path: &Path) -> io::Result<()> {
    let result = if path.is_absolute() {
        ensure_private_dir(path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "must be an absolute path",
        ))
    };
    result.map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

/// Listen on `path`, replacing the socket that a killed daemon left behind but
/// nothing else.
fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    let with_path =
        |error: io::Error| io::Error::new(error.kind(), format!("{}: {error}", path.display()));
    let is_socket = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket());
    if is_socket {
        if UnixStream::connect(path).is_ok() {
            return Err(with_path(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another daemon listens here",
            )));
        }
        fs::remove_file(path).map_err(with_path)?;
    }
    // Until the mode is set, the private directory keeps others out.
    let listener = UnixListener::bind(path).map_err(with_path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(with_path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Clean up after VMs whose daemon did not get to do it.
fn sweep_orphans(vms_dir: &Path) {
    let Ok(entries) = fs::read_dir(vms_dir) else {
        return;
    };
    for run_dir in entries.flatten().map(|entry| entry.path()) {
        // If this fails, the directory stays, as it says what still runs.
        match stop_orphan(&run_dir) {
            Ok(()) => {
                let _ = remove_guest_dir(&run_dir);
            }
            Err(error) => log(format_args!(
                "cannot stop the VM of {}: {error}",
                run_dir.display()
            )),
        }
    }
}

#[cfg(target_os = "linux")]
fn stop_orphan(run_dir: &Path) -> Result<(), crate::backend::supervisor::SupervisorError> {
    const STOP_GRACE: Duration = Duration::from_secs(3);
    let report = crate::backend::supervisor::stop_run_dir(run_dir, STOP_GRACE)?;
    if !report.terminated.is_empty() {
        log(format_args!(
            "stopped the orphaned VM of {} ({})",
            run_dir.display(),
            report.terminated.join(", ")
        ));
    }
    Ok(())
}

/// Elsewhere, VMs do not outlive their daemon.
#[cfg(not(target_os = "linux"))]
fn stop_orphan(_run_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Something that happens once, and that can be waited for with poll().
struct Event {
    trigger: UnixStream,
    observer: UnixStream,
}

impl Event {
    fn new() -> io::Result<Self> {
        let (trigger, observer) = UnixStream::pair()?;
        Ok(Self { trigger, observer })
    }

    fn trigger(&self) {
        let _ = self.trigger.shutdown(Shutdown::Both);
    }

    /// Readable once the event has happened.
    fn fd(&self) -> RawFd {
        self.observer.as_raw_fd()
    }
}

/// Counts as a session of a VM until dropped.
struct PoolSession<'a> {
    pool: &'a VmPool,
    vm_id: String,
}

impl Drop for PoolSession<'_> {
    fn drop(&mut self) {
        self.pool.release(&self.vm_id);
    }
}

/// One of the [`MAX_CONNECTIONS`]. Dropping it makes room for another.
struct ConnectionSlot(Arc<Daemon>);

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Daemon {
    pool: VmPool,
    /// No more connections are accepted.
    stop: Event,
    /// All VMs are down, and the remaining connections have to end.
    closing: Event,
    connections: AtomicUsize,
    request_timeout: Duration,
    guest_timeout: Duration,
}

impl Daemon {
    fn reap(&self, interval: Duration) {
        while let Ok([false]) = wait_readable([self.stop.fd()], Some(interval)) {
            let reaped = self.pool.reap_idle();
            if reaped > 0 {
                log(format_args!("reaped {reaped} idle or exited VM(s)"));
            }
        }
    }

    /// Serve clients until asked to stop.
    fn accept(self: &Arc<Self>, listener: &UnixListener) {
        let mut is_failing = false;
        loop {
            if STOP_SIGNALS.into_iter().any(signals::take) {
                return;
            }
            let fds = [listener.as_raw_fd(), self.stop.fd()];
            let accepted = match wait_readable(fds, Some(SIGNAL_POLL_INTERVAL)) {
                Ok([_, true]) => return,
                Ok([false, false]) => continue,
                Ok([true, false]) => listener.accept(),
                Err(error) => Err(error),
            };
            match accepted {
                Ok((client, _)) => {
                    is_failing = false;
                    self.admit(client);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                    ) => {}
                // The VMs are in use, so carry on rather than give up.
                Err(error) => {
                    if !is_failing {
                        log(format_args!("cannot accept connections: {error}"));
                    }
                    is_failing = true;
                    thread::sleep(ACCEPT_RETRY_DELAY);
                }
            }
        }
    }

    fn admit(self: &Arc<Self>, mut client: UnixStream) {
        if let Err(error) = ipc::verify_peer(&client) {
            log(format_args!("rejected a connection: {error}"));
            return;
        }
        // Only this thread adds connections, so the limit cannot be exceeded.
        if self.connections.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            let message = format!("too many connections (limit {MAX_CONNECTIONS})");
            let _ = refuse(&mut client, message);
            return;
        }
        self.connections.fetch_add(1, Ordering::SeqCst);
        let slot = ConnectionSlot(self.clone());
        let spawned =
            thread::Builder::new()
                .name("connection".to_string())
                .spawn(move || match slot.0.serve(client) {
                    Err(error) if !is_disconnect(&error) => {
                        log(format_args!("connection failed: {error}"));
                    }
                    _ => {}
                });
        if let Err(error) = spawned {
            log(format_args!("cannot serve a connection: {error}"));
        }
    }

    /// Give connections the chance to end properly.
    fn close_connections(&self) {
        self.closing.trigger();
        let start = Instant::now();
        while self.connections.load(Ordering::SeqCst) > 0 && start.elapsed() < SHUTDOWN_GRACE {
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn serve(&self, mut client: UnixStream) -> io::Result<()> {
        // Some systems pass the listener's mode on to accepted sockets.
        client.set_nonblocking(false)?;
        // Set the read timeout before waiting: on macOS, setsockopt(SO_RCVTIMEO)
        // returns EINVAL if the peer has already closed the Unix socket.
        if let Err(error) = client.set_read_timeout(Some(self.request_timeout)) {
            if error.kind() == io::ErrorKind::InvalidInput {
                return Ok(());
            }
            return Err(error);
        }
        let fds = [client.as_raw_fd(), self.closing.fd()];
        let Ok([true, _]) = wait_readable(fds, Some(self.request_timeout)) else {
            return Ok(());
        };
        let request: Request = match ipc::read_message(&mut client) {
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                let version = ipc::PROTOCOL_VERSION;
                let message =
                    format!("invalid request for daemon protocol version {version}: {error}");
                return refuse(&mut client, message);
            }
            request => request?,
        };
        // Clear the initial request timeout before long-lived streaming RPCs
        // (hold_vm, forward_port, exec/pty).
        if let Err(error) = client.set_read_timeout(None) {
            if error.kind() == io::ErrorKind::InvalidInput {
                return Ok(());
            }
            return Err(error);
        }
        let version = request.version();
        if version != ipc::PROTOCOL_VERSION {
            let message = format!(
                "protocol version mismatch: daemon={}, client={version}",
                ipc::PROTOCOL_VERSION
            );
            return refuse(&mut client, message);
        }

        let result = match request {
            Request::EnsureVm { config, .. } => return self.hold_vm(client, config),
            Request::Exec {
                vm_id,
                cmd,
                args,
                env,
                cwd,
                timeout_secs,
                ..
            } => {
                let command = GuestCommand {
                    cmd: &cmd,
                    args: &args,
                    env: &env,
                    cwd: &cwd,
                    tty: false,
                    window_size: None,
                };
                let timeout = timeout_secs.map(Duration::from_secs);
                return self.run_command(client, vm_id, &command, timeout);
            }
            Request::Pty {
                vm_id,
                cmd,
                args,
                env,
                cwd,
                rows,
                cols,
                ..
            } => {
                let command = GuestCommand {
                    cmd: &cmd,
                    args: &args,
                    env: &env,
                    cwd: &cwd,
                    tty: true,
                    window_size: Some((rows, cols)),
                };
                return self.run_command(client, vm_id, &command, None);
            }
            Request::ForwardPort {
                vm_id,
                guest_port,
                host_port,
                ..
            } => return self.forward_port(client, vm_id, guest_port, host_port),
            Request::SyncPolicy { vm_id, policy, .. } => self
                .pool
                .sync_policy(&vm_id, policy)
                .map(|()| Response::PolicySynced),
            Request::Stats { vm_id, .. } => self.pool.stats(vm_id.as_deref()).map(|vms| {
                let mut response = Response::Stats { vms };
                shorten_stats(&mut response, ipc::MAX_MESSAGE_SIZE);
                response
            }),
            Request::Stop { vm_id, project, .. } => Ok(Response::Stopped {
                count: self.pool.stop(vm_id.as_deref(), project.as_deref()),
            }),
            Request::Destroy {
                vm_id,
                project,
                wipe_cache,
                ..
            } => self
                .pool
                .destroy(vm_id.as_deref(), project.as_deref(), wipe_cache)
                .map(|count| Response::Destroyed { count }),
            Request::Status { .. } => Ok(Response::Status {
                vms: self.pool.status(),
            }),
            Request::Shutdown { .. } => {
                let sent = ipc::write_message(&mut client, &Response::ShuttingDown);
                self.stop.trigger();
                return sent;
            }
        };
        match result {
            Ok(response) => ipc::write_message(&mut client, &response),
            Err(error) => refuse(&mut client, error),
        }
    }

    /// Hand out a VM, which is in use until the client disconnects.
    fn hold_vm(&self, mut client: UnixStream, config: VmConfig) -> io::Result<()> {
        let outcome = match self.pool.ensure(config) {
            Ok(outcome) => outcome,
            Err(error) => return refuse(&mut client, error),
        };
        let _session = PoolSession {
            pool: &self.pool,
            vm_id: outcome.vm_id.clone(),
        };
        let response = Response::VmReady {
            vm_id: outcome.vm_id,
            transport: outcome.guest.transport,
            run_dir: outcome.run_dir,
            booted: outcome.booted,
            auth_token: outcome.guest.auth_token,
            egress_active: outcome.egress_port.is_some(),
            egress_port: outcome.egress_port,
        };
        ipc::write_message(&mut client, &response)?;
        self.wait_for_disconnect(&client);
        Ok(())
    }

    fn forward_port(
        &self,
        mut client: UnixStream,
        vm_id: String,
        guest_port: u16,
        host_port: Option<u16>,
    ) -> io::Result<()> {
        if guest_port == 0 {
            return refuse(&mut client, "guest port 0 is not valid");
        }
        let guest = match self.pool.attach(&vm_id) {
            Ok(guest) => guest,
            Err(error) => return refuse(&mut client, error),
        };
        let pool = &self.pool;
        let _session = PoolSession { pool, vm_id };
        let host_port = host_port.unwrap_or(0);
        let listener = match PortListener::bind(guest, guest_port, host_port) {
            Ok(listener) => listener,
            Err(error) => {
                let message = format!("cannot listen on 127.0.0.1:{host_port}: {error}");
                return refuse(&mut client, message);
            }
        };
        let response = Response::PortForwarded {
            host_port: listener.host_port(),
            guest_port,
        };
        ipc::write_message(&mut client, &response)?;
        self.wait_for_disconnect(&client);
        Ok(())
    }

    fn wait_for_disconnect(&self, mut client: &UnixStream) {
        loop {
            match wait_readable([client.as_raw_fd(), self.closing.fd()], None) {
                Ok([_, true]) | Err(_) => return,
                Ok([false, false]) => {}
                // Nothing the client could send has a meaning here.
                Ok([true, false]) => match client.read(&mut [0u8; 64]) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                },
            }
        }
    }

    fn run_command(
        &self,
        mut client: UnixStream,
        vm_id: String,
        command: &GuestCommand<'_>,
        timeout: Option<Duration>,
    ) -> io::Result<()> {
        let guest = match self.pool.attach(&vm_id) {
            Ok(guest) => guest,
            Err(error) => return refuse(&mut client, error),
        };
        let pool = &self.pool;
        let _session = PoolSession { pool, vm_id };
        let guest = match command.start(&guest, self.guest_timeout) {
            Ok(guest) => guest,
            Err(error) => return refuse(&mut client, error),
        };
        let last_event = self.relay_command(&client, guest, command.tty, timeout)?;
        ipc::write_message(&mut client, &last_event)
    }

    /// Pass everything on between a client and its command until one of them is
    /// done. Returns what to tell the client in the end.
    fn relay_command(
        &self,
        client: &UnixStream,
        mut guest: GuestStream,
        tty: bool,
        timeout: Option<Duration>,
    ) -> io::Result<StreamEvent> {
        // A timeout too long to represent is none.
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        let mut guest_writer = guest.try_clone()?;
        if !tty {
            // If this fails, so does reading from the guest.
            let end_of_input = wire::input_payload(COMMAND_ID, b"");
            let _ = wire::write_frame(&mut guest_writer, wire::MESSAGE_INPUT_DATA, &end_of_input);
        }
        let finished = Event::new()?;

        let (end, interruption) = thread::scope(|scope| {
            let client_reader = thread::Builder::new()
                .name("command-input".to_string())
                .spawn_scoped(scope, || {
                    let interruption = self.relay_client_frames(
                        client,
                        &mut guest_writer,
                        &finished,
                        tty,
                        deadline,
                    );
                    if interruption.is_some() {
                        // The guest ends the command, and reading from it fails.
                        let _ = guest_writer.shutdown(Shutdown::Both);
                    }
                    interruption
                })?;
            let end = relay_output(&mut guest, client, tty);
            finished.trigger();
            // Ends a write that the guest does not take.
            let _ = guest.shutdown(Shutdown::Both);
            Ok::<_, io::Error>((end, client_reader.join().unwrap_or(None)))
        })?;

        match (end, interruption) {
            (Ok(code), _) => Ok(StreamEvent::Exit { code }),
            (Err(OutputError::Client(error)), _) => Err(error),
            (Err(OutputError::Guest(_)), Some(message)) => Ok(StreamEvent::Error { message }),
            (Err(OutputError::Guest(message)), None) => Ok(StreamEvent::Error { message }),
        }
    }

    /// Act on the client's frames until the command has `finished`. Anything
    /// else that ends this is a reason to end the command, and is returned.
    fn relay_client_frames(
        &self,
        mut client: &UnixStream,
        guest: &mut GuestStream,
        finished: &Event,
        tty: bool,
        deadline: Option<Instant>,
    ) -> Option<String> {
        loop {
            let remaining = deadline.map(|at| at.saturating_duration_since(Instant::now()));
            if remaining == Some(Duration::ZERO) {
                return Some("the command timed out".to_string());
            }
            let fds = [client.as_raw_fd(), finished.fd(), self.closing.fd()];
            match wait_readable(fds, remaining) {
                Ok([_, true, _]) => return None,
                Ok([_, _, true]) => return Some("fend-daemon is shutting down".to_string()),
                Ok([true, ..]) => {}
                Ok(_) => continue,
                Err(error) => return Some(error.to_string()),
            }
            let frame = match ipc::read_message(&mut client) {
                Ok(frame) => frame,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    return Some(format!("invalid frame: {error}"));
                }
                Err(_) => return Some("the client disconnected".to_string()),
            };
            let (kind, payload) = match frame {
                PtyClientFrame::Signal { signal } => (
                    wire::MESSAGE_FORWARD_SIGNAL,
                    wire::signal_payload(COMMAND_ID, signal),
                ),
                PtyClientFrame::Input { data_b64 } if tty => {
                    let Some(data) = wire::base64_decode(&data_b64) else {
                        return Some("invalid frame: input is not base64".to_string());
                    };
                    (
                        wire::MESSAGE_INPUT_DATA,
                        wire::input_payload(COMMAND_ID, &data),
                    )
                }
                PtyClientFrame::Resize { rows, cols } if tty => (
                    wire::MESSAGE_WINDOW_SIZE,
                    wire::window_size_payload(COMMAND_ID, rows, cols),
                ),
                PtyClientFrame::Input { .. } | PtyClientFrame::Resize { .. } => continue,
            };
            // If this fails, so does reading from the guest.
            let _ = wire::write_frame(guest, kind, &payload);
        }
    }
}

enum OutputError {
    /// The command's fate is unknown.
    Guest(String),
    Client(io::Error),
}

/// Pass output on until the command exits. Returns its exit code.
fn relay_output(
    guest: &mut GuestStream,
    mut client: &UnixStream,
    tty: bool,
) -> Result<i32, OutputError> {
    loop {
        let event = wire::read_frame(guest)
            .map_err(|error| match error.kind() {
                // A reset if the VM had not read everything yet.
                io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => {
                    "the VM closed the connection before the command finished".to_string()
                }
                _ => format!("lost the connection to the VM: {error}"),
            })
            .and_then(|frame| wire::parse_command_event(&frame).map_err(|error| error.to_string()))
            .map_err(OutputError::Guest)?;
        let (stream, data) = match event {
            CommandEvent::Exit { code } => return Ok(code),
            // A terminal has one stream. Only the agent itself uses the other.
            CommandEvent::Output { data, .. } if tty => (OutputStream::Stdout, data),
            CommandEvent::Output { stream, data } => (stream, data),
        };
        for chunk in data.chunks(MAX_OUTPUT_CHUNK) {
            let event = StreamEvent::Output {
                stream,
                data_b64: wire::base64_encode(chunk),
            };
            ipc::write_message(&mut client, &event).map_err(OutputError::Client)?;
        }
    }
}

fn refuse(client: &mut UnixStream, reason: impl fmt::Display) -> io::Result<()> {
    let message = reason.to_string();
    ipc::write_message(client, &Response::Error { message })
}

/// Drop the oldest events until the message is at most `max_len` bytes long.
fn shorten_stats(response: &mut Response, max_len: usize) {
    let mut max_events = MAX_EVENTS;
    while max_events > 0 && serde_json::to_vec(response).is_ok_and(|json| json.len() > max_len) {
        max_events /= 2;
        let Response::Stats { vms } = response else {
            return;
        };
        for vm in vms {
            let excess = vm.recent_egress_events.len().saturating_sub(max_events);
            vm.recent_egress_events.drain(..excess);
        }
    }
}

/// Clients may leave at any time.
fn is_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

/// Exclusive claim on a state directory, held for the daemon's lifetime.
///
/// The kernel drops the lock when the daemon exits for any reason, so the PID
/// in the file is only informative and a leftover one never blocks a start.
/// The file is never deleted: a daemon that had already opened it could then
/// lock the deleted file while another one locks its replacement.
#[derive(Debug)]
struct PidLock {
    file: File,
}

impl PidLock {
    fn acquire(path: &Path) -> io::Result<Self> {
        // std opens files close-on-exec, so VM processes don't inherit the lock.
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;

        // SAFETY: the fd is owned by `file`, which outlives the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
            let mut pid = String::new();
            let _ = file.read_to_string(&mut pid);
            // The holder may not have written its PID yet.
            let message = match pid.trim() {
                "" => "fend-daemon already running".to_string(),
                pid => format!("fend-daemon already running (pid {pid})"),
            };
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, message));
        }

        file.set_len(0)?;
        writeln!(file, "{}", std::process::id())?;
        Ok(Self { file })
    }
}

impl Drop for PidLock {
    fn drop(&mut self) {
        // Closing the file right after this releases the lock.
        let _ = self.file.set_len(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::{AuditDecision, EgressAuditEvent};
    use crate::ipc::{VmState, VmStats};
    use crate::policy::NetworkMode;
    use std::sync::Barrier;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            // Not temp_dir(): socket paths have to stay short.
            let path = PathBuf::from(format!(
                "/tmp/fend-core-daemon-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_one_of_many_concurrent_starts_gets_the_lock() {
        const STARTS: usize = 16;
        let dir = TestDir::new("race");
        let pidfile = dir.0.join(PIDFILE_NAME);
        let barrier = Barrier::new(STARTS);

        let results = thread::scope(|scope| {
            let starts: Vec<_> = (0..STARTS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        PidLock::acquire(&pidfile)
                    })
                })
                .collect();
            starts
                .into_iter()
                .map(|start| start.join().unwrap())
                .collect::<Vec<_>>()
        });

        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(results
            .iter()
            .filter_map(|result| result.as_ref().err())
            .all(|error| error.kind() == io::ErrorKind::AlreadyExists));
    }

    #[test]
    fn stale_pid_of_an_unrelated_live_process_does_not_block_startup() {
        let dir = TestDir::new("stale");
        let pidfile = dir.0.join(PIDFILE_NAME);
        // PID 1 is always alive and never a fend-daemon.
        fs::write(&pidfile, "1\nleftover").unwrap();

        let lock = PidLock::acquire(&pidfile).unwrap();
        let own_pid = format!("{}\n", std::process::id());
        assert_eq!(fs::read_to_string(&pidfile).unwrap(), own_pid);
        drop(lock);
        assert_eq!(fs::read_to_string(&pidfile).unwrap(), "");
        PidLock::acquire(&pidfile).unwrap();
    }

    #[test]
    fn only_abandoned_sockets_are_replaced() {
        let dir = TestDir::new("bind");
        let path = dir.0.join("daemon.sock");

        fs::write(&path, b"precious").unwrap();
        assert!(bind_socket(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"precious");
        fs::remove_file(&path).unwrap();

        let listener = bind_socket(&path).unwrap();
        let error = bind_socket(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        drop(listener);

        // An abandoned socket inode that nobody listens on is replaced. Using a
        // datagram socket avoids a concurrent test's fork() briefly keeping a
        // dropped stream listener accepting connects.
        let abandoned = dir.0.join("abandoned.sock");
        drop(std::os::unix::net::UnixDatagram::bind(&abandoned).unwrap());
        bind_socket(&abandoned).unwrap();
    }

    #[test]
    fn relative_locations_are_refused() {
        let dir = TestDir::new("relative");
        for (socket_path, state_dir) in [
            ("daemon.sock".into(), dir.0.clone()),
            (dir.0.join("daemon.sock"), "state".into()),
        ] {
            let error = run(DaemonConfig::new(socket_path, state_dir)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn run_directories_of_a_dead_daemon_are_removed() {
        let dir = TestDir::new("sweep");
        fs::create_dir_all(dir.0.join("vm-1/logs")).unwrap();
        fs::write(dir.0.join("vm-1/qemu.pid"), "0\n").unwrap();
        sweep_orphans(&dir.0);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 0);
        sweep_orphans(&dir.0.join("missing"));
    }

    #[test]
    fn stats_lose_their_oldest_events_to_fit_into_a_message() {
        let event = |timestamp_ms| EgressAuditEvent {
            timestamp_ms,
            method: "GET".to_string(),
            host: "h".repeat(200),
            port: 443,
            decision: AuditDecision::Deny,
            reason: String::new(),
            bytes_in: 0,
            bytes_out: 0,
        };
        let vm = VmStats {
            vm_id: "vm-1".to_string(),
            project: "/p".into(),
            network: NetworkMode::Proxy,
            isolated: false,
            state: VmState::Running,
            active_sessions: 0,
            uptime_secs: 0,
            idle_secs: 0,
            cpus: 1,
            memory_mib: 1,
            egress_stats: None,
            recent_egress_events: (0..MAX_EVENTS as u64).map(event).collect(),
        };
        let mut response = Response::Stats { vms: vec![vm] };
        let complete = response.clone();
        shorten_stats(&mut response, ipc::MAX_MESSAGE_SIZE);
        assert_eq!(response, complete);

        shorten_stats(&mut response, 20_000);
        assert!(serde_json::to_vec(&response).unwrap().len() <= 20_000);
        let Response::Stats { vms } = response else {
            unreachable!();
        };
        let events = &vms[0].recent_egress_events;
        assert_eq!(events.len(), 50);
        assert_eq!(events.last().unwrap().timestamp_ms, MAX_EVENTS as u64 - 1);
    }
}
