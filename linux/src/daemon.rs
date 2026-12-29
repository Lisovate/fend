//! Long-lived host daemon: owns the [`VmPool`], accepts CLI connections on a
//! Unix socket, and runs a background reaper for idle VMs.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::ipc::{self, Request, Response};
use crate::pool::VmPool;
use crate::private_dir::ensure_private_dir;
use crate::supervisor::stop_run_dir;

pub const DEFAULT_REAP_INTERVAL: Duration = Duration::from_secs(60);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 64;
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STOP_GRACE: Duration = Duration::from_secs(3);
const PIDFILE_NAME: &str = "daemon.pid";

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub reap_interval: Duration,
    /// How long a new connection may take to send its request.
    pub request_timeout: Duration,
}

impl DaemonConfig {
    pub fn from_env() -> Self {
        Self {
            socket_path: ipc::default_socket_path(),
            state_dir: ipc::default_state_dir(),
            reap_interval: DEFAULT_REAP_INTERVAL,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Run the daemon to completion. Returns when the listener exits — either
/// because a Shutdown request arrived or a signal was caught.
pub fn run(config: DaemonConfig) -> io::Result<()> {
    prepare_dir(&config.state_dir)?;
    if let Some(parent) = config.socket_path.parent() {
        prepare_dir(parent)?;
    }

    // Held until this function returns, after the socket has been removed.
    let _pid_lock = PidLock::acquire(&config.state_dir.join(PIDFILE_NAME))?;
    // No other daemon is running, so any VM still recorded here was orphaned.
    sweep_orphan_run_dirs(&config.state_dir);

    install_signal_handlers();

    let pool = Arc::new(VmPool::new(config.state_dir.clone()));
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    let reaper_pool = pool.clone();
    let reaper_shutdown = shutdown_flag.clone();
    let reaper_interval = config.reap_interval;
    let reaper_handle = std::thread::spawn(move || {
        run_reaper(reaper_pool, reaper_shutdown, reaper_interval);
    });

    let listener_result = run_listener(&config, pool.clone(), shutdown_flag.clone());

    shutdown_flag.store(true, Ordering::SeqCst);
    let _ = reaper_handle.join();
    let stopped = pool.stop(None);
    if stopped > 0 {
        eprintln!("fend-daemon: stopped {stopped} vm(s) on shutdown");
    }
    let _ = fs::remove_file(&config.socket_path);
    listener_result
}

fn prepare_dir(path: &Path) -> io::Result<()> {
    ensure_private_dir(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

/// One of the [`MAX_CONNECTIONS`] connections served at a time; dropping it
/// frees the slot.
struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    fn acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        active
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
                (count < MAX_CONNECTIONS).then_some(count + 1)
            })
            .ok()
            .map(|_| Self(active.clone()))
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn run_listener(
    config: &DaemonConfig,
    pool: Arc<VmPool>,
    shutdown_flag: Arc<AtomicBool>,
) -> io::Result<()> {
    let _ = fs::remove_file(&config.socket_path);
    let listener = UnixListener::bind(&config.socket_path)?;
    fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let active = Arc::new(AtomicUsize::new(0));
    let request_timeout = config.request_timeout;

    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
            return Ok(());
        }
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                if let Err(error) = ipc::verify_peer(&stream) {
                    eprintln!("fend-daemon: rejected connection: {error}");
                    continue;
                }
                let Some(slot) = ConnectionSlot::acquire(&active) else {
                    let _ = ipc::write_message(
                        &mut stream,
                        &Response::Error {
                            message: format!("too many connections (limit {MAX_CONNECTIONS})"),
                        },
                    );
                    continue;
                };
                let pool = pool.clone();
                let shutdown_flag = shutdown_flag.clone();
                std::thread::spawn(move || {
                    let _slot = slot;
                    let result = handle_connection(stream, request_timeout, &pool, &shutdown_flag);
                    if let Err(error) = result {
                        if !is_normal_close(&error) {
                            eprintln!("fend-daemon: connection error: {error}");
                        }
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(error) => return Err(error),
        }
    }
}

fn handle_connection(
    mut stream: UnixStream,
    request_timeout: Duration,
    pool: &VmPool,
    shutdown_flag: &AtomicBool,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(request_timeout))?;
    let request: Request = ipc::read_message(&mut stream)?;
    // Session connections stay open and silent for as long as a command runs.
    stream.set_read_timeout(None)?;

    let response = match request {
        Request::EnsureVm { version, .. } if version != ipc::PROTOCOL_VERSION => Response::Error {
            message: format!(
                "protocol version mismatch: daemon={}, client={version}",
                ipc::PROTOCOL_VERSION
            ),
        },
        Request::EnsureVm { config, .. } => {
            let project = config.project.clone();
            match pool.ensure(config) {
                Ok(outcome) => {
                    let cid = outcome.cid;
                    let sent = ipc::write_message(
                        &mut stream,
                        &Response::VmReady {
                            cid,
                            run_dir: outcome.run_dir,
                            booted: outcome.booted,
                            auth_token: outcome.auth_token,
                        },
                    );
                    if sent.is_ok() {
                        wait_for_session_close(&mut stream);
                    }
                    pool.release(&project, cid);
                    return sent;
                }
                Err(error) => Response::Error {
                    message: error.to_string(),
                },
            }
        }
        Request::Stop { project } => Response::Stopped {
            count: pool.stop(project.as_deref()),
        },
        Request::Status => Response::Status { vms: pool.status() },
        Request::Shutdown => {
            let sent = ipc::write_message(&mut stream, &Response::ShuttingDown);
            shutdown_flag.store(true, Ordering::SeqCst);
            return sent;
        }
    };
    ipc::write_message(&mut stream, &response)
}

fn wait_for_session_close(stream: &mut UnixStream) {
    let mut discard = [0u8; 64];
    loop {
        match stream.read(&mut discard) {
            Ok(0) => return,
            Ok(_) => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                return;
            }
            Err(error) => {
                eprintln!("fend-daemon: session read error: {error}");
                return;
            }
        }
    }
}

fn run_reaper(pool: Arc<VmPool>, shutdown_flag: Arc<AtomicBool>, interval: Duration) {
    let mut elapsed = Duration::ZERO;
    let tick = Duration::from_millis(200);
    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(tick);
        elapsed += tick;
        if elapsed >= interval {
            elapsed = Duration::ZERO;
            let reaped = pool.reap();
            if reaped > 0 {
                eprintln!("fend-daemon: reaped {reaped} idle or exited vm(s)");
            }
        }
    }
}

fn sweep_orphan_run_dirs(state_dir: &Path) {
    let vms_dir = state_dir.join("vms");
    let entries = match fs::read_dir(&vms_dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        match stop_run_dir(&path, STOP_GRACE) {
            Ok(report) => {
                if !report.terminated.is_empty() {
                    eprintln!(
                        "fend-daemon: cleaned up orphan vm at {} ({})",
                        path.display(),
                        report.terminated.join(", ")
                    );
                }
            }
            Err(error) => {
                eprintln!(
                    "fend-daemon: orphan cleanup failed for {}: {error}",
                    path.display()
                );
            }
        }
        let _ = fs::remove_dir_all(&path);
    }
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

fn install_signal_handlers() {
    let handler = signal_handler as *const () as libc::sighandler_t;
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGHUP, handler);
    }
}

extern "C" fn signal_handler(_: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn is_normal_close(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{Request, Response};
    use std::sync::Barrier;

    fn temp_dir(name: &str) -> PathBuf {
        // Unix socket paths are bounded by SUN_LEN (104 on macOS, 108 on
        // Linux), so we avoid the default $TMPDIR (which is ~60 chars on
        // macOS) and use a short /tmp path.
        use std::sync::atomic::AtomicU64;
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = PathBuf::from(format!("/tmp/fendd-{}-{name}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn round_trip(stream: &mut UnixStream, request: &Request) -> Response {
        ipc::write_message(stream, request).unwrap();
        ipc::read_message(stream).unwrap()
    }

    fn spawn_daemon(name: &str) -> (PathBuf, std::thread::JoinHandle<io::Result<()>>) {
        spawn_daemon_with_timeout(name, DEFAULT_REQUEST_TIMEOUT)
    }

    fn spawn_daemon_with_timeout(
        name: &str,
        request_timeout: Duration,
    ) -> (PathBuf, std::thread::JoinHandle<io::Result<()>>) {
        let dir = temp_dir(name);
        let socket = dir.join("daemon.sock");
        let state_dir = dir.join("state");
        let config = DaemonConfig {
            socket_path: socket.clone(),
            state_dir,
            reap_interval: Duration::from_millis(50),
            request_timeout,
        };
        let handle = std::thread::spawn(move || run(config));
        // Wait for the socket to appear.
        for _ in 0..200 {
            if socket.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        (socket, handle)
    }

    #[test]
    fn status_request_returns_empty_list_initially() {
        let (socket, handle) = spawn_daemon("status-empty");
        let mut stream = UnixStream::connect(&socket).unwrap();
        let response = round_trip(&mut stream, &Request::Status);
        match response {
            Response::Status { vms } => assert!(vms.is_empty()),
            other => panic!("unexpected response: {other:?}"),
        }
        drop(stream);
        // Shut the daemon down.
        let mut stream = UnixStream::connect(&socket).unwrap();
        ipc::write_message(&mut stream, &Request::Shutdown).unwrap();
        let _: Response = ipc::read_message(&mut stream).unwrap();
        drop(stream);
        handle.join().unwrap().unwrap();
    }

    fn shut_down(socket: &Path, handle: std::thread::JoinHandle<io::Result<()>>) {
        let mut stream = UnixStream::connect(socket).unwrap();
        round_trip(&mut stream, &Request::Shutdown);
        handle.join().unwrap().unwrap();
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn socket_and_directories_are_owner_only() {
        let (socket, handle) = spawn_daemon("modes");
        let mut stream = UnixStream::connect(&socket).unwrap();
        round_trip(&mut stream, &Request::Status);

        let dir = socket.parent().unwrap();
        assert_eq!(mode(&socket), 0o600);
        assert_eq!(mode(dir), 0o700);
        assert_eq!(mode(&dir.join("state")), 0o700);

        shut_down(&socket, handle);
    }

    #[test]
    fn silent_connection_is_closed_after_request_timeout() {
        let (socket, handle) = spawn_daemon_with_timeout("silent", Duration::from_millis(50));
        let mut stream = UnixStream::connect(&socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);

        shut_down(&socket, handle);
    }

    #[test]
    fn connections_over_the_limit_are_refused_until_one_closes() {
        let (socket, handle) = spawn_daemon_with_timeout("limit", Duration::from_secs(60));
        let mut open = (0..MAX_CONNECTIONS)
            .map(|_| UnixStream::connect(&socket).unwrap())
            .collect::<Vec<_>>();

        let mut extra = UnixStream::connect(&socket).unwrap();
        match ipc::read_message(&mut extra).unwrap() {
            Response::Error { message } => assert!(message.contains("too many connections")),
            other => panic!("unexpected response: {other:?}"),
        }

        round_trip(&mut open[0], &Request::Status);
        drop(open);
        // Slots free up once the connection threads notice the close.
        std::thread::sleep(Duration::from_millis(200));
        shut_down(&socket, handle);
    }

    #[test]
    fn shutdown_request_stops_the_listener() {
        let (socket, handle) = spawn_daemon("shutdown");
        let mut stream = UnixStream::connect(&socket).unwrap();
        let response = round_trip(&mut stream, &Request::Shutdown);
        assert!(matches!(response, Response::ShuttingDown));
        drop(stream);
        // After Shutdown the listener exits; join should return shortly.
        let start = std::time::Instant::now();
        loop {
            if start.elapsed() > Duration::from_secs(2) {
                panic!("daemon failed to exit after Shutdown");
            }
            if handle.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn ensure_vm_rejects_wrong_protocol_version() {
        let (socket, handle) = spawn_daemon("badversion");
        let mut stream = UnixStream::connect(&socket).unwrap();
        let workspace = std::env::temp_dir();
        let request = Request::EnsureVm {
            version: 99,
            config: ipc::VmConfig {
                project: workspace,
                runtime_dir: PathBuf::from("/nonexistent"),
                cache_dir: PathBuf::from("/nonexistent"),
                tools_dir: PathBuf::from("/nonexistent"),
                guest_workspace: "/workspace".into(),
                cpus: 2,
                memory_mib: 2048,
                network: crate::qemu::NetworkMode::Off,
                epoch: 0,
            },
        };
        let response = round_trip(&mut stream, &request);
        match response {
            Response::Error { message } => assert!(message.contains("protocol version mismatch")),
            other => panic!("unexpected response: {other:?}"),
        }
        drop(stream);
        let mut stream = UnixStream::connect(&socket).unwrap();
        ipc::write_message(&mut stream, &Request::Shutdown).unwrap();
        let _: Response = ipc::read_message(&mut stream).unwrap();
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn second_daemon_is_refused_and_leaves_the_first_one_alone() {
        let (socket, handle) = spawn_daemon("conflict");
        let state_dir = socket.parent().unwrap().join("state");

        let error = run(DaemonConfig {
            socket_path: socket.clone(),
            state_dir: state_dir.clone(),
            reap_interval: Duration::from_secs(60),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let pid = std::process::id().to_string();
        assert!(error.to_string().contains(&pid), "{error}");
        let mut stream = UnixStream::connect(&socket).unwrap();
        round_trip(&mut stream, &Request::Status);
        drop(stream);

        shut_down(&socket, handle);
        PidLock::acquire(&state_dir.join(PIDFILE_NAME)).unwrap();
    }

    #[test]
    fn only_one_of_many_concurrent_starts_gets_the_lock() {
        const STARTS: usize = 16;
        let pidfile = temp_dir("race").join(PIDFILE_NAME);
        let barrier = Barrier::new(STARTS);

        let results = std::thread::scope(|scope| {
            let starts = (0..STARTS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        PidLock::acquire(&pidfile)
                    })
                })
                .collect::<Vec<_>>();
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
        let pidfile = temp_dir("stale").join(PIDFILE_NAME);
        // PID 1 is always alive and never a fend-daemon.
        fs::write(&pidfile, "1\nleftover").unwrap();

        let lock = PidLock::acquire(&pidfile).unwrap();

        assert_eq!(
            fs::read_to_string(&pidfile).unwrap(),
            format!("{}\n", std::process::id())
        );
        drop(lock);
        assert_eq!(fs::read_to_string(&pidfile).unwrap(), "");
        PidLock::acquire(&pidfile).unwrap();
    }

    #[test]
    fn invalid_request_payload_returns_quietly() {
        let (socket, handle) = spawn_daemon("badjson");
        let mut stream = UnixStream::connect(&socket).unwrap();
        let bogus = b"not-json";
        let len = (bogus.len() as u32).to_be_bytes();
        stream.write_all(&len).unwrap();
        stream.write_all(bogus).unwrap();
        drop(stream);
        // Daemon should remain healthy and continue serving.
        let mut stream = UnixStream::connect(&socket).unwrap();
        let response = round_trip(&mut stream, &Request::Status);
        assert!(matches!(response, Response::Status { .. }));
        drop(stream);
        let mut stream = UnixStream::connect(&socket).unwrap();
        ipc::write_message(&mut stream, &Request::Shutdown).unwrap();
        let _: Response = ipc::read_message(&mut stream).unwrap();
        handle.join().unwrap().unwrap();
    }
}
