//! Runs a guest command attached to the host terminal: output streaming,
//! signal and window-size forwarding, and opt-in port forwarding.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::smoke::SmokeConfig;
use crate::wire::{self, CommandEvent, OutputStream, PortEvent, VsockStream, WireError};

const PORT_FORWARD_POLL_INTERVAL: Duration = Duration::from_millis(100);
const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(50);
const EVENT_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionResult {
    pub exit_code: i32,
}

#[derive(Debug)]
pub enum SessionError {
    InvalidConfig(&'static str),
    Wire(WireError),
    StartupTimeout { timeout: Duration },
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "{message}"),
            Self::Wire(error) => write!(f, "{error}"),
            Self::StartupTimeout { timeout } => write!(
                f,
                "timed out waiting for guest session startup after {}s",
                timeout.as_secs()
            ),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<WireError> for SessionError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

impl From<io::Error> for SessionError {
    fn from(error: io::Error) -> Self {
        Self::Wire(error.into())
    }
}

/// Run `config.command` with its output attached to this terminal.
///
/// With `forward_ports`, every TCP port the guest starts listening on is
/// exposed on the host's loopback interface for as long as the command runs.
pub fn run_attached(
    config: &SmokeConfig,
    auth_token: &str,
    forward_ports: bool,
) -> Result<SessionResult, SessionError> {
    validate_config(config)?;

    let tty = host_uses_tty();
    let mut stream = wire::connect_with_retry(config.cid, config.port, config.timeout)?;
    stream.set_timeout(Some(config.timeout))?;
    start_command(&mut stream, config, auth_token, tty).map_err(|error| match error {
        WireError::Io(error) if wire::is_timeout(&error) => SessionError::StartupTimeout {
            timeout: config.timeout,
        },
        error => error.into(),
    })?;
    stream.set_timeout(None)?;

    // First, so that the forwarding threads inherit its signal mask. A signal
    // delivered to a thread without it would kill this process.
    let _signal_forwarder = SignalForwarder::start(&stream, tty)?;
    let _port_forwarding =
        forward_ports.then(|| PortForwarding::start(config.cid, auth_token, config.timeout));

    loop {
        let frame = wire::read_frame(&mut stream)?;
        match wire::parse_command_event(&frame)? {
            CommandEvent::Output { stream, data } => match stream {
                OutputStream::Stdout => write_output(&mut io::stdout(), &data)?,
                OutputStream::Stderr => write_output(&mut io::stderr(), &data)?,
            },
            CommandEvent::Exit { code } => return Ok(SessionResult { exit_code: code }),
        }
    }
}

fn start_command(
    stream: &mut (impl Read + Write),
    config: &SmokeConfig,
    auth_token: &str,
    tty: bool,
) -> Result<(), WireError> {
    wire::write_frame(stream, wire::MESSAGE_AUTH, &wire::auth_payload(auth_token))?;
    wire::read_ready(stream)?;
    wire::write_frame(
        stream,
        wire::MESSAGE_EXECUTE_COMMAND,
        &config.execute_payload(tty),
    )?;
    if tty {
        if let Some((rows, cols)) = current_window_size() {
            send_window_size(stream, rows, cols)?;
        }
    }
    Ok(())
}

fn write_output(output: &mut impl Write, data: &[u8]) -> io::Result<()> {
    output.write_all(data)?;
    let _ = output.flush();
    Ok(())
}

struct SignalForwarder {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    old_mask: libc::sigset_t,
}

impl SignalForwarder {
    #[cfg(not(target_os = "linux"))]
    fn start(_stream: &VsockStream, _tty: bool) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "attached sessions are only supported on Linux",
        ))
    }

    #[cfg(target_os = "linux")]
    fn start(stream: &VsockStream, tty: bool) -> io::Result<Self> {
        let mut mask = zeroed_sigset();
        sigaddset(&mut mask, libc::SIGINT)?;
        sigaddset(&mut mask, libc::SIGTERM)?;
        if tty {
            sigaddset(&mut mask, libc::SIGWINCH)?;
        }

        let mut writer = stream.try_clone()?;
        let mut old_mask = zeroed_sigset();
        // SAFETY: both masks are initialized and outlive the call.
        let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut old_mask) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }

        // SAFETY: mask is initialized; signalfd() returns a fresh fd or -1.
        let fd = unsafe { libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: old_mask was filled in by pthread_sigmask() above.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
            }
            return Err(error);
        }
        // SAFETY: fd was just returned by signalfd() and is owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let handle = thread::spawn(move || signal_loop(fd, &mut writer, tty, thread_stop));

        Ok(Self {
            stop,
            handle: Some(handle),
            old_mask,
        })
    }
}

impl Drop for SignalForwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        // SAFETY: old_mask was filled in by pthread_sigmask() in start().
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.old_mask, std::ptr::null_mut());
        }
    }
}

/// Mirrors the guest's listening ports on the host until dropped.
struct PortForwarding {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl PortForwarding {
    fn start(cid: u32, auth_token: &str, timeout: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let auth_token: Arc<str> = auth_token.into();
        let handle = thread::spawn(move || {
            if let Err(error) = port_forward_loop(cid, &auth_token, timeout, &thread_stop) {
                eprintln!("fend: port forwarding stopped: {error}");
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for PortForwarding {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct PortListener {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl PortListener {
    fn start(cid: u32, auth_token: Arc<str>, port: u16) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port))?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let auth_token = auth_token.clone();
                        thread::spawn(move || {
                            if let Err(error) = relay_host_connection(cid, &auth_token, port, tcp) {
                                eprintln!(
                                    "fend: port forward for 127.0.0.1:{port} failed: {error}"
                                );
                            }
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(PORT_FORWARD_POLL_INTERVAL);
                    }
                    Err(error) => {
                        eprintln!("fend: host port listener on 127.0.0.1:{port} failed: {error}");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for PortListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn port_forward_loop(
    cid: u32,
    auth_token: &Arc<str>,
    timeout: Duration,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut stream = wire::connect_with_retry(cid, wire::PORT_EVENTS, timeout)?;
    wire::write_frame(
        &mut stream,
        wire::MESSAGE_AUTH,
        &wire::auth_payload(auth_token),
    )?;
    stream.set_timeout(Some(EVENT_POLL_INTERVAL))?;

    let mut listeners = BTreeMap::<u16, PortListener>::new();
    while !stop.load(Ordering::SeqCst) {
        let frame = match wire::read_frame(&mut stream) {
            Ok(frame) => frame,
            Err(error) if wire::is_timeout(&error) => continue,
            Err(_) if stop.load(Ordering::SeqCst) => break,
            Err(error) => return Err(error),
        };
        if frame.kind != wire::MESSAGE_PORT_EVENT {
            continue;
        }
        let PortEvent { port, event } = match serde_json::from_slice(&frame.payload) {
            Ok(event) => event,
            Err(error) => {
                eprintln!("fend: invalid port event from guest: {error}");
                continue;
            }
        };
        match event.as_str() {
            "opened" if !listeners.contains_key(&port) => {
                match PortListener::start(cid, auth_token.clone(), port) {
                    Ok(listener) => {
                        eprintln!("fend: forwarding guest port {port} on http://127.0.0.1:{port}");
                        listeners.insert(port, listener);
                    }
                    Err(error) => {
                        eprintln!("fend: cannot forward guest port {port} to the host: {error}");
                    }
                }
            }
            "closed" if listeners.remove(&port).is_some() => {
                eprintln!("fend: stopped forwarding guest port {port}");
            }
            _ => {}
        }
    }
    Ok(())
}

fn relay_host_connection(cid: u32, auth_token: &str, port: u16, tcp: TcpStream) -> io::Result<()> {
    let preamble = wire::forward_preamble(auth_token, port)?;
    let mut vsock = VsockStream::connect(cid, wire::PORT_FORWARD)?;
    vsock.write_all(&preamble)?;
    relay(vsock, tcp)
}

/// Copy both ways until both sides are done. Each EOF is passed on as a
/// half-close: the guest's relay for this connection only ends once it sees one.
fn relay(mut vsock: VsockStream, mut tcp: TcpStream) -> io::Result<()> {
    let mut vsock_writer = vsock.try_clone()?;
    let mut tcp_reader = tcp.try_clone()?;

    let to_host = thread::spawn(move || {
        let _ = io::copy(&mut vsock, &mut tcp);
        let _ = tcp.shutdown(Shutdown::Write);
    });
    let to_guest = thread::spawn(move || {
        let _ = io::copy(&mut tcp_reader, &mut vsock_writer);
        let _ = vsock_writer.shutdown(Shutdown::Write);
    });
    let _ = to_host.join();
    let _ = to_guest.join();
    Ok(())
}

#[cfg(target_os = "linux")]
fn signal_loop(fd: OwnedFd, writer: &mut VsockStream, tty: bool, stop: Arc<AtomicBool>) {
    let mut info = std::mem::MaybeUninit::<libc::signalfd_siginfo>::uninit();

    while !stop.load(Ordering::SeqCst) {
        // SAFETY: info provides exactly the number of writable bytes passed.
        let rc = unsafe {
            libc::read(
                fd.as_raw_fd(),
                info.as_mut_ptr() as *mut libc::c_void,
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };

        if rc < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
                thread::sleep(SIGNAL_POLL_INTERVAL);
                continue;
            }
            break;
        }

        if rc as usize != std::mem::size_of::<libc::signalfd_siginfo>() {
            continue;
        }

        // SAFETY: read() filled in the whole struct.
        let info = unsafe { info.assume_init() };
        let signal = info.ssi_signo as i32;
        let sent = match signal {
            libc::SIGINT | libc::SIGTERM => send_signal(writer, signal),
            libc::SIGWINCH if tty => match current_window_size() {
                Some((rows, cols)) => send_window_size(writer, rows, cols),
                None => Ok(()),
            },
            _ => Ok(()),
        };
        if sent.is_err() {
            break;
        }
    }
}

#[cfg(target_os = "linux")]
fn send_signal(writer: &mut impl Write, signal: i32) -> io::Result<()> {
    let payload = serde_json::json!({
        "id": wire::COMMAND_ID,
        "signal": signal,
    });
    wire::write_frame(
        writer,
        wire::MESSAGE_FORWARD_SIGNAL,
        payload.to_string().as_bytes(),
    )
}

fn send_window_size(writer: &mut impl Write, rows: u16, cols: u16) -> io::Result<()> {
    let payload = serde_json::json!({
        "id": wire::COMMAND_ID,
        "rows": rows,
        "cols": cols,
    });
    wire::write_frame(
        writer,
        wire::MESSAGE_WINDOW_SIZE,
        payload.to_string().as_bytes(),
    )
}

fn current_window_size() -> Option<(u16, u16)> {
    let mut winsize = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: winsize is valid for writes for the duration of the call.
    let rc = unsafe { libc::ioctl(io::stdout().as_raw_fd(), libc::TIOCGWINSZ, &mut winsize) };
    (rc == 0 && winsize.ws_row > 0 && winsize.ws_col > 0)
        .then_some((winsize.ws_row, winsize.ws_col))
}

fn host_uses_tty() -> bool {
    use std::io::IsTerminal;
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

fn validate_config(config: &SmokeConfig) -> Result<(), SessionError> {
    if config.command.is_empty() {
        return Err(SessionError::InvalidConfig(
            "session command cannot be empty",
        ));
    }
    if config.timeout.is_zero() {
        return Err(SessionError::InvalidConfig(
            "session timeout must be greater than 0",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn zeroed_sigset() -> libc::sigset_t {
    // SAFETY: sigset_t is plain data for which all-zero is the empty set.
    unsafe { std::mem::zeroed() }
}

#[cfg(target_os = "linux")]
fn sigaddset(mask: &mut libc::sigset_t, signal: i32) -> io::Result<()> {
    // SAFETY: mask is an initialized sigset_t.
    if unsafe { libc::sigaddset(mask, signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixStream;

    struct Guest {
        replies: Cursor<Vec<u8>>,
        received: Vec<u8>,
    }

    impl Read for Guest {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.replies.read(buf)
        }
    }

    impl Write for Guest {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.received.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn start_with_reply(kind: u8) -> (Result<(), WireError>, Vec<u8>) {
        let mut replies = Vec::new();
        wire::write_frame(&mut replies, kind, b"").unwrap();
        let mut guest = Guest {
            replies: Cursor::new(replies),
            received: Vec::new(),
        };
        let result = start_command(&mut guest, &config(&["/bin/true"]), "secret", false);

        let mut received = Cursor::new(guest.received);
        let mut kinds = Vec::new();
        while let Ok(frame) = wire::read_frame(&mut received) {
            kinds.push(frame.kind);
        }
        (result, kinds)
    }

    fn config(command: &[&str]) -> SmokeConfig {
        SmokeConfig {
            cid: 42,
            port: wire::PORT_COMMAND,
            timeout: Duration::from_secs(1),
            max_output_bytes: 1024,
            cwd: "/workspace".to_string(),
            env: BTreeMap::new(),
            command: command.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn session_authenticates_before_sending_the_command() {
        let (result, sent) = start_with_reply(wire::MESSAGE_READY);
        result.unwrap();
        assert_eq!(sent, [wire::MESSAGE_AUTH, wire::MESSAGE_EXECUTE_COMMAND]);

        let (result, sent) = start_with_reply(wire::MESSAGE_EXIT_STATUS);
        assert!(result.is_err());
        assert_eq!(sent, [wire::MESSAGE_AUTH]);
    }

    /// Start a relay and return its far ends: the guest and the host client.
    fn start_relay() -> (UnixStream, TcpStream, JoinHandle<io::Result<()>>) {
        let (guest, vsock) = UnixStream::pair().unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (tcp, _) = listener.accept().unwrap();
        // A missing half-close should fail the test instead of hanging it.
        let timeout = Some(Duration::from_secs(5));
        guest.set_read_timeout(timeout).unwrap();
        client.set_read_timeout(timeout).unwrap();
        let handle = thread::spawn(move || relay(OwnedFd::from(vsock).into(), tcp));
        (guest, client, handle)
    }

    #[test]
    fn relay_passes_the_clients_half_close_on_to_the_guest() {
        let (mut guest, mut client, relay) = start_relay();
        let mut received = String::new();

        client.write_all(b"request").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        guest.read_to_string(&mut received).unwrap();
        assert_eq!(received, "request");

        // The other direction stays open for the response.
        guest.write_all(b"response").unwrap();
        drop(guest);
        received.clear();
        client.read_to_string(&mut received).unwrap();
        assert_eq!(received, "response");
        relay.join().unwrap().unwrap();
    }

    #[test]
    fn relay_passes_the_guests_half_close_on_to_the_client() {
        let (mut guest, mut client, relay) = start_relay();
        let mut received = String::new();

        guest.write_all(b"response").unwrap();
        guest.shutdown(Shutdown::Write).unwrap();
        client.read_to_string(&mut received).unwrap();
        assert_eq!(received, "response");

        client.write_all(b"late request").unwrap();
        drop(client);
        received.clear();
        guest.read_to_string(&mut received).unwrap();
        assert_eq!(received, "late request");
        relay.join().unwrap().unwrap();
    }

    #[test]
    fn session_rejects_empty_command() {
        let error = run_attached(&config(&[]), "secret", false).unwrap_err();
        assert!(error.to_string().contains("cannot be empty"));
    }
}
