//! Runs a guest command on the user's own terminal.
//!
//! Output, input, signals and window sizes are passed on, and optionally the
//! TCP ports that the guest listens on. If both standard input and output are a
//! terminal, the command gets a terminal too, and the host's is in raw mode
//! meanwhile: Ctrl-C then reaches the command as a key press.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::mem::MaybeUninit;
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::port_forward::{wait_readable, PortListener};
use crate::signals::{self, SignalCapture};
use crate::transport::{GuestAccess, GuestStream};
use crate::wire::{self, CommandEvent, OutputStream, PortEvent, WireError, COMMAND_ID};

const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The guest agent stops reading while a command ignores its input, and then
/// does not see signals either. This many interrupts within the given time end
/// the session without the guest's help.
const FORCED_END_INTERRUPTS: usize = 3;
const FORCED_END_WINDOW: Duration = Duration::from_secs(5);

/// How long a signal may wait for input that is being sent.
const SEND_SIGNAL_TIMEOUT: Duration = Duration::from_millis(500);

/// Ports forwarded at a time. The guest decides how many it opens.
const MAX_FORWARDED_PORTS: usize = 64;

/// What to run in the guest, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// Program and arguments.
    pub command: Vec<String>,
    /// Working directory in the guest.
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    /// How long the guest may take to boot, and then to start the session.
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionResult {
    pub exit_code: i32,
}

#[derive(Debug)]
pub enum SessionError {
    InvalidConfig(&'static str),
    Wire(WireError),
    StartupTimeout {
        timeout: Duration,
    },
    /// The connection to the guest ended before the command did.
    Disconnected,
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
            Self::Disconnected => write!(
                f,
                "the connection to the VM ended before the command finished"
            ),
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Wire(error) => Some(error),
            _ => None,
        }
    }
}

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

/// Run a command attached to this process's standard streams.
///
/// With `forward_ports`, every TCP port the guest listens on is available under
/// the same number on the host's loopback interface while the command runs.
///
/// Captures `SIGINT` and `SIGTERM`, so only one session can run at a time.
pub fn run_attached(
    guest: &GuestAccess,
    config: &SessionConfig,
    forward_ports: bool,
) -> Result<SessionResult, SessionError> {
    // Not `io::stdin()` itself: its buffer would hide input from poll().
    let input = File::from(io::stdin().as_fd().try_clone_to_owned()?);
    run(
        guest,
        config,
        forward_ports,
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        input,
        &mut io::stdout(),
        &mut io::stderr(),
    )
}

/// With `tty`, `input` has to be a terminal.
fn run(
    guest: &GuestAccess,
    config: &SessionConfig,
    forward_ports: bool,
    tty: bool,
    input: File,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<SessionResult, SessionError> {
    let Some((cmd, args)) = config.command.split_first() else {
        return Err(SessionError::InvalidConfig(
            "session command cannot be empty",
        ));
    };
    if config.timeout.is_zero() {
        return Err(SessionError::InvalidConfig(
            "session timeout must be greater than 0",
        ));
    }
    let command = GuestCommand {
        cmd,
        args,
        env: &config.env,
        cwd: &config.cwd,
        tty,
        window_size: if tty { window_size(&input) } else { None },
    };
    // Until the command runs, Ctrl-C ends this process as usual.
    let mut stream = command.start(guest, config.timeout)?;

    // Dropped in reverse order, so that the terminal is restored last.
    let _raw_mode = if tty {
        Some(TermiosGuard::make_raw(&input)?)
    } else {
        None
    };
    let _port_mirror = if forward_ports {
        PortMirror::start(guest, config.timeout, tty)
            .inspect_err(|error| notice(tty, format_args!("cannot forward ports: {error}")))
            .ok()
    } else {
        None
    };
    let _host_relay = HostRelay::start(&stream, input, tty)?;

    loop {
        let frame = wire::read_frame(&mut stream).map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => {
                SessionError::Disconnected
            }
            _ => error.into(),
        })?;
        match wire::parse_command_event(&frame)? {
            CommandEvent::Output { stream, data } => match stream {
                OutputStream::Stdout => write_output(stdout, &data)?,
                OutputStream::Stderr => write_output(stderr, &data)?,
            },
            CommandEvent::Exit { code } => return Ok(SessionResult { exit_code: code }),
        }
    }
}

fn write_output(output: &mut impl Write, data: &[u8]) -> io::Result<()> {
    output.write_all(data)?;
    output.flush()
}

/// Tell the user something. A terminal in raw mode needs the carriage return.
fn notice(tty: bool, message: fmt::Arguments<'_>) {
    let newline = if tty { "\r\n" } else { "\n" };
    let _ = write!(io::stderr(), "fend: {message}{newline}");
}

/// A command as the guest agent gets it.
pub(crate) struct GuestCommand<'a> {
    pub(crate) cmd: &'a str,
    pub(crate) args: &'a [String],
    pub(crate) env: &'a BTreeMap<String, String>,
    pub(crate) cwd: &'a str,
    pub(crate) tty: bool,
    /// Rows and columns of the terminal.
    pub(crate) window_size: Option<(u16, u16)>,
}

impl GuestCommand<'_> {
    /// Start the command, waiting up to `timeout` for the guest to boot. The
    /// guest ends the command when the returned connection is closed.
    pub(crate) fn start(
        &self,
        guest: &GuestAccess,
        timeout: Duration,
    ) -> Result<GuestStream, SessionError> {
        let mut stream = guest
            .transport
            .connect_with_retry(wire::PORT_COMMAND, timeout)?;
        stream.set_timeout(Some(timeout))?;
        self.send(&mut stream, &guest.auth_token)
            .map_err(|error| match error {
                WireError::Io(error) if wire::is_timeout(&error) => {
                    SessionError::StartupTimeout { timeout }
                }
                error => error.into(),
            })?;
        stream.set_timeout(None)?;
        Ok(stream)
    }

    fn send(&self, stream: &mut (impl Read + Write), auth_token: &str) -> Result<(), WireError> {
        wire::write_frame(stream, wire::MESSAGE_AUTH, &wire::auth_payload(auth_token))?;
        wire::read_ready(stream)?;
        let payload = wire::execute_payload(
            COMMAND_ID, self.cmd, self.args, self.env, self.cwd, self.tty,
        );
        wire::write_frame(stream, wire::MESSAGE_EXECUTE_COMMAND, &payload)?;
        if let Some((rows, cols)) = self.window_size {
            let payload = wire::window_size_payload(COMMAND_ID, rows, cols);
            wire::write_frame(stream, wire::MESSAGE_WINDOW_SIZE, &payload)?;
        }
        Ok(())
    }
}

fn window_size(terminal: &impl AsRawFd) -> Option<(u16, u16)> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `size` is valid for writes for the duration of the call.
    let rc = unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCGWINSZ, &mut size) };
    (rc == 0 && size.ws_row > 0 && size.ws_col > 0).then_some((size.ws_row, size.ws_col))
}

/// Keeps a terminal in raw mode. Dropping it, also during a panic, brings the
/// previous mode back.
struct TermiosGuard {
    terminal: File,
    previous: libc::termios,
}

impl TermiosGuard {
    fn make_raw(terminal: &File) -> io::Result<Self> {
        let terminal = terminal.try_clone()?;
        let mut previous = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `previous` is valid for writes for the duration of the call.
        if unsafe { libc::tcgetattr(terminal.as_raw_fd(), previous.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: tcgetattr() succeeded and filled it in.
        let previous = unsafe { previous.assume_init() };
        let mut raw = previous;
        // SAFETY: `raw` is an initialized termios.
        unsafe { libc::cfmakeraw(&mut raw) };
        set_termios(&terminal, &raw)?;
        Ok(Self { terminal, previous })
    }
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        let _ = set_termios(&self.terminal, &self.previous);
    }
}

fn set_termios(terminal: &File, termios: &libc::termios) -> io::Result<()> {
    // SAFETY: `termios` is initialized and outlives the call.
    if unsafe { libc::tcsetattr(terminal.as_raw_fd(), libc::TCSANOW, termios) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Passes input and signals of the host on to the command. Dropping it closes
/// the connection to the guest.
struct HostRelay {
    guest: GuestStream,
    /// Closing this end tells the threads to stop.
    alive: Option<UnixStream>,
    signals: Option<JoinHandle<()>>,
    _capture: SignalCapture,
}

impl HostRelay {
    fn start(guest: &GuestStream, input: File, tty: bool) -> io::Result<Self> {
        let mut captured = vec![libc::SIGINT, libc::SIGTERM];
        if tty {
            captured.push(libc::SIGWINCH);
        }
        let terminal = input.try_clone()?;
        // Frames of the two threads must not get mixed up.
        let writer = Arc::new(Mutex::new(guest.try_clone()?));
        let (alive, stopped) = UnixStream::pair()?;
        let mut relay = Self {
            guest: guest.try_clone()?,
            alive: Some(alive),
            signals: None,
            _capture: SignalCapture::start(&captured)?,
        };

        let signal_forwarder = SignalForwarder {
            writer: writer.clone(),
            guest: guest.try_clone()?,
            terminal: tty.then_some(terminal),
            interrupts: Vec::new(),
        };
        let signals_stopped = stopped.try_clone()?;
        relay.signals = Some(
            thread::Builder::new()
                .name("signals".to_string())
                .spawn(move || signal_forwarder.run(&signals_stopped))?,
        );
        // Never joined: on systems whose poll() does not support terminals, it
        // may be stuck in read().
        thread::Builder::new()
            .name("input".to_string())
            .spawn(move || forward_input(input, &stopped, &writer))?;
        Ok(relay)
    }
}

impl Drop for HostRelay {
    fn drop(&mut self) {
        self.alive = None;
        // Ends a write that the guest does not take.
        let _ = self.guest.shutdown(Shutdown::Both);
        if let Some(signals) = self.signals.take() {
            let _ = signals.join();
        }
    }
}

/// Send everything that can be read from `input`, and an empty frame at its
/// end, which closes the command's standard input.
fn forward_input(mut input: File, stopped: &UnixStream, writer: &Mutex<GuestStream>) {
    let mut buffer = [0u8; 8192];
    loop {
        match wait_readable([input.as_raw_fd(), stopped.as_raw_fd()], None) {
            Ok([_, true]) => return,
            Ok([false, false]) => continue,
            Ok([true, false]) | Err(_) => {}
        }
        let len = match input.read(&mut buffer) {
            Ok(len) => len,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            // For instance because the terminal is gone.
            Err(_) => 0,
        };
        let payload = wire::input_payload(COMMAND_ID, &buffer[..len]);
        let Ok(mut writer) = writer.lock() else {
            return;
        };
        let sent = wire::write_frame(&mut *writer, wire::MESSAGE_INPUT_DATA, &payload);
        if sent.is_err() || len == 0 {
            return;
        }
    }
}

struct SignalForwarder {
    writer: Arc<Mutex<GuestStream>>,
    /// The same connection, usable while `writer` is locked.
    guest: GuestStream,
    /// Whose size to report, if the command has a terminal.
    terminal: Option<File>,
    /// Times of the latest `SIGINT`s and `SIGTERM`s.
    interrupts: Vec<Instant>,
}

impl SignalForwarder {
    fn run(mut self, stopped: &UnixStream) {
        loop {
            match wait_readable([stopped.as_raw_fd()], Some(SIGNAL_POLL_INTERVAL)) {
                Ok([true]) | Err(_) => return,
                Ok([false]) => {}
            }
            for signal in [libc::SIGINT, libc::SIGTERM] {
                if signals::take(signal) {
                    if self.is_forced_end() {
                        let tty = self.terminal.is_some();
                        notice(tty, format_args!("the command does not end; giving up"));
                        let _ = self.guest.shutdown(Shutdown::Both);
                        return;
                    }
                    let payload = wire::signal_payload(COMMAND_ID, signal);
                    self.send(wire::MESSAGE_FORWARD_SIGNAL, &payload);
                }
            }
            if let Some(terminal) = &self.terminal {
                if signals::take(libc::SIGWINCH) {
                    if let Some((rows, cols)) = window_size(terminal) {
                        let payload = wire::window_size_payload(COMMAND_ID, rows, cols);
                        self.send(wire::MESSAGE_WINDOW_SIZE, &payload);
                    }
                }
            }
        }
    }

    /// Count an interrupt, and tell whether it is one too many.
    fn is_forced_end(&mut self) -> bool {
        self.interrupts
            .retain(|time| time.elapsed() < FORCED_END_WINDOW);
        self.interrupts.push(Instant::now());
        self.interrupts.len() >= FORCED_END_INTERRUPTS
    }

    /// Send a frame unless input blocks the connection for too long. If the
    /// connection is broken, whoever reads from it finds out.
    fn send(&self, kind: u8, payload: &[u8]) {
        let start = Instant::now();
        loop {
            match self.writer.try_lock() {
                Ok(mut writer) => {
                    let _ = wire::write_frame(&mut *writer, kind, payload);
                    return;
                }
                Err(TryLockError::WouldBlock) if start.elapsed() < SEND_SIGNAL_TIMEOUT => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return,
            }
        }
    }
}

/// Mirrors the guest's listening ports on the host until dropped.
struct PortMirror {
    events: GuestStream,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PortMirror {
    fn start(guest: &GuestAccess, timeout: Duration, tty: bool) -> io::Result<Self> {
        let mut events = guest.transport.connect(wire::PORT_EVENTS)?;
        events.set_timeout(Some(timeout))?;
        wire::write_frame(
            &mut events,
            wire::MESSAGE_AUTH,
            &wire::auth_payload(&guest.auth_token),
        )?;
        events.set_timeout(None)?;

        let stopping = Arc::new(AtomicBool::new(false));
        let mut reader = events.try_clone()?;
        let thread = thread::Builder::new().name("ports".to_string()).spawn({
            let guest = guest.clone();
            let stopping = stopping.clone();
            move || {
                let error = mirror_ports(&mut reader, &guest, tty);
                if !stopping.load(Ordering::SeqCst) {
                    notice(tty, format_args!("port forwarding stopped: {error}"));
                }
            }
        })?;
        Ok(Self {
            events,
            stopping,
            thread: Some(thread),
        })
    }
}

impl Drop for PortMirror {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        let _ = self.events.shutdown(Shutdown::Both);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Follow port events until reading them fails. All ports are closed then.
fn mirror_ports(events: &mut impl Read, guest: &GuestAccess, tty: bool) -> io::Error {
    let mut listeners = BTreeMap::<u16, PortListener>::new();
    loop {
        let frame = match wire::read_frame(events) {
            Ok(frame) => frame,
            Err(error) => return error,
        };
        if frame.kind != wire::MESSAGE_PORT_EVENT {
            continue;
        }
        let PortEvent { port, event } = match serde_json::from_slice(&frame.payload) {
            Ok(event) => event,
            Err(error) => return error.into(),
        };
        match event.as_str() {
            "opened" if !listeners.contains_key(&port) => {
                if listeners.len() >= MAX_FORWARDED_PORTS {
                    notice(
                        tty,
                        format_args!("not forwarding guest port {port}: too many ports"),
                    );
                    continue;
                }
                match PortListener::bind(guest.clone(), port, port) {
                    Ok(listener) => {
                        notice(
                            tty,
                            format_args!("forwarding guest port {port} on http://127.0.0.1:{port}"),
                        );
                        listeners.insert(port, listener);
                    }
                    Err(error) => notice(
                        tty,
                        format_args!("cannot forward guest port {port} to the host: {error}"),
                    ),
                }
            }
            "closed" if listeners.remove(&port).is_some() => {
                notice(tty, format_args!("stopped forwarding guest port {port}"));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::GuestTransport;
    use crate::wire::Frame;
    use std::net::{Ipv4Addr, TcpListener, TcpStream};
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::MutexGuard;

    const TIMEOUT: Duration = Duration::from_secs(10);

    /// Signals belong to the whole process, so sessions run one at a time.
    fn one_session() -> MutexGuard<'static, ()> {
        static SESSION: Mutex<()> = Mutex::new(());
        SESSION
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    struct Guest {
        access: GuestAccess,
        socket: PathBuf,
    }

    impl Guest {
        /// A guest that calls `serve` with every connection and its port.
        fn start(name: &str, serve: impl Fn(u32, UnixStream) + Send + Sync + 'static) -> Self {
            let socket = PathBuf::from(format!(
                "/tmp/fend-core-session-{name}-{}.sock",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&socket);
            let listener = UnixListener::bind(&socket).unwrap();
            let serve = Arc::new(serve);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    let serve = serve.clone();
                    thread::spawn(move || {
                        let mut port = [0u8; 4];
                        stream.read_exact(&mut port).unwrap();
                        stream.write_all(&[0]).unwrap();
                        serve(u32::from_be_bytes(port), stream);
                    });
                }
            });
            let transport = GuestTransport::UnixBridge {
                socket_path: socket.clone(),
            };
            let auth_token = "ab".repeat(32);
            Self {
                access: GuestAccess {
                    transport,
                    auth_token,
                },
                socket,
            }
        }
    }

    impl Drop for Guest {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket);
        }
    }

    /// The agent's part up to the command, which is returned.
    fn accept_command(stream: &mut UnixStream) -> serde_json::Value {
        assert_eq!(wire::read_frame(stream).unwrap().kind, wire::MESSAGE_AUTH);
        wire::write_frame(stream, wire::MESSAGE_READY, b"{}").unwrap();
        let command = wire::read_frame(stream).unwrap();
        assert_eq!(command.kind, wire::MESSAGE_EXECUTE_COMMAND);
        json(&command)
    }

    fn json(frame: &Frame) -> serde_json::Value {
        serde_json::from_slice(&frame.payload).unwrap()
    }

    fn input_of(frame: &Frame) -> Vec<u8> {
        assert_eq!(frame.kind, wire::MESSAGE_INPUT_DATA);
        wire::base64_decode(json(frame)["data"].as_str().unwrap()).unwrap()
    }

    fn send_output(stream: &mut UnixStream, name: &str, data: &[u8]) {
        let data = wire::base64_encode(data);
        let payload = serde_json::json!({"id": 1, "stream": name, "data": data}).to_string();
        wire::write_frame(stream, wire::MESSAGE_OUTPUT_DATA, payload.as_bytes()).unwrap();
    }

    fn send_exit(stream: &mut UnixStream, code: i32) {
        let payload = serde_json::json!({"id": 1, "code": code}).to_string();
        wire::write_frame(stream, wire::MESSAGE_EXIT_STATUS, payload.as_bytes()).unwrap();
    }

    fn config(command: &[&str]) -> SessionConfig {
        SessionConfig {
            command: command.iter().map(ToString::to_string).collect(),
            cwd: "/workspace".to_string(),
            env: BTreeMap::new(),
            timeout: TIMEOUT,
        }
    }

    /// A pipe-like input whose other end is returned.
    fn input() -> (File, UnixStream) {
        let (input, writer) = UnixStream::pair().unwrap();
        (File::from(OwnedFd::from(input)), writer)
    }

    #[test]
    fn piped_input_and_its_end_reach_the_command() {
        let _session = one_session();
        let guest = Guest::start("piped", |_, mut stream| {
            let command = accept_command(&mut stream);
            assert_eq!(command["tty"], false);
            let mut received = Vec::new();
            loop {
                let data = input_of(&wire::read_frame(&mut stream).unwrap());
                if data.is_empty() {
                    break;
                }
                received.extend(data);
            }
            send_output(&mut stream, "stdout", &received);
            send_output(&mut stream, "stderr", b"warning");
            send_exit(&mut stream, 7);
        });
        let (input, mut writer) = input();
        writer.write_all(b"some input").unwrap();
        drop(writer);

        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result = run(
            &guest.access,
            &config(&["cat", "-"]),
            false,
            false,
            input,
            &mut stdout,
            &mut stderr,
        );

        assert_eq!(result.unwrap().exit_code, 7);
        assert_eq!(stdout, b"some input");
        assert_eq!(stderr, b"warning");
    }

    #[test]
    fn session_ends_with_the_command_while_input_stays_open() {
        let _session = one_session();
        let guest = Guest::start("open-input", |_, mut stream| {
            accept_command(&mut stream);
            send_exit(&mut stream, 0);
        });
        let (input, _writer) = input();
        let result = run(
            &guest.access,
            &config(&["true"]),
            false,
            false,
            input,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(result.unwrap().exit_code, 0);
    }

    #[test]
    fn lost_guest_is_an_error() {
        let _session = one_session();
        let guest = Guest::start("lost", |_, mut stream| {
            accept_command(&mut stream);
        });
        let (input, _writer) = input();
        let error = run(
            &guest.access,
            &config(&["true"]),
            false,
            false,
            input,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(error, SessionError::Disconnected), "{error}");
    }

    #[test]
    fn signals_are_forwarded_and_repeated_ones_end_the_session() {
        let _session = one_session();
        let guest = Guest::start("signals", |_, mut stream| {
            accept_command(&mut stream);
            for expected in [libc::SIGTERM, libc::SIGINT] {
                // SAFETY: raise() has no memory-safety requirements. The
                // session has captured the signals by the time output arrives.
                send_output(&mut stream, "stdout", b"ready");
                thread::sleep(SIGNAL_POLL_INTERVAL * 4);
                unsafe { libc::raise(expected) };
                let frame = wire::read_frame(&mut stream).unwrap();
                assert_eq!(frame.kind, wire::MESSAGE_FORWARD_SIGNAL);
                assert_eq!(json(&frame)["signal"], expected);
            }
            // The command ignores both, and the third ends the session.
            unsafe { libc::raise(libc::SIGINT) };
            assert!(wire::read_frame(&mut stream).is_err());
        });
        let (input, _writer) = input();
        let error = run(
            &guest.access,
            &config(&["sleep", "60"]),
            false,
            false,
            input,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(matches!(error, SessionError::Disconnected), "{error}");
    }

    /// The terminal's two ends: what a terminal emulator holds, and a shell.
    fn open_terminal(rows: u16, cols: u16) -> (File, File) {
        let (mut master, mut slave) = (-1, -1);
        let mut size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: the pointers are valid or null, as openpty() permits.
        unsafe {
            let rc = libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                // Whether this has to be `mut` depends on the system.
                &raw mut size,
            );
            assert_eq!(rc, 0);
            (File::from_raw_fd(master), File::from_raw_fd(slave))
        }
    }

    fn is_raw(terminal: &File) -> bool {
        let mut termios = MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `termios` is valid for writes and only read on success.
        let termios = unsafe {
            assert_eq!(
                libc::tcgetattr(terminal.as_raw_fd(), termios.as_mut_ptr()),
                0
            );
            termios.assume_init()
        };
        termios.c_lflag & (libc::ICANON | libc::ISIG | libc::ECHO) == 0
    }

    #[test]
    fn terminal_is_raw_during_the_session_and_resizes_are_passed_on() {
        let _session = one_session();
        let (mut keyboard, terminal) = open_terminal(24, 80);
        let resized = terminal.try_clone().unwrap();
        let guest = Guest::start("terminal", move |_, mut stream| {
            assert_eq!(accept_command(&mut stream)["tty"], true);
            let size = wire::read_frame(&mut stream).unwrap();
            assert_eq!(size.kind, wire::MESSAGE_WINDOW_SIZE);
            assert_eq!(json(&size)["rows"], 24);
            assert_eq!(json(&size)["cols"], 80);

            // Without Enter: input is not held back until the end of a line.
            assert_eq!(input_of(&wire::read_frame(&mut stream).unwrap()), b"\x03");
            assert!(is_raw(&resized));

            let size = libc::winsize {
                ws_row: 50,
                ws_col: 132,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: `size` outlives the call; raise() is always safe.
            unsafe {
                assert_eq!(libc::ioctl(resized.as_raw_fd(), libc::TIOCSWINSZ, &size), 0);
                libc::raise(libc::SIGWINCH);
            }
            let size = wire::read_frame(&mut stream).unwrap();
            assert_eq!(size.kind, wire::MESSAGE_WINDOW_SIZE);
            assert_eq!(json(&size)["rows"], 50);
            assert_eq!(json(&size)["cols"], 132);
            send_exit(&mut stream, 0);
        });

        let input = terminal.try_clone().unwrap();
        let session = thread::spawn(move || {
            run(
                &guest.access,
                &config(&["bash"]),
                false,
                true,
                input,
                &mut Vec::new(),
                &mut Vec::new(),
            )
        });
        // In cooked mode, this would be a signal instead of input.
        let deadline = Instant::now() + TIMEOUT;
        while !is_raw(&terminal) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        // The signals are captured right after that.
        thread::sleep(Duration::from_millis(100));
        keyboard.write_all(b"\x03").unwrap();

        assert_eq!(session.join().unwrap().unwrap().exit_code, 0);
        assert!(!is_raw(&terminal));
    }

    #[test]
    fn terminal_mode_is_restored_after_a_panic() {
        let (_keyboard, terminal) = open_terminal(24, 80);
        let shared = terminal.try_clone().unwrap();
        let panicked = thread::spawn(move || {
            let _guard = TermiosGuard::make_raw(&shared).unwrap();
            assert!(is_raw(&shared));
            std::panic::resume_unwind(Box::new(()));
        });
        assert!(panicked.join().is_err());
        assert!(!is_raw(&terminal));
        assert!(TermiosGuard::make_raw(&input().0).is_err());
    }

    #[test]
    fn guest_ports_are_mirrored_until_they_close() {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (close_port, close_requested) = std::sync::mpsc::channel::<()>();
        let close_requested = Mutex::new(close_requested);
        let guest = Guest::start("ports", move |guest_port, mut stream| match guest_port {
            wire::PORT_EVENTS => {
                let auth = wire::read_frame(&mut stream).unwrap();
                assert_eq!(auth.kind, wire::MESSAGE_AUTH);
                let mut send = |event: &str| {
                    let payload = serde_json::json!({"port": port, "event": event}).to_string();
                    wire::write_frame(&mut stream, wire::MESSAGE_PORT_EVENT, payload.as_bytes())
                        .unwrap();
                };
                send("opened");
                close_requested.lock().unwrap().recv().unwrap();
                send("closed");
                let _ = stream.read(&mut [0u8; 1]);
            }
            wire::PORT_FORWARD => {
                stream.read_exact(&mut [0u8; 66]).unwrap();
                stream.write_all(b"hello").unwrap();
            }
            other => panic!("unexpected port {other}"),
        });

        let mirror = PortMirror::start(&guest.access, TIMEOUT, false).unwrap();
        let connect = || TcpStream::connect((Ipv4Addr::LOCALHOST, port));
        let wait_until = |condition: &dyn Fn() -> bool| {
            let deadline = Instant::now() + TIMEOUT;
            while !condition() {
                assert!(Instant::now() < deadline);
                thread::sleep(Duration::from_millis(5));
            }
        };
        wait_until(&|| connect().is_ok());
        let mut received = String::new();
        connect().unwrap().read_to_string(&mut received).unwrap();
        assert_eq!(received, "hello");

        close_port.send(()).unwrap();
        wait_until(&|| connect().is_err());
        drop(mirror);
    }

    #[test]
    fn unusable_configurations_are_rejected() {
        let guest = GuestAccess {
            transport: GuestTransport::UnixBridge {
                socket_path: "/nonexistent".into(),
            },
            auth_token: String::new(),
        };
        let no_timeout = SessionConfig {
            timeout: Duration::ZERO,
            ..config(&["true"])
        };
        for (config, expected) in [(config(&[]), "cannot be empty"), (no_timeout, "timeout")] {
            let error = run_attached(&guest, &config, false).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
