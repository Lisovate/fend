//! Connections from the host to the ports a guest listens on.
//!
//! Linux hosts reach a guest directly over `AF_VSOCK`. On macOS only the
//! process that owns the VM can do that, so `fend-vz-helper` listens on a Unix
//! socket and relays: the host names the guest port as a big-endian `u32`, and
//! the helper answers with `0x00`, or with `0x01`, a big-endian `u16` length
//! and an error message. After `0x00` the connection is the guest's.

use std::fmt;
#[cfg(target_os = "linux")]
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

const RETRY_INTERVAL: Duration = Duration::from_millis(250);

/// How long the bridge may take to answer. The helper itself gives the guest
/// 10 seconds to accept a connection.
const BRIDGE_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
const BRIDGE_OK: u8 = 0x00;
const BRIDGE_ERROR: u8 = 0x01;

/// How to reach a running guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GuestTransport {
    /// Native vsock to a guest with this context ID. Linux hosts only.
    LinuxVsock { cid: u32 },
    /// The bridge socket of the `fend-vz-helper` that runs the guest.
    UnixBridge { socket_path: PathBuf },
}

/// How to reach a guest's agent, and the secret it asks for.
#[derive(Clone, PartialEq, Eq)]
pub struct GuestAccess {
    pub transport: GuestTransport,
    pub auth_token: String,
}

// Leaves out the auth token so it cannot end up in logs.
impl fmt::Debug for GuestAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestAccess")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for GuestTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LinuxVsock { cid } => write!(f, "vsock cid {cid}"),
            Self::UnixBridge { socket_path } => write!(f, "bridge {}", socket_path.display()),
        }
    }
}

impl GuestTransport {
    /// Connect to the guest's vsock `port`.
    pub fn connect(&self, port: u32) -> io::Result<GuestStream> {
        self.connect_within(port, BRIDGE_REPLY_TIMEOUT)
    }

    /// Like [`connect`](Self::connect), but retry while the guest is booting.
    pub fn connect_with_retry(&self, port: u32, timeout: Duration) -> io::Result<GuestStream> {
        let start = Instant::now();
        retry_connect(
            timeout,
            || start.elapsed(),
            |remaining| {
                let bridge_timeout = remaining.clamp(RETRY_INTERVAL, BRIDGE_REPLY_TIMEOUT);
                self.connect_within(port, bridge_timeout)
            },
            std::thread::sleep,
        )
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot connect to the guest agent on {self} port {port} within {}s: {error}",
                    timeout.as_secs()
                ),
            )
        })
    }

    fn connect_within(&self, port: u32, bridge_timeout: Duration) -> io::Result<GuestStream> {
        // VMADDR_PORT_ANY and port 0 are not ports a guest can listen on.
        if port == 0 || port == u32::MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid guest port {port}"),
            ));
        }
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxVsock { cid } => VsockStream::connect(*cid, port).map(GuestStream::Vsock),
            #[cfg(not(target_os = "linux"))]
            Self::LinuxVsock { .. } => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "vsock is only supported on Linux hosts",
            )),
            Self::UnixBridge { socket_path } => {
                connect_bridge(socket_path, port, bridge_timeout).map(GuestStream::Unix)
            }
        }
    }
}

fn connect_bridge(socket_path: &Path, port: u32, timeout: Duration) -> io::Result<UnixStream> {
    let mut stream = UnixStream::connect(socket_path)?;
    set_unix_timeout(&stream, Some(timeout))?;
    stream.write_all(&port.to_be_bytes())?;
    read_bridge_reply(&mut stream)?;
    set_unix_timeout(&stream, None)?;
    Ok(stream)
}

/// Read the bridge's answer and not a byte more: what follows is guest data.
fn read_bridge_reply(reader: &mut impl Read) -> io::Result<()> {
    let mut status = [0u8; 1];
    reader.read_exact(&mut status)?;
    match status[0] {
        BRIDGE_OK => Ok(()),
        BRIDGE_ERROR => {
            let mut len = [0u8; 2];
            reader.read_exact(&mut len)?;
            let mut message = vec![0u8; u16::from_be_bytes(len).into()];
            reader.read_exact(&mut message)?;
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                String::from_utf8_lossy(&message).into_owned(),
            ))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the VM helper sent an unknown reply {other:#04x}"),
        )),
    }
}

/// Call `connect` with the time that is left until it succeeds, fails for good
/// or `timeout` has passed. It is called at least once.
fn retry_connect<S>(
    timeout: Duration,
    mut elapsed: impl FnMut() -> Duration,
    mut connect: impl FnMut(Duration) -> io::Result<S>,
    mut sleep: impl FnMut(Duration),
) -> io::Result<S> {
    loop {
        match connect(timeout.saturating_sub(elapsed())) {
            Err(error)
                if is_worth_retrying(&error)
                    && elapsed().saturating_add(RETRY_INTERVAL) <= timeout =>
            {
                sleep(RETRY_INTERVAL);
            }
            result => return result,
        }
    }
}

fn is_worth_retrying(error: &io::Error) -> bool {
    !matches!(
        error.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
    )
}

/// An established connection to a guest port.
#[derive(Debug)]
pub enum GuestStream {
    #[cfg(target_os = "linux")]
    Vsock(VsockStream),
    Unix(UnixStream),
}

impl GuestStream {
    /// Another handle to the same connection.
    pub fn try_clone(&self) -> io::Result<Self> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => stream.try_clone().map(Self::Vsock),
            Self::Unix(stream) => stream.try_clone().map(Self::Unix),
        }
    }

    /// Close one or both directions for every clone of this stream.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => stream.shutdown(how),
            Self::Unix(stream) => stream.shutdown(how),
        }
    }

    /// Bound both reads and writes; `None` blocks indefinitely.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => stream.set_timeout(timeout),
            Self::Unix(stream) => set_unix_timeout(stream, timeout),
        }
    }
}

/// For instance one end of a socket pair whose other end stands in for a guest.
impl From<UnixStream> for GuestStream {
    fn from(stream: UnixStream) -> Self {
        Self::Unix(stream)
    }
}

impl Read for GuestStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => stream.read(buf),
            Self::Unix(stream) => stream.read(buf),
        }
    }
}

impl Write for GuestStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => stream.write(buf),
            Self::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(stream) => stream.flush(),
            Self::Unix(stream) => stream.flush(),
        }
    }
}

fn set_unix_timeout(stream: &UnixStream, timeout: Option<Duration>) -> io::Result<()> {
    // A zero timeout is an error for the standard library.
    let timeout = timeout.map(|timeout| timeout.max(Duration::from_micros(1)));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)
}

/// A connected `AF_VSOCK` stream socket.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct VsockStream {
    file: File,
}

#[cfg(target_os = "linux")]
impl VsockStream {
    pub fn connect(cid: u32, port: u32) -> io::Result<Self> {
        // SAFETY: socket() returns either a fresh owned fd or -1 with errno set.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd was just returned by socket() and is owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let addr = libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as libc::sa_family_t,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_zero: [0; 4],
        };
        // SAFETY: addr is a valid sockaddr_vm for the duration of the call.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file: File::from(fd),
        })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
        })
    }

    /// Close one or both directions for every clone of this stream.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        let how = match how {
            Shutdown::Read => libc::SHUT_RD,
            Shutdown::Write => libc::SHUT_WR,
            Shutdown::Both => libc::SHUT_RDWR,
        };
        // SAFETY: shutdown() only needs a live fd, which `file` owns.
        if unsafe { libc::shutdown(self.file.as_raw_fd(), how) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Bound both reads and writes; `None` blocks indefinitely.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        let timeval = duration_to_timeval(timeout);
        for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            // SAFETY: timeval outlives the call and the fd is a live socket.
            let rc = unsafe {
                libc::setsockopt(
                    self.file.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&raw const timeval).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

#[cfg(target_os = "linux")]
impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(target_os = "linux")]
fn duration_to_timeval(timeout: Option<Duration>) -> libc::timeval {
    let Some(timeout) = timeout else {
        return libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
    };

    // An all-zero timeval means "no timeout", so round tiny durations up.
    let micros = timeout.as_micros().max(1);
    let seconds = i64::try_from(micros / 1_000_000).unwrap_or(i64::MAX);
    libc::timeval {
        tv_sec: seconds as _,
        tv_usec: (micros % 1_000_000) as _,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::net::UnixListener;
    use std::thread::JoinHandle;

    /// A bridge that answers one connection with `reply`, then echoes one byte
    /// back, and returns the four bytes it was asked for.
    fn bridge(name: &str, reply: &'static [u8]) -> (GuestTransport, JoinHandle<[u8; 4]>) {
        let socket_path = std::env::temp_dir().join(format!(
            "fend-core-bridge-{name}-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).unwrap();
        let path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            std::fs::remove_file(path).unwrap();
            let mut request = [0u8; 4];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(reply).unwrap();
            let mut byte = [0u8; 1];
            if stream.read_exact(&mut byte).is_ok() {
                stream.write_all(&byte).unwrap();
            }
            request
        });
        (GuestTransport::UnixBridge { socket_path }, server)
    }

    #[test]
    fn transports_have_a_stable_json_form() {
        for (transport, json) in [
            (
                GuestTransport::LinuxVsock { cid: 42 },
                r#"{"kind":"linux_vsock","cid":42}"#,
            ),
            (
                GuestTransport::UnixBridge {
                    socket_path: "/run/vsock.sock".into(),
                },
                r#"{"kind":"unix_bridge","socket_path":"/run/vsock.sock"}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&transport).unwrap(), json);
            assert_eq!(
                serde_json::from_str::<GuestTransport>(json).unwrap(),
                transport
            );
        }
    }

    #[test]
    fn bridge_is_asked_for_a_big_endian_port_and_becomes_the_guest_stream() {
        let (transport, server) = bridge("ok", &[0x00, b'g']);

        let mut stream = transport.connect(1025).unwrap();
        let mut writer = stream.try_clone().unwrap();
        writer.write_all(b"x").unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();

        assert_eq!(received, b"gx");
        assert_eq!(server.join().unwrap(), [0, 0, 4, 1]);
    }

    #[test]
    fn bridge_errors_are_reported() {
        let (transport, server) = bridge("error", b"\x01\x00\x07refused");
        let error = transport.connect(1024).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(error.to_string(), "refused");
        server.join().unwrap();

        let (transport, server) = bridge("unknown", b"\x02");
        let error = transport.connect(1024).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();

        let truncated = read_bridge_reply(&mut b"\x01\x00\x07ref".as_slice()).unwrap_err();
        assert_eq!(truncated.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn reserved_ports_are_rejected_without_retrying() {
        let transport = GuestTransport::UnixBridge {
            socket_path: "/nonexistent".into(),
        };
        for port in [0, u32::MAX] {
            let error = transport
                .connect_with_retry(port, Duration::from_secs(60))
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn timeouts_apply_to_reads_and_zero_is_not_infinite() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        let mut stream = GuestStream::from(stream);
        for timeout in [Duration::from_millis(1), Duration::ZERO] {
            stream.set_timeout(Some(timeout)).unwrap();
            let error = stream.read(&mut [0u8; 1]).unwrap_err();
            assert!(matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ));
        }
        stream.set_timeout(None).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn vsock_timeouts_never_round_down_to_infinite() {
        let parts = |timeout| {
            let timeval = duration_to_timeval(timeout);
            (timeval.tv_sec, timeval.tv_usec)
        };
        assert_eq!(parts(None), (0, 0));
        assert_eq!(parts(Some(Duration::from_nanos(1))), (0, 1));
        assert_eq!(parts(Some(Duration::from_millis(1500))), (1, 500_000));
    }

    #[test]
    fn connecting_retries_until_the_guest_is_up() {
        let clock = Cell::new(Duration::ZERO);
        let mut failures = 2;

        let connected = retry_connect(
            RETRY_INTERVAL * 2,
            || clock.get(),
            |_| {
                if failures == 0 {
                    return Ok("connected");
                }
                failures -= 1;
                Err(io::Error::from(io::ErrorKind::ConnectionReset))
            },
            |duration| clock.set(clock.get() + duration),
        );

        assert_eq!(connected.unwrap(), "connected");
        assert_eq!(clock.get(), RETRY_INTERVAL * 2);
    }

    #[test]
    fn connecting_gives_up_after_the_timeout_or_on_permanent_errors() {
        for (kind, expected_attempts) in [
            (io::ErrorKind::ConnectionReset, 3),
            (io::ErrorKind::Unsupported, 1),
        ] {
            let clock = Cell::new(Duration::ZERO);
            let mut attempts = 0;
            let error = retry_connect(
                RETRY_INTERVAL * 2,
                || clock.get(),
                |_| -> io::Result<()> {
                    attempts += 1;
                    Err(io::Error::from(kind))
                },
                |duration| clock.set(clock.get() + duration),
            )
            .unwrap_err();

            assert_eq!(error.kind(), kind);
            assert_eq!(attempts, expected_attempts);
        }
    }

    #[test]
    fn slow_attempts_count_towards_the_timeout() {
        let clock = Cell::new(Duration::ZERO);
        let mut budgets = Vec::new();

        let result = retry_connect(
            Duration::from_secs(12),
            || clock.get(),
            |remaining| -> io::Result<()> {
                budgets.push(remaining);
                clock.set(clock.get() + remaining.min(Duration::from_secs(10)));
                Err(io::Error::from(io::ErrorKind::TimedOut))
            },
            |duration| clock.set(clock.get() + duration),
        );

        assert!(result.is_err());
        assert_eq!(budgets, [12_000, 1_750].map(Duration::from_millis));
    }
}
