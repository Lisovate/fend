//! Host side of the vsock protocol spoken by the guest agent.
//!
//! Frames are `[type: u8][payload length: u32 BE][payload]` with JSON payloads.
//! Connections to the command and port-event ports start with an `Auth` frame;
//! port-forward connections start with a fixed-size binary preamble instead.

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use serde::Deserialize;

use crate::auth;

pub const PORT_COMMAND: u32 = 1024;
pub const PORT_EVENTS: u32 = 1025;
pub const PORT_FORWARD: u32 = 1026;

pub const MESSAGE_EXECUTE_COMMAND: u8 = 1;
pub const MESSAGE_FORWARD_SIGNAL: u8 = 2;
pub const MESSAGE_OUTPUT_DATA: u8 = 3;
pub const MESSAGE_EXIT_STATUS: u8 = 4;
pub const MESSAGE_PORT_EVENT: u8 = 5;
pub const MESSAGE_READY: u8 = 6;
pub const MESSAGE_WINDOW_SIZE: u8 = 8;
pub const MESSAGE_AUTH: u8 = 15;

/// Each connection runs exactly one command, so its id is fixed.
pub const COMMAND_ID: u64 = 1;
const RETRY_INTERVAL: Duration = Duration::from_millis(250);

const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
const FORWARD_PREAMBLE_LEN: usize = auth::TOKEN_HEX_LEN + 2;

#[derive(Debug)]
pub enum WireError {
    Io(io::Error),
    Json(serde_json::Error),
    Protocol(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Json(error) => write!(f, "{error}"),
            Self::Protocol(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<io::Error> for WireError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for WireError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[derive(Debug)]
pub struct Frame {
    pub kind: u8,
    pub payload: Vec<u8>,
}

/// Which guest stream a chunk of output belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// A frame the guest may send while a command is running.
#[derive(Debug, PartialEq, Eq)]
pub enum CommandEvent {
    Output { stream: OutputStream, data: Vec<u8> },
    Exit { code: i32 },
}

#[derive(Debug, Deserialize)]
pub struct PortEvent {
    pub port: u16,
    pub event: String,
}

#[derive(Deserialize)]
struct OutputData {
    id: u64,
    stream: String,
    data: String,
}

#[derive(Deserialize)]
struct ExitStatus {
    id: u64,
    code: i32,
}

pub fn read_frame(reader: &mut impl Read) -> io::Result<Frame> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "payload too large",
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Frame {
        kind: header[0],
        payload,
    })
}

pub fn write_frame(writer: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()
}

pub fn auth_payload(token: &str) -> Vec<u8> {
    serde_json::json!({ "token": token })
        .to_string()
        .into_bytes()
}

/// Preamble for a port-forward connection: the 64 hex token bytes followed by
/// the big-endian guest port.
pub fn forward_preamble(token: &str, port: u16) -> io::Result<[u8; FORWARD_PREAMBLE_LEN]> {
    if !auth::is_token(token) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "malformed guest auth token",
        ));
    }
    let mut preamble = [0u8; FORWARD_PREAMBLE_LEN];
    preamble[..auth::TOKEN_HEX_LEN].copy_from_slice(token.as_bytes());
    preamble[auth::TOKEN_HEX_LEN..].copy_from_slice(&port.to_be_bytes());
    Ok(preamble)
}

/// Wait for the guest agent to accept an authenticated connection.
pub fn read_ready(reader: &mut impl Read) -> Result<(), WireError> {
    let frame = read_frame(reader).map_err(|error| match error.kind() {
        io::ErrorKind::UnexpectedEof => WireError::Protocol(
            "guest agent refused the connection; if the runtime was built by an \
             older fend, update it with `fend setup --rebuild-rootfs`"
                .to_string(),
        ),
        _ => WireError::Io(error),
    })?;
    if frame.kind == MESSAGE_READY {
        Ok(())
    } else {
        Err(WireError::Protocol(format!(
            "expected Ready frame, got type {}",
            frame.kind
        )))
    }
}

pub fn parse_command_event(frame: &Frame) -> Result<CommandEvent, WireError> {
    match frame.kind {
        MESSAGE_OUTPUT_DATA => {
            let output: OutputData = serde_json::from_slice(&frame.payload)?;
            ensure_command_id(output.id)?;
            let stream = match output.stream.as_str() {
                "stdout" => OutputStream::Stdout,
                "stderr" => OutputStream::Stderr,
                other => {
                    return Err(WireError::Protocol(format!(
                        "unknown output stream {other:?}"
                    )));
                }
            };
            let data = base64_decode(&output.data)
                .ok_or_else(|| WireError::Protocol("guest sent invalid base64".to_string()))?;
            Ok(CommandEvent::Output { stream, data })
        }
        MESSAGE_EXIT_STATUS => {
            let status: ExitStatus = serde_json::from_slice(&frame.payload)?;
            ensure_command_id(status.id)?;
            Ok(CommandEvent::Exit { code: status.code })
        }
        other => Err(WireError::Protocol(format!(
            "unexpected frame type {other}"
        ))),
    }
}

fn ensure_command_id(id: u64) -> Result<(), WireError> {
    if id == COMMAND_ID {
        Ok(())
    } else {
        Err(WireError::Protocol(format!(
            "guest replied for unexpected command id {id}"
        )))
    }
}

/// Connect to a guest port, retrying while the guest is still booting.
pub fn connect_with_retry(cid: u32, port: u32, timeout: Duration) -> io::Result<VsockStream> {
    retry_connect(
        timeout,
        || VsockStream::connect(cid, port),
        std::thread::sleep,
    )
    .map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "cannot connect to the guest agent on vsock cid {cid} port {port} within {}s: {error}",
                timeout.as_secs()
            ),
        )
    })
}

fn retry_connect<S>(
    timeout: Duration,
    mut connect: impl FnMut() -> io::Result<S>,
    mut sleep: impl FnMut(Duration),
) -> io::Result<S> {
    let mut retries = connection_attempts(timeout) - 1;
    loop {
        match connect() {
            Err(error) if retries > 0 && error.kind() != io::ErrorKind::Unsupported => {
                retries -= 1;
                sleep(RETRY_INTERVAL);
            }
            result => return result,
        }
    }
}

/// Number of connection attempts, spaced [`RETRY_INTERVAL`] apart, that fit in
/// `timeout`.
fn connection_attempts(timeout: Duration) -> usize {
    let attempts = timeout.as_millis() / RETRY_INTERVAL.as_millis() + 1;
    usize::try_from(attempts).unwrap_or(usize::MAX)
}

pub fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

pub struct VsockStream {
    file: File,
}

impl VsockStream {
    #[cfg(target_os = "linux")]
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
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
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

    #[cfg(not(target_os = "linux"))]
    pub fn connect(_cid: u32, _port: u32) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vsock is only supported on Linux hosts",
        ))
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
                    &timeval as *const libc::timeval as *const libc::c_void,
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

/// Lets tests stand in for the guest with a Unix socket pair.
#[cfg(test)]
impl From<OwnedFd> for VsockStream {
    fn from(fd: OwnedFd) -> Self {
        Self {
            file: File::from(fd),
        }
    }
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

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

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);

    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }

    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let input = input.as_bytes();
    if !input.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let last = input.len() / 4;
    for (index, chunk) in input.chunks_exact(4).enumerate() {
        let pad = match (chunk[2], chunk[3]) {
            (b'=', b'=') => 2,
            (_, b'=') => 1,
            _ => 0,
        };
        if pad > 0 && index + 1 != last {
            return None;
        }
        let n2 = if pad == 2 { 0 } else { val(chunk[2])? };
        let n3 = if pad > 0 { 0 } else { val(chunk[3])? };
        let n = (val(chunk[0])? << 18) | (val(chunk[1])? << 12) | (n2 << 6) | n3;
        out.extend_from_slice(&n.to_be_bytes()[1..4 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn auth_frame_matches_wire_contract() {
        let token = "0f".repeat(32);
        let mut written = Vec::new();

        write_frame(&mut written, MESSAGE_AUTH, &auth_payload(&token)).unwrap();

        let payload = format!(r#"{{"token":"{token}"}}"#);
        assert_eq!(written[0], 15);
        assert_eq!(written[1..5], (payload.len() as u32).to_be_bytes());
        assert_eq!(&written[5..], payload.as_bytes());
    }

    #[test]
    fn forward_preamble_is_token_then_big_endian_port() {
        let token = "ab".repeat(32);

        let preamble = forward_preamble(&token, 3000).unwrap();

        assert_eq!(preamble.len(), 66);
        assert_eq!(&preamble[..64], token.as_bytes());
        assert_eq!(preamble[64..], [0x0b, 0xb8]);
        assert!(forward_preamble("short", 3000).is_err());
    }

    #[test]
    fn ready_is_required_before_anything_else() {
        let ready = |bytes: &[u8]| read_ready(&mut Cursor::new(bytes.to_vec()));

        ready(&[MESSAGE_READY, 0, 0, 0, 0]).unwrap();
        let error = ready(&[MESSAGE_OUTPUT_DATA, 0, 0, 0, 0]).unwrap_err();
        assert!(error.to_string().contains("expected Ready frame"));
        let error = ready(&[]).unwrap_err();
        assert!(error.to_string().contains("refused the connection"));
    }

    #[test]
    fn connecting_retries_until_the_guest_is_up() {
        let mut failures = 2;
        let mut sleeps = Vec::new();

        let connected = retry_connect(
            RETRY_INTERVAL * 2,
            || {
                if failures == 0 {
                    return Ok("connected");
                }
                failures -= 1;
                Err(io::Error::from(io::ErrorKind::ConnectionReset))
            },
            |duration| sleeps.push(duration),
        );

        assert_eq!(connected.unwrap(), "connected");
        assert_eq!(sleeps, [RETRY_INTERVAL, RETRY_INTERVAL]);
    }

    #[test]
    fn connecting_gives_up_after_the_timeout_or_on_unsupported_hosts() {
        for (kind, expected_attempts) in [
            (io::ErrorKind::ConnectionReset, 3),
            (io::ErrorKind::Unsupported, 1),
        ] {
            let mut attempts = 0;
            let error = retry_connect(
                RETRY_INTERVAL * 2,
                || -> io::Result<()> {
                    attempts += 1;
                    Err(io::Error::from(kind))
                },
                |_| {},
            )
            .unwrap_err();

            assert_eq!(error.kind(), kind);
            assert_eq!(attempts, expected_attempts);
        }
    }

    #[test]
    fn oversized_frames_are_rejected() {
        let mut header = vec![MESSAGE_OUTPUT_DATA];
        header.extend_from_slice(&(MAX_PAYLOAD as u32 + 1).to_be_bytes());

        let error = read_frame(&mut Cursor::new(header)).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn command_events_are_decoded_and_validated() {
        let frame = |kind, payload: &[u8]| Frame {
            kind,
            payload: payload.to_vec(),
        };

        assert_eq!(
            parse_command_event(&frame(
                MESSAGE_OUTPUT_DATA,
                br#"{"id":1,"stream":"stderr","data":"ZmVuZA=="}"#
            ))
            .unwrap(),
            CommandEvent::Output {
                stream: OutputStream::Stderr,
                data: b"fend".to_vec()
            }
        );
        assert_eq!(
            parse_command_event(&frame(MESSAGE_EXIT_STATUS, br#"{"id":1,"code":7}"#)).unwrap(),
            CommandEvent::Exit { code: 7 }
        );
        for (kind, payload, expected) in [
            (
                MESSAGE_OUTPUT_DATA,
                br#"{"id":1,"stream":"other","data":""}"#.as_slice(),
                "unknown output stream",
            ),
            (
                MESSAGE_OUTPUT_DATA,
                br#"{"id":1,"stream":"stdout","data":"!!!!"}"#,
                "invalid base64",
            ),
            (
                MESSAGE_EXIT_STATUS,
                br#"{"id":2,"code":0}"#,
                "unexpected command id 2",
            ),
            (MESSAGE_READY, b"{}", "unexpected frame type 6"),
        ] {
            let error = parse_command_event(&frame(kind, payload)).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn port_event_rejects_out_of_range_ports() {
        let event: PortEvent =
            serde_json::from_slice(br#"{"port":3000,"event":"opened"}"#).unwrap();
        assert_eq!(event.port, 3000);
        assert_eq!(event.event, "opened");
        assert!(
            serde_json::from_slice::<PortEvent>(br#"{"port":70000,"event":"opened"}"#).is_err()
        );
    }

    #[test]
    fn base64_round_trips_and_rejects_malformed_input() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("fend", "ZmVuZA=="),
        ] {
            assert_eq!(base64_encode(plain.as_bytes()), encoded);
            assert_eq!(base64_decode(encoded), Some(plain.as_bytes().to_vec()));
        }
        for malformed in ["bad", "!!!!", "Zg==Zg==", "Z=g="] {
            assert_eq!(base64_decode(malformed), None, "{malformed}");
        }
    }
}
