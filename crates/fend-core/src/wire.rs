//! Host side of the protocol spoken by the guest agent, `fendd`.
//!
//! Frames are `[type: u8][payload length: u32 BE][payload]` with JSON payloads.
//! Connections to the command and event ports start with an `Auth` frame, which
//! the guest answers with `Ready`; port-forward connections start with a
//! fixed-size binary preamble instead.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, BufReader, Read, Write};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth;
use crate::storage::staged::{ExportCollector, StagedExport};
use crate::transport::{GuestStream, GuestTransport};

/// Guest port for running commands.
pub const PORT_COMMAND: u32 = 1024;
/// Guest port reporting listening TCP ports.
pub const PORT_EVENTS: u32 = 1025;
/// Guest port for connections to the guest's TCP ports.
pub const PORT_FORWARD: u32 = 1026;
/// Guest port reporting the guest's outgoing connections.
pub const PORT_NETWORK_EVENTS: u32 = 1027;
/// Host port the guest reaches the egress proxy on.
pub const DEFAULT_EGRESS_VSOCK_PORT: u32 = 1028;

pub const MESSAGE_EXECUTE_COMMAND: u8 = 1;
pub const MESSAGE_FORWARD_SIGNAL: u8 = 2;
pub const MESSAGE_OUTPUT_DATA: u8 = 3;
pub const MESSAGE_EXIT_STATUS: u8 = 4;
pub const MESSAGE_PORT_EVENT: u8 = 5;
pub const MESSAGE_READY: u8 = 6;
pub const MESSAGE_INPUT_DATA: u8 = 7;
pub const MESSAGE_WINDOW_SIZE: u8 = 8;
pub const MESSAGE_NETWORK_EVENT: u8 = 9;
pub const MESSAGE_INSTALL_CA_CERT: u8 = 10;
/// Asks for the staged changes. The guest answers with entries, each file's
/// followed by its content as raw data.
pub const MESSAGE_STAGED_EXPORT: u8 = 11;
pub const MESSAGE_STAGED_ENTRY: u8 = 12;
pub const MESSAGE_STAGED_DATA: u8 = 13;
pub const MESSAGE_AUTH: u8 = 15;

/// Each connection runs exactly one command, so its id is fixed.
pub const COMMAND_ID: u64 = 1;

const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
/// For a guest that sends just enough to avoid the timeout of each step.
const MAX_EXPORT_TIME: Duration = Duration::from_secs(30 * 60);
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: u8,
    pub payload: Vec<u8>,
}

/// Which guest stream a chunk of output belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

/// A TCP port in the guest was opened or closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortEvent {
    pub port: u16,
    pub event: String,
}

/// The guest opened a connection. `state` is `syn_sent` or `established`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEvent {
    pub remote: String,
    pub port: u16,
    pub state: String,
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

/// Fails without writing anything if the guest would reject the payload's size.
pub fn write_frame(writer: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "payload too large",
        ));
    }
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    writer.write_all(&header)?;
    writer.write_all(payload)?;
    writer.flush()
}

pub fn auth_payload(token: &str) -> Vec<u8> {
    json!({ "token": token }).to_string().into_bytes()
}

/// Payload that makes the guest trust the CA certificate `pem`.
pub fn install_ca_payload(pem: &str) -> Vec<u8> {
    json!({ "pem": pem }).to_string().into_bytes()
}

pub fn execute_payload(
    id: u64,
    cmd: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    cwd: &str,
    tty: bool,
) -> Vec<u8> {
    json!({
        "id": id,
        "cmd": cmd,
        "args": args,
        "env": env,
        "cwd": cwd,
        "tty": tty,
    })
    .to_string()
    .into_bytes()
}

/// Input for a command. Empty `bytes` close its standard input.
pub fn input_payload(id: u64, bytes: &[u8]) -> Vec<u8> {
    json!({ "id": id, "data": base64_encode(bytes) })
        .to_string()
        .into_bytes()
}

pub fn window_size_payload(id: u64, rows: u16, cols: u16) -> Vec<u8> {
    json!({ "id": id, "rows": rows, "cols": cols })
        .to_string()
        .into_bytes()
}

pub fn signal_payload(id: u64, signal: i32) -> Vec<u8> {
    json!({ "id": id, "signal": signal })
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
    read_ready_or(
        reader,
        "guest agent refused the connection; if the runtime was built by an older \
         fend, update it with `fend setup --rebuild-rootfs`",
    )
}

/// `refusal` explains what it means if the guest hangs up instead.
fn read_ready_or(reader: &mut impl Read, refusal: &str) -> Result<(), WireError> {
    let frame = read_frame(reader).map_err(|error| match error.kind() {
        io::ErrorKind::UnexpectedEof => WireError::Protocol(refusal.to_string()),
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

/// Make the guest trust the CA certificate `pem`, waiting up to `timeout` for
/// the guest to boot and confirm.
pub fn install_ca_cert(
    transport: &GuestTransport,
    token: &str,
    pem: &str,
    timeout: Duration,
) -> Result<(), WireError> {
    let start = Instant::now();
    let stream = transport.connect_with_retry(PORT_COMMAND, timeout)?;
    install_ca_cert_on(stream, token, pem, timeout.saturating_sub(start.elapsed()))
}

fn install_ca_cert_on(
    mut stream: GuestStream,
    token: &str,
    pem: &str,
    timeout: Duration,
) -> Result<(), WireError> {
    stream.set_timeout(Some(timeout))?;
    write_frame(&mut stream, MESSAGE_AUTH, &auth_payload(token))?;
    read_ready(&mut stream)?;
    write_frame(
        &mut stream,
        MESSAGE_INSTALL_CA_CERT,
        &install_ca_payload(pem),
    )?;
    read_ready_or(&mut stream, "guest agent rejected the CA certificate")
}

/// Get the staged changes of a running guest. `timeout` applies to each step, so
/// that large changes are not a problem but a guest that hangs is.
pub fn export_staged(
    transport: &GuestTransport,
    token: &str,
    collector: ExportCollector,
    timeout: Duration,
) -> Result<StagedExport, WireError> {
    let stream = transport.connect_with_retry(PORT_COMMAND, timeout)?;
    export_staged_on(stream, token, collector, timeout)
}

fn export_staged_on(
    mut stream: GuestStream,
    token: &str,
    mut collector: ExportCollector,
    timeout: Duration,
) -> Result<StagedExport, WireError> {
    stream.set_timeout(Some(timeout))?;
    write_frame(&mut stream, MESSAGE_AUTH, &auth_payload(token))?;
    read_ready(&mut stream)?;
    write_frame(&mut stream, MESSAGE_STAGED_EXPORT, b"{}")?;
    let mut stream = BufReader::new(stream);
    let start = Instant::now();
    loop {
        if start.elapsed() > MAX_EXPORT_TIME {
            let message = "the guest agent takes too long to send the staged changes";
            return Err(WireError::Protocol(message.to_string()));
        }
        let frame = read_frame(&mut stream).map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => WireError::Protocol(
                "the guest agent stopped before it had sent all staged changes; if the runtime \
                 was built by an older fend, update it with `fend setup --rebuild-rootfs`"
                    .to_string(),
            ),
            _ => WireError::Io(error),
        })?;
        match frame.kind {
            MESSAGE_STAGED_ENTRY => {
                if collector.message(serde_json::from_slice(&frame.payload)?)? {
                    return Ok(collector.finish());
                }
            }
            MESSAGE_STAGED_DATA => collector.data(&frame.payload)?,
            other => {
                return Err(WireError::Protocol(format!(
                    "unexpected frame type {other}"
                )));
            }
        }
    }
}

pub fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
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

/// Decode padded standard base64, or return `None` if it is malformed.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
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
    for (index, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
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
    use crate::storage::test_dir::TestDir;
    use std::io::Cursor;
    use std::os::unix::net::UnixStream;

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
    fn payloads_match_the_guest_agent() {
        let env = BTreeMap::from([("A".to_string(), "b\"c".to_string())]);
        let args = ["-c".to_string(), "true".to_string()];
        for (payload, expected) in [
            (
                execute_payload(1, "/bin/sh", &args, &env, "/workspace", true),
                json!({
                    "id": 1,
                    "cmd": "/bin/sh",
                    "args": ["-c", "true"],
                    "env": {"A": "b\"c"},
                    "cwd": "/workspace",
                    "tty": true,
                }),
            ),
            (
                input_payload(1, b"fend"),
                json!({"id": 1, "data": "ZmVuZA=="}),
            ),
            (input_payload(1, b""), json!({"id": 1, "data": ""})),
            (
                window_size_payload(1, 24, 80),
                json!({"id": 1, "rows": 24, "cols": 80}),
            ),
            (signal_payload(1, 15), json!({"id": 1, "signal": 15})),
            (install_ca_payload("a\nb"), json!({"pem": "a\nb"})),
        ] {
            let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            assert_eq!(payload, expected);
        }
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

    /// Run [`install_ca_cert_on`] against a guest that authenticates and then
    /// accepts the certificate or hangs up.
    fn install_against_guest(accepts: bool) -> (Result<(), WireError>, Frame, Frame) {
        let (host, mut guest) = UnixStream::pair().unwrap();
        let guest = std::thread::spawn(move || {
            let auth = read_frame(&mut guest).unwrap();
            write_frame(&mut guest, MESSAGE_READY, b"{}").unwrap();
            let install = read_frame(&mut guest).unwrap();
            if accepts {
                write_frame(&mut guest, MESSAGE_READY, b"{}").unwrap();
            }
            (auth, install)
        });
        let result = install_ca_cert_on(host.into(), "token", "PEM", Duration::from_secs(10));
        let (auth, install) = guest.join().unwrap();
        (result, auth, install)
    }

    #[test]
    fn ca_certificate_is_installed_after_authenticating() {
        let (result, auth, install) = install_against_guest(true);

        result.unwrap();
        assert_eq!(auth.kind, 15);
        assert_eq!(auth.payload, br#"{"token":"token"}"#);
        assert_eq!(install.kind, 10);
        assert_eq!(install.payload, br#"{"pem":"PEM"}"#);
    }

    #[test]
    fn rejected_ca_certificate_is_an_error() {
        let (result, ..) = install_against_guest(false);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("rejected the CA certificate"), "{error}");
    }

    /// Run [`export_staged_on`] against a guest that authenticates, sends
    /// `frames`, and hangs up.
    fn export_from_guest(
        frames: &'static [(u8, &'static [u8])],
    ) -> Result<StagedExport, WireError> {
        let home = TestDir::new();
        let (host, mut guest) = UnixStream::pair().unwrap();
        let guest = std::thread::spawn(move || {
            assert_eq!(read_frame(&mut guest).unwrap().kind, MESSAGE_AUTH);
            write_frame(&mut guest, MESSAGE_READY, b"{}").unwrap();
            assert_eq!(read_frame(&mut guest).unwrap().kind, 11);
            for (kind, payload) in frames {
                // The host hangs up at the first frame that it does not accept.
                if write_frame(&mut guest, *kind, payload).is_err() {
                    break;
                }
            }
        });
        let collector = ExportCollector::new(home.path()).unwrap();
        let result = export_staged_on(host.into(), "token", collector, Duration::from_secs(10));
        guest.join().unwrap();
        result
    }

    #[test]
    fn staged_changes_are_received() {
        let export = export_from_guest(&[
            (12, br#"{"kind":"file","path":"a","mode":420,"size":5}"#),
            (13, b"he"),
            (13, b"llo"),
            (12, br#"{"kind":"end","entries":1}"#),
        ]);
        let workspace = TestDir::new();
        export.unwrap().apply(workspace.path()).unwrap();
        let content = std::fs::read(workspace.path().join("a")).unwrap();
        assert_eq!(content, b"hello");
    }

    #[test]
    fn incomplete_exports_are_errors() {
        const FILE: (u8, &[u8]) = (12, br#"{"kind":"file","path":"a","mode":420,"size":5}"#);
        const END: (u8, &[u8]) = (12, br#"{"kind":"end","entries":1}"#);
        for (frames, expected) in [
            (&[] as &'static [(u8, &'static [u8])], "older fend"),
            (&[FILE, (13, b"hello")], "older fend"),
            (&[FILE, (13, b"he"), END], "incomplete"),
            (&[FILE, (13, b"hello!"), END], "another size"),
            (&[FILE, (13, b"")], "another size"),
            (&[END], "entries are missing"),
            (&[(3, b"{}")], "unexpected frame type 3"),
            (&[(12, b"{}")], "kind"),
            (
                &[(12, br#"{"kind":"error","message":"disk is broken"}"#)],
                "disk is broken",
            ),
        ] {
            let error = export_from_guest(frames).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn oversized_frames_are_rejected() {
        let mut header = vec![MESSAGE_OUTPUT_DATA];
        header.extend_from_slice(&(MAX_PAYLOAD as u32 + 1).to_be_bytes());
        let error = read_frame(&mut Cursor::new(header)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let mut written = Vec::new();
        let payload = vec![0; MAX_PAYLOAD + 1];
        let error = write_frame(&mut written, MESSAGE_INPUT_DATA, &payload).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(written.is_empty());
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
    fn guest_events_are_decoded_and_ports_are_range_checked() {
        let event: PortEvent =
            serde_json::from_slice(br#"{"port":3000,"event":"opened"}"#).unwrap();
        assert_eq!(event.port, 3000);
        assert_eq!(event.event, "opened");
        assert!(
            serde_json::from_slice::<PortEvent>(br#"{"port":70000,"event":"opened"}"#).is_err()
        );

        let event: NetworkEvent =
            serde_json::from_slice(br#"{"remote":"1.1.1.1","port":443,"state":"syn_sent"}"#)
                .unwrap();
        assert_eq!(event.remote, "1.1.1.1");
        assert_eq!(event.port, 443);
        assert_eq!(event.state, "syn_sent");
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
