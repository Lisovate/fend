//! Per-boot authentication shared by every vsock listener.
//!
//! The host attaches a small raw disk holding a one-time token. fendd reads it
//! before any workload can run, removes the device node, and then requires the
//! token on every connection.

use crate::protocol::{read_frame_limited, AuthMsg, MessageType};
use crate::vsock::VsockStream;
use std::io::{self, Read};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const AUTH_DEVICE: &str = "/dev/vdb";
const AUTH_CMDLINE_FLAG: &str = "fend.auth=1";
const AUTH_BLOCK_LEN: usize = 4096;
const AUTH_BLOCK_PREFIX: &[u8] = b"FEND-AUTH-V1:";
const TOKEN_LEN: usize = 64;

/// Upper bound for an Auth frame, so unauthenticated peers can't make fendd
/// allocate a full-size payload.
const MAX_AUTH_PAYLOAD: usize = 1024;

/// virtio-blk probing is asynchronous, so the node may appear slightly late.
const AUTH_DEVICE_TIMEOUT: Duration = Duration::from_secs(2);

/// Read timeout while a peer has not finished its handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub type Token = [u8; TOKEN_LEN];

static BOOT_TOKEN: OnceLock<Token> = OnceLock::new();

/// Load the boot token. Any error means no listener may be started.
pub fn initialize() -> io::Result<()> {
    let cmdline = std::fs::read_to_string("/proc/cmdline")?;
    if !auth_enabled(&cmdline) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{AUTH_CMDLINE_FLAG} missing from kernel command line"),
        ));
    }

    let device = Path::new(AUTH_DEVICE);
    let deadline = Instant::now() + AUTH_DEVICE_TIMEOUT;
    while !device.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }

    let token = take_token(device)
        .map_err(|error| io::Error::new(error.kind(), format!("auth disk: {error}")))?;
    BOOT_TOKEN
        .set(token)
        .map_err(|_| io::Error::other("auth token already initialized"))
}

fn auth_enabled(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .any(|param| param == AUTH_CMDLINE_FLAG)
}

/// Read the token and unlink the device node, even if its contents are invalid.
fn take_token(device: &Path) -> io::Result<Token> {
    let mut block = [0u8; AUTH_BLOCK_LEN];
    let read = std::fs::File::open(device).and_then(|mut file| file.read_exact(&mut block));
    let unlinked = std::fs::remove_file(device);
    read?;
    unlinked?;
    parse_auth_block(&block)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed auth block"))
}

/// Parse `FEND-AUTH-V1:<64 lowercase hex>\n` followed only by zero padding.
fn parse_auth_block(block: &[u8]) -> Option<Token> {
    let rest = block.strip_prefix(AUTH_BLOCK_PREFIX)?;
    let (token, rest) = rest.split_first_chunk::<TOKEN_LEN>()?;
    let padding = rest.strip_prefix(b"\n")?;

    let valid = token
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && padding.iter().all(|&byte| byte == 0);
    valid.then_some(*token)
}

/// Compare two byte strings without leaking the position of a mismatch.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let difference = a
        .iter()
        .zip(b)
        .fold(0u8, |acc, (x, y)| std::hint::black_box(acc | (x ^ y)));
    difference == 0
}

/// Require an Auth frame carrying the boot token.
pub fn verify_framed_auth(stream: &mut VsockStream) -> io::Result<()> {
    verify_framed(stream, expected_token()?)
}

/// Require a raw `<token><big-endian u16 port>` header and return the port.
pub fn verify_raw_auth(stream: &mut VsockStream) -> io::Result<u16> {
    verify_raw(stream, expected_token()?)
}

/// The boot token. Booting without auth is refused, so a missing token is always
/// an error and callers must not continue unauthenticated.
pub fn expected_token() -> io::Result<&'static Token> {
    BOOT_TOKEN.get().ok_or_else(denied)
}

fn verify_framed(reader: &mut impl Read, expected: &Token) -> io::Result<()> {
    let (msg_type, payload) = read_frame_limited(reader, MAX_AUTH_PAYLOAD)?;
    if msg_type != MessageType::Auth {
        return Err(denied());
    }
    let message: AuthMsg = serde_json::from_slice(&payload).map_err(|_| denied())?;
    if ct_eq(message.token.as_bytes(), expected) {
        Ok(())
    } else {
        Err(denied())
    }
}

fn verify_raw(reader: &mut impl Read, expected: &Token) -> io::Result<u16> {
    let mut token = [0u8; TOKEN_LEN];
    let mut port = [0u8; 2];
    reader.read_exact(&mut token)?;
    reader.read_exact(&mut port)?;
    if ct_eq(&token, expected) {
        Ok(u16::from_be_bytes(port))
    } else {
        Err(denied())
    }
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "authentication failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::write_frame;
    use crate::test_support::TempDir;
    use std::io::Cursor;

    const TOKEN: &Token = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER: &Token = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";

    fn block_with(contents: &[u8]) -> Vec<u8> {
        let mut block = contents.to_vec();
        block.resize(AUTH_BLOCK_LEN, 0);
        block
    }

    fn valid_block() -> Vec<u8> {
        block_with(&[AUTH_BLOCK_PREFIX, TOKEN, b"\n"].concat())
    }

    fn auth_frame(msg_type: MessageType, token: &[u8]) -> Cursor<Vec<u8>> {
        let mut frame = Vec::new();
        let json = format!(r#"{{"token":"{}"}}"#, std::str::from_utf8(token).unwrap());
        write_frame(&mut frame, msg_type, json.as_bytes()).unwrap();
        Cursor::new(frame)
    }

    #[test]
    fn parses_valid_auth_block() {
        assert_eq!(parse_auth_block(&valid_block()).as_ref(), Some(TOKEN));
    }

    #[test]
    fn rejects_malformed_auth_blocks() {
        let uppercase = TOKEN.to_ascii_uppercase();
        let mut trailing_garbage = valid_block();
        trailing_garbage[AUTH_BLOCK_LEN - 1] = 1;

        for block in [
            Vec::new(),
            block_with(b""),
            block_with(&[b"FEND-AUTH-V2:", &TOKEN[..], b"\n"].concat()),
            block_with(&[AUTH_BLOCK_PREFIX, &uppercase, b"\n"].concat()),
            block_with(&[AUTH_BLOCK_PREFIX, &TOKEN[..63], b"\n"].concat()),
            block_with(&[AUTH_BLOCK_PREFIX, TOKEN, b"0\n"].concat()),
            block_with(&[AUTH_BLOCK_PREFIX, TOKEN].concat()),
            trailing_garbage,
        ] {
            assert!(parse_auth_block(&block).is_none());
        }
    }

    #[test]
    fn auth_flag_must_match_exactly() {
        assert!(auth_enabled("console=ttyS0 fend.auth=1 quiet\n"));
        assert!(!auth_enabled("console=ttyS0 quiet"));
        assert!(!auth_enabled("fend.auth=10"));
        assert!(!auth_enabled("fend.auth=0"));
    }

    #[test]
    fn take_token_unlinks_device_even_when_invalid() {
        let dir = TempDir::new("auth-disk");
        let device = dir.path().join("vdb");

        std::fs::write(&device, valid_block()).unwrap();
        assert_eq!(&take_token(&device).unwrap(), TOKEN);
        assert!(!device.exists());

        std::fs::write(&device, block_with(b"garbage")).unwrap();
        assert!(take_token(&device).is_err());
        assert!(!device.exists());

        assert!(take_token(&device).is_err());
    }

    #[test]
    fn ct_eq_compares_content_and_length() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(TOKEN, TOKEN));
        assert!(!ct_eq(TOKEN, OTHER));
        assert!(!ct_eq(TOKEN, &TOKEN[..63]));
    }

    #[test]
    fn framed_auth_requires_matching_auth_frame() {
        assert!(verify_framed(&mut auth_frame(MessageType::Auth, TOKEN), TOKEN).is_ok());
        for mut frame in [
            auth_frame(MessageType::Auth, OTHER),
            auth_frame(MessageType::Auth, b""),
            auth_frame(MessageType::Ready, TOKEN),
            auth_frame(MessageType::InstallCaCert, TOKEN),
        ] {
            let error = verify_framed(&mut frame, TOKEN).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn framed_auth_rejects_oversized_payload() {
        let mut frame = Vec::new();
        write_frame(
            &mut frame,
            MessageType::Auth,
            &vec![b' '; MAX_AUTH_PAYLOAD + 1],
        )
        .unwrap();
        let error = verify_framed(&mut Cursor::new(frame), TOKEN).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn raw_auth_returns_port_only_for_matching_token() {
        let header = |token: &Token| Cursor::new([&token[..], &3000u16.to_be_bytes()].concat());

        assert_eq!(verify_raw(&mut header(TOKEN), TOKEN).unwrap(), 3000);
        assert!(verify_raw(&mut header(OTHER), TOKEN).is_err());
        assert!(verify_raw(&mut Cursor::new(&TOKEN[..]), TOKEN).is_err());
    }
}
