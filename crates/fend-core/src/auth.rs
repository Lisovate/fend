//! Per-boot guest authentication secret.
//!
//! Every VM gets a fresh token on a small read-only raw disk that only the
//! guest's root can read. The host proves knowledge of the token on each vsock
//! connection, so neither unprivileged guest code nor other host users can
//! drive the guest agent. The token must never reach the kernel command line,
//! process arguments, or logs.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::sha256::ct_eq;

pub const TOKEN_HEX_LEN: usize = 64;
const IMAGE_NAME: &str = "auth.img";
const IMAGE_SIZE: usize = 4096;
const IMAGE_PREFIX: &str = "FEND-AUTH-V1:";

pub fn image_path(run_dir: &Path) -> PathBuf {
    run_dir.join(IMAGE_NAME)
}

/// 32 bytes from the kernel CSPRNG as 64 lowercase hex characters.
pub fn generate_token() -> io::Result<String> {
    let mut bytes = [0u8; TOKEN_HEX_LEN / 2];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Write the auth disk with mode 0600. Any image left by a previous boot is
/// replaced rather than reused.
pub fn write_image(path: &Path, token: &str) -> io::Result<()> {
    if !is_token(token) {
        return Err(invalid_data("auth token must be 64 lowercase hex digits"));
    }
    let mut image = format!("{IMAGE_PREFIX}{token}\n").into_bytes();
    image.resize(IMAGE_SIZE, 0);

    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(&image)
}

/// Read the token of an already running VM back from its auth disk.
pub fn read_image(path: &Path) -> io::Result<String> {
    let mut header = [0u8; IMAGE_PREFIX.len() + TOKEN_HEX_LEN + 1];
    File::open(path)?.read_exact(&mut header)?;
    std::str::from_utf8(&header)
        .ok()
        .and_then(|header| header.strip_prefix(IMAGE_PREFIX))
        .and_then(|rest| rest.strip_suffix('\n'))
        .filter(|token| is_token(token))
        .map(ToString::to_string)
        .ok_or_else(|| invalid_data("not a fend auth image"))
}

pub fn is_token(token: &str) -> bool {
    token.len() == TOKEN_HEX_LEN
        && token
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compare a presented token with the expected one in constant time. Malformed
/// tokens never match, not even each other.
pub fn tokens_match(presented: &str, expected: &str) -> bool {
    is_token(expected) && ct_eq(presented.as_bytes(), expected.as_bytes())
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_image(name: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/fend-core-auth-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        image_path(&dir)
    }

    #[test]
    fn tokens_are_unique_lowercase_hex() {
        let first = generate_token().unwrap();
        let second = generate_token().unwrap();

        assert!(is_token(&first));
        assert!(is_token(&second));
        assert_ne!(first, second);
    }

    #[test]
    fn only_equal_well_formed_tokens_match() {
        let token = "0f".repeat(32);

        assert!(tokens_match(&token, &token));
        assert!(!tokens_match(&"0e".repeat(32), &token));
        assert!(!tokens_match("", &token));
        assert!(!tokens_match("", ""));
    }

    #[test]
    fn image_matches_wire_contract() {
        let path = temp_image("contract");
        let token = "0123456789abcdef".repeat(4);

        write_image(&path, &token).unwrap();

        let image = fs::read(&path).unwrap();
        let header = format!("FEND-AUTH-V1:{token}\n");
        assert_eq!(image.len(), 4096);
        assert_eq!(&image[..header.len()], header.as_bytes());
        assert!(image[header.len()..].iter().all(|byte| *byte == 0));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(read_image(&path).unwrap(), token);
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn stale_image_is_replaced_with_private_permissions() {
        let path = temp_image("stale");
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let token = "a".repeat(64);

        write_image(&path, &token).unwrap();

        assert_eq!(read_image(&path).unwrap(), token);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn malformed_tokens_and_images_are_rejected() {
        let path = temp_image("malformed");

        assert!(write_image(&path, &"A".repeat(64)).is_err());
        assert!(write_image(&path, "abc").is_err());
        assert!(!path.exists());

        fs::write(&path, vec![0u8; 4096]).unwrap();
        assert!(read_image(&path).is_err());
        fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }
}
