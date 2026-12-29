//! Host command execution and checksum-verified downloads.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Run a host tool and return its stdout, or a readable error.
pub fn run_host_command(program: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new(program).args(args).output().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            format!("required host tool {program:?} was not found in PATH")
        } else {
            format!("failed to start {program:?}: {error}")
        }
    })?;

    if output.status.success() {
        return Ok(output.stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        Err(format!("{program:?} exited with status {}", output.status))
    } else {
        Err(format!("{program:?} failed: {stderr}"))
    }
}

/// Fetch a small HTTPS document into memory.
pub fn fetch(url: &str) -> Result<Vec<u8>, String> {
    run_host_command("curl", &["-fsSL", "--proto", "=https", url])
}

pub fn fetch_text(url: &str) -> Result<String, String> {
    String::from_utf8(fetch(url)?).map_err(|_| format!("{url} did not return valid UTF-8"))
}

/// Download `url` to `destination`, which only ever appears once its SHA256
/// digest has been verified.
pub fn download_verified(
    url: &str,
    destination: &Path,
    expected_sha256: &str,
) -> Result<(), String> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let partial = partial_path(destination);
    let result = run_host_command(
        "curl",
        &[
            "-fsSL",
            "--proto",
            "=https",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "-o",
            &partial.to_string_lossy(),
            url,
        ],
    )
    .and_then(|_| install_verified(&partial, destination, expected_sha256));
    if result.is_err() {
        let _ = fs::remove_file(&partial);
    }
    result.map_err(|error| format!("download of {url} rejected: {error}"))
}

/// Look up `file_name` in `sha256sum`-style output (`<hex>  <name>` per line).
pub fn checksum_for(manifest: &str, file_name: &str) -> Result<String, String> {
    manifest
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let digest = parts.next()?;
            let name = parts.next()?.trim_start_matches('*');
            (name == file_name && is_sha256(digest)).then(|| digest.to_ascii_lowercase())
        })
        .ok_or_else(|| format!("no SHA256 checksum is published for {file_name}"))
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let path = path.to_string_lossy();
    let output = run_host_command("sha256sum", &[&path])
        .or_else(|_| run_host_command("shasum", &["-a", "256", &path]))?;
    String::from_utf8_lossy(&output)
        .split_whitespace()
        .next()
        .filter(|digest| is_sha256(digest))
        .map(ToString::to_string)
        .ok_or_else(|| "checksum tool returned unexpected output".to_string())
}

fn install_verified(partial: &Path, destination: &Path, expected: &str) -> Result<(), String> {
    let actual = sha256_file(partial)?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "SHA256 mismatch (expected {expected}, got {actual})"
        ));
    }
    fs::rename(partial, destination).map_err(|error| error.to_string())
}

fn partial_path(destination: &Path) -> PathBuf {
    let mut name = destination.file_name().unwrap_or_default().to_os_string();
    name.push(".partial");
    destination.with_file_name(name)
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn checksum_lookup_requires_exact_file_name() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let manifest = format!(
            "{a}  bun-linux-x64-baseline.zip\n{b} *bun-linux-x64.zip\nnothex  broken.zip\n"
        );

        assert_eq!(
            checksum_for(&manifest, "bun-linux-x64.zip").unwrap(),
            b.to_ascii_lowercase()
        );
        assert!(checksum_for(&manifest, "bun-linux").is_err());
        assert!(checksum_for(&manifest, "broken.zip").is_err());
    }

    #[test]
    fn only_verified_files_reach_the_destination() {
        let dir = PathBuf::from(format!("/tmp/fend-download-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let destination = dir.join("artifact.tar.xz");
        let partial = partial_path(&destination);
        fs::write(&partial, b"").unwrap();

        let error = install_verified(&partial, &destination, &"0".repeat(64)).unwrap_err();
        assert!(error.contains("SHA256 mismatch"));
        assert!(!destination.exists());

        install_verified(&partial, &destination, EMPTY_SHA256).unwrap();
        assert!(destination.exists());
        assert!(!partial.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
