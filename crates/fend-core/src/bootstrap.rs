//! Claude Code for the guest, and whether the runtime is there. The runtime
//! itself comes from [`crate::runtime_bundle`].

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::backend::RuntimeArtifacts;
use crate::download::{download_verified, fetch, fetch_text};

const CLAUDE_DIST: &str =
    "https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases";
/// Claude Code runs in the guest, which has the architecture of the host.
#[cfg(target_arch = "aarch64")]
const CLAUDE_PLATFORM: &str = "linux-arm64";
#[cfg(not(target_arch = "aarch64"))]
const CLAUDE_PLATFORM: &str = "linux-x64";

pub fn default_claude_dir(tools_dir: &Path) -> PathBuf {
    tools_dir.join(format!("claude-{CLAUDE_PLATFORM}"))
}

pub fn runtime_missing(runtime_dir: &Path) -> bool {
    let artifacts = RuntimeArtifacts::from_runtime_dir(runtime_dir);
    artifacts.paths().iter().any(|path| !path.is_file())
}

/// Install Claude Code for the guest unless it is already there. It is optional,
/// so a failed or rejected download only means the tool stays unavailable.
/// Nothing unverified is ever installed.
pub fn ensure_claude_tool(tools_dir: &Path, verbose: bool) {
    let claude_path = default_claude_dir(tools_dir).join("claude");
    if claude_path.is_file() {
        return;
    }
    if verbose {
        eprintln!("fend: downloading optional Claude Code guest tool");
    }
    if let Err(error) = download_claude(&claude_path) {
        eprintln!("fend: optional Claude Code guest tool was not installed: {error}");
    }
}

fn download_claude(destination: &Path) -> Result<(), String> {
    let latest = fetch_text(&format!("{CLAUDE_DIST}/latest"))?;
    let version = latest.trim();
    if !is_release_version(version) {
        return Err(format!("unexpected Claude Code version {version:?}"));
    }
    let release_url = format!("{CLAUDE_DIST}/{version}");
    let manifest = fetch(&format!("{release_url}/manifest.json"))?;
    let expected = claude_checksum(&manifest, CLAUDE_PLATFORM)?;
    download_verified(
        &format!("{release_url}/{CLAUDE_PLATFORM}/claude"),
        destination,
        &expected,
    )?;
    fs::set_permissions(destination, Permissions::from_mode(0o755))
        .map_err(|error| error.to_string())
}

/// The version becomes part of a URL, so it must not be able to redirect it.
fn is_release_version(version: &str) -> bool {
    version.starts_with(|ch: char| ch.is_ascii_digit())
        && !version.contains("..")
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
}

fn claude_checksum(manifest: &[u8], platform: &str) -> Result<String, String> {
    let manifest: serde_json::Value = serde_json::from_slice(manifest)
        .map_err(|error| format!("invalid Claude Code manifest: {error}"))?;
    manifest["platforms"][platform]["checksum"]
        .as_str()
        .map(ToString::to_string)
        .ok_or_else(|| format!("Claude Code manifest has no checksum for {platform}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_is_missing_until_every_file_is_there() {
        let dir = PathBuf::from(format!(
            "/tmp/fend-bootstrap-missing-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for path in RuntimeArtifacts::from_runtime_dir(&dir).paths() {
            assert!(runtime_missing(&dir));
            fs::write(path, "x").unwrap();
        }
        assert!(!runtime_missing(&dir));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn claude_is_installed_for_the_guest_architecture() {
        let platform = if cfg!(target_arch = "aarch64") {
            "linux-arm64"
        } else {
            "linux-x64"
        };
        assert_eq!(CLAUDE_PLATFORM, platform);
        assert_eq!(
            default_claude_dir(Path::new("/tools")),
            PathBuf::from(format!("/tools/claude-{platform}"))
        );
    }

    #[test]
    fn installed_claude_is_not_downloaded_again() {
        let dir = PathBuf::from(format!("/tmp/fend-bootstrap-claude-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let claude_dir = default_claude_dir(&dir);
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(claude_dir.join("claude"), b"installed").unwrap();

        ensure_claude_tool(&dir, false);

        assert_eq!(fs::read(claude_dir.join("claude")).unwrap(), b"installed");
        assert_eq!(fs::read_dir(&claude_dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn claude_checksum_comes_from_the_matching_platform() {
        let manifest = br#"{
            "version": "2.0.1",
            "platforms": {
                "linux-arm64": {"checksum": "aa", "size": 1},
                "linux-x64": {"checksum": "bb", "size": 2}
            }
        }"#;

        assert_eq!(claude_checksum(manifest, "linux-x64").unwrap(), "bb");
        assert!(claude_checksum(manifest, "win32-x64").is_err());
        assert!(claude_checksum(b"{}", "linux-x64").is_err());
        assert!(claude_checksum(b"<html>", "linux-x64").is_err());
    }

    #[test]
    fn claude_version_cannot_alter_the_download_url() {
        assert!(is_release_version("2.0.1"));
        assert!(is_release_version("2.0.1-beta.3"));
        for version in ["", "latest", "2/../../evil", "2..1", "2.0.1?x=1", "<html>"] {
            assert!(!is_release_version(version), "{version:?}");
        }
    }
}
