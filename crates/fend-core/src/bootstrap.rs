use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::backend::RuntimeArtifacts;
use crate::download::{
    checksum_for, download_verified, fetch, fetch_text, run_host_command, sha256_file,
};

const UBUNTU_BASE: &str = "https://cloud-images.ubuntu.com/releases/noble/release/unpacked";
const KERNEL_FILE: &str = "ubuntu-24.04-server-cloudimg-amd64-vmlinuz-generic";
const INITRD_FILE: &str = "ubuntu-24.04-server-cloudimg-amd64-initrd-generic";
const CLAUDE_DIST: &str =
    "https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases";
/// Claude Code runs in the guest, which has the architecture of the host.
#[cfg(target_arch = "aarch64")]
const CLAUDE_PLATFORM: &str = "linux-arm64";
#[cfg(not(target_arch = "aarch64"))]
const CLAUDE_PLATFORM: &str = "linux-x64";
const DOCKER_PLATFORM: &str = "linux/amd64";
const ROOTFS_BUILDER_IMAGE: &str = "fend-linux-x86_64-rootfs-builder";
const MKFS_IMAGE: &str = "fend-linux-x86_64-mkfs";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapOptions {
    pub runtime_dir: PathBuf,
    pub work_dir: PathBuf,
    pub tools_dir: PathBuf,
    pub rebuild_rootfs: bool,
    pub force_downloads: bool,
    pub skip_claude: bool,
    pub verbose: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapReport {
    pub artifacts: RuntimeArtifacts,
    pub metadata_path: PathBuf,
    pub bootstrapped: bool,
}

pub fn default_work_dir(fend_home: &Path) -> PathBuf {
    fend_home.join("tmp/build-linux-x86_64-runtime")
}

pub fn default_claude_dir(tools_dir: &Path) -> PathBuf {
    tools_dir.join(format!("claude-{CLAUDE_PLATFORM}"))
}

pub fn runtime_missing(runtime_dir: &Path) -> bool {
    let artifacts = RuntimeArtifacts::from_runtime_dir(runtime_dir);
    !artifacts.kernel.is_file() || !artifacts.initrd.is_file() || !artifacts.rootfs.is_file()
}

pub fn ensure_linux_runtime(options: &BootstrapOptions) -> Result<BootstrapReport, String> {
    // A relative path would boot whatever kernel and rootfs happen to be in the
    // current directory, which is usually the untrusted project.
    if !options.runtime_dir.is_absolute() {
        return Err(format!(
            "runtime directory must be an absolute path, got {:?}",
            options.runtime_dir
        ));
    }

    let artifacts = RuntimeArtifacts::from_runtime_dir(&options.runtime_dir);
    let metadata_path = options.runtime_dir.join("metadata.env");
    let needs_setup =
        runtime_missing(&options.runtime_dir) || options.rebuild_rootfs || options.force_downloads;

    if !needs_setup {
        return Ok(BootstrapReport {
            artifacts,
            metadata_path,
            bootstrapped: false,
        });
    }

    fs::create_dir_all(&options.runtime_dir).map_err(|error| error.to_string())?;
    fs::create_dir_all(&options.work_dir).map_err(|error| error.to_string())?;

    status(
        options,
        "preparing Linux runtime in",
        &options.runtime_dir.display().to_string(),
    );

    ensure_host_command("curl", "install curl before running `fend`")?;
    ensure_host_command("docker", "install Docker before running `fend`")?;
    ensure_host_command("strings", "install binutils before running `fend`")?;
    ensure_docker_daemon()?;

    // Before the downloads: without a guest agent they would be for nothing.
    let fendd_bin = resolve_fendd_binary()?;
    download_ubuntu_artifacts(options, &artifacts)?;
    if !options.skip_claude {
        ensure_claude_tool(&options.tools_dir, options.verbose);
    }
    build_rootfs(options, &artifacts.rootfs, &artifacts.kernel, &fendd_bin)?;
    write_metadata(&metadata_path, &artifacts)?;

    Ok(BootstrapReport {
        artifacts,
        metadata_path,
        bootstrapped: true,
    })
}

pub fn resolve_fendd_binary() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("FENDD_BIN")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    {
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "FENDD_BIN points to a missing file: {}",
            path.display()
        ));
    }

    std::env::current_exe()
        .ok()
        .and_then(|exe| {
            packaged_fendd_candidates(&exe)
                .into_iter()
                .find(|candidate| candidate.is_file())
        })
        .ok_or_else(|| {
            "packaged guest agent was not found; reinstall the Linux npm package or set FENDD_BIN"
                .to_string()
        })
}

/// Where the guest agent belonging to the host binary `exe` may live. It runs
/// as root in every VM, so this never looks at the current directory: that is
/// usually the untrusted project.
fn packaged_fendd_candidates(exe: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(bin_dir) = exe.parent() {
        if let Some(package_root) = bin_dir.parent() {
            candidates.push(package_root.join("libexec/fendd"));
        }
        candidates.push(bin_dir.join("fendd"));
    }
    // Development build: <repo>/target/[<triple>/]<profile>/fend.
    if let Some(repo) = exe
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == "target"))
        .and_then(|target| target.parent())
    {
        candidates.push(repo.join("fendd/target/x86_64-unknown-linux-musl/release/fendd"));
    }
    candidates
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
    make_executable(destination)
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

fn build_rootfs(
    options: &BootstrapOptions,
    rootfs_path: &Path,
    kernel_path: &Path,
    fendd_bin: &Path,
) -> Result<(), String> {
    if rootfs_path.is_file() && !options.rebuild_rootfs && !options.force_downloads {
        return Ok(());
    }
    if rootfs_path.exists() {
        let _ = fs::remove_file(rootfs_path);
    }

    status(options, "building guest rootfs with Docker", "");
    let rootfs_build = options.work_dir.join("rootfs_build");
    let rootfs_tar = options.work_dir.join("rootfs.tar");
    let _ = fs::remove_dir_all(&rootfs_build);
    let _ = fs::remove_file(&rootfs_tar);
    fs::create_dir_all(&rootfs_build).map_err(|error| error.to_string())?;
    fs::copy(fendd_bin, rootfs_build.join("fendd")).map_err(|error| error.to_string())?;

    let kernel_version = detect_kernel_version(kernel_path)?;
    let dockerfile = rootfs_build.join("Dockerfile");
    fs::write(&dockerfile, rootfs_dockerfile(kernel_version.as_deref()))
        .map_err(|error| error.to_string())?;

    let build_context = rootfs_build.to_string_lossy();
    run_host_command(
        "docker",
        &[
            "build",
            "--platform",
            DOCKER_PLATFORM,
            "--build-arg",
            &format!("KERNEL_VERSION={}", kernel_version.unwrap_or_default()),
            "-t",
            ROOTFS_BUILDER_IMAGE,
            &build_context,
        ],
    )?;

    let container = run_host_command(
        "docker",
        &[
            "create",
            "--platform",
            DOCKER_PLATFORM,
            ROOTFS_BUILDER_IMAGE,
            "/bin/true",
        ],
    )?;
    let container = String::from_utf8_lossy(&container);
    let container_id = container.trim();
    let exported = run_host_command(
        "docker",
        &["export", "-o", &rootfs_tar.to_string_lossy(), container_id],
    );
    let _ = run_host_command("docker", &["rm", container_id]);
    exported?;

    let mkfs_dockerfile = rootfs_build.join("Dockerfile.mkfs");
    fs::write(
        &mkfs_dockerfile,
        "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y --no-install-recommends e2fsprogs && rm -rf /var/lib/apt/lists/*\n",
    )
    .map_err(|error| error.to_string())?;
    run_host_command(
        "docker",
        &[
            "build",
            "--platform",
            DOCKER_PLATFORM,
            "-t",
            MKFS_IMAGE,
            "-f",
            &mkfs_dockerfile.to_string_lossy(),
            &build_context,
        ],
    )?;

    let tar_size_mib = size_mib(&rootfs_tar)?;
    let mut img_size_mib = tar_size_mib + tar_size_mib / 5;
    if img_size_mib < 1024 {
        img_size_mib = 1024;
    }

    create_atomically(rootfs_path, |image| {
        make_rootfs_image(&rootfs_tar, image, img_size_mib)
    })?;

    let _ = fs::remove_file(&rootfs_tar);
    let _ = fs::remove_dir_all(&rootfs_build);
    let _ = run_host_command("docker", &["rmi", ROOTFS_BUILDER_IMAGE, MKFS_IMAGE]);
    Ok(())
}

/// Let `create` write a temporary file next to `destination` and move it into
/// place once complete. An interrupted `create` thus never leaves a partial
/// file that would pass for the finished one.
fn create_atomically(
    destination: &Path,
    create: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let mut temp_name = destination.file_name().unwrap_or_default().to_os_string();
    temp_name.push(".tmp");
    let temp = destination.with_file_name(temp_name);

    let _ = fs::remove_file(&temp);
    let result = create(&temp).and_then(|()| {
        fs::rename(&temp, destination)
            .map_err(|error| format!("cannot create {}: {error}", destination.display()))
    });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Turn the exported container filesystem `rootfs_tar` into the ext4 `image`.
fn make_rootfs_image(rootfs_tar: &Path, image: &Path, size_mib: u64) -> Result<(), String> {
    let (Some(output_dir), Some(image_name)) = (image.parent(), image.file_name()) else {
        return Err(format!("invalid rootfs image path {}", image.display()));
    };
    let image_name = image_name.to_string_lossy();
    let mkfs_script = format!(
        "set -euo pipefail\n\
         mkdir -p /rootfs_dir\n\
         tar -xf /rootfs.tar -C /rootfs_dir\n\
         rm -rf /rootfs_dir/.dockerenv /rootfs_dir/proc/* /rootfs_dir/sys/* /rootfs_dir/dev/*\n\
         mkdir -p /rootfs_dir/proc /rootfs_dir/sys /rootfs_dir/dev /rootfs_dir/dev/pts /rootfs_dir/run /rootfs_dir/tmp\n\
         chmod 1777 /rootfs_dir/tmp\n\
         if [ -f /rootfs_dir/etc/hosts.fend ]; then cp /rootfs_dir/etc/hosts.fend /rootfs_dir/etc/hosts; rm /rootfs_dir/etc/hosts.fend; fi\n\
         mke2fs -t ext4 -d /rootfs_dir -L fend-rootfs -m 1 -N 100000 /output/{image_name} {size_mib}M\n"
    );
    run_host_command(
        "docker",
        &[
            "run",
            "--rm",
            "--platform",
            DOCKER_PLATFORM,
            "-v",
            &format!("{}:/rootfs.tar:ro", rootfs_tar.display()),
            "-v",
            &format!("{}:/output", output_dir.display()),
            MKFS_IMAGE,
            "/bin/bash",
            "-c",
            &mkfs_script,
        ],
    )
    .map(|_| ())
}

fn rootfs_dockerfile(kernel_version: Option<&str>) -> String {
    let build_arg = kernel_version.unwrap_or("");
    format!(
        "FROM ubuntu:24.04 AS rootfs\n\
\n\
         ENV DEBIAN_FRONTEND=noninteractive\n\
         ARG KERNEL_VERSION={build_arg}\n\
\n\
\n\
         RUN apt-get update && apt-get install -y --no-install-recommends \\\n\
             bash \\\n\
             ca-certificates \\\n\
             curl \\\n\
             e2fsprogs \\\n\
             git \\\n\
             iproute2 \\\n\
             iputils-ping \\\n\
             isc-dhcp-client \\\n\
             kmod \\\n\
             netbase \\\n\
             openssh-client \\\n\
             && rm -rf /var/lib/apt/lists/*\n\
\n\
         RUN if [ -n \"$KERNEL_VERSION\" ]; then \\\n\
               apt-get update; \\\n\
               apt-get install -y --no-install-recommends \"linux-modules-${{KERNEL_VERSION}}\" \\\n\
                 || echo \"warning: linux-modules-${{KERNEL_VERSION}} unavailable\"; \\\n\
               rm -rf /var/lib/apt/lists/*; \\\n\
             fi\n\
\n\
         RUN if id -u 1000 >/dev/null 2>&1; then \\\n\
               existing=\"$(getent passwd 1000 | cut -d: -f1)\"; \\\n\
               usermod -l user -d /home/user -m -s /bin/bash \"$existing\"; \\\n\
               groupmod -n user \"$existing\" 2>/dev/null || true; \\\n\
             else \\\n\
               useradd -m -u 1000 -s /bin/bash user; \\\n\
             fi\n\
\n\
         COPY fendd /usr/local/bin/fendd\n\
         RUN chmod +x /usr/local/bin/fendd\n\
\n\
         RUN mkdir -p /workspace /opt/tools /home/user/.npm /home/user/.cache /home/user/.local/bin \\\n\
             /proc /sys /dev /dev/pts /run /tmp \\\n\
             && chmod 1777 /tmp \\\n\
             && chown -R 1000:1000 /home/user\n\
\n\
         RUN printf '127.0.0.1 localhost fend\\n::1 localhost ip6-localhost ip6-loopback\\n' > /etc/hosts.fend\n\
\n\
         RUN printf '#!/bin/sh\\ncase \"$1\" in\\n  bound|renew)\\n    ip addr add \"$ip/$mask\" dev \"$interface\" 2>/dev/null\\n    [ -n \"$router\" ] && ip route add default via \"$router\" dev \"$interface\" 2>/dev/null\\n    [ -n \"$dns\" ] && echo \"nameserver $dns\" > /etc/resolv.conf\\n    ;;\\nesac\\n' > /bin/simple_dhcp.sh \\\n\
             && chmod +x /bin/simple_dhcp.sh\n\
\n\
         RUN [ -f /usr/bin/env ] || ln -sf /bin/env /usr/bin/env\n"
    )
}

fn detect_kernel_version(kernel_path: &Path) -> Result<Option<String>, String> {
    let output = run_host_command("strings", &[&kernel_path.to_string_lossy()])?;
    let stdout = String::from_utf8_lossy(&output);
    Ok(stdout
        .lines()
        .find_map(|line| extract_kernel_version(line.trim())))
}

fn extract_kernel_version(line: &str) -> Option<String> {
    for token in line.split(|ch: char| ch.is_whitespace() || ch == '\0') {
        if token.ends_with("-generic") {
            let core = token
                .trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-');
            if core
                .chars()
                .next()
                .map(|ch| ch.is_ascii_digit())
                .unwrap_or(false)
                && core.matches('.').count() >= 2
                && core.contains('-')
            {
                return Some(core.to_string());
            }
        }
    }
    None
}

fn write_metadata(metadata_path: &Path, artifacts: &RuntimeArtifacts) -> Result<(), String> {
    let kernel_sha = sha256_file(&artifacts.kernel)?;
    let initrd_sha = sha256_file(&artifacts.initrd)?;
    let rootfs_sha = sha256_file(&artifacts.rootfs)?;
    let built_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);

    fs::write(
        metadata_path,
        format!(
            "target=linux-x86_64\nubuntu_base={UBUNTU_BASE}\nkernel_file={KERNEL_FILE}\nkernel_sha256={kernel_sha}\ninitrd_file={INITRD_FILE}\ninitrd_sha256={initrd_sha}\nrootfs_sha256={rootfs_sha}\nbuilt_at_unix={built_at}\n"
        ),
    )
    .map_err(|error| error.to_string())
}

fn download_ubuntu_artifacts(
    options: &BootstrapOptions,
    artifacts: &RuntimeArtifacts,
) -> Result<(), String> {
    let wanted = [
        (KERNEL_FILE, &artifacts.kernel, "kernel"),
        (INITRD_FILE, &artifacts.initrd, "initrd"),
    ]
    .into_iter()
    .filter(|(_, destination, _)| options.force_downloads || !destination.is_file())
    .collect::<Vec<_>>();
    if wanted.is_empty() {
        return Ok(());
    }

    // Never cached: Ubuntu replaces the images behind these URLs in place.
    let checksums = fetch_text(&format!("{UBUNTU_BASE}/SHA256SUMS"))?;
    for (file_name, destination, label) in wanted {
        status(options, "downloading", label);
        let expected = checksum_for(&checksums, file_name)?;
        download_verified(
            &format!("{UBUNTU_BASE}/{file_name}"),
            destination,
            &expected,
        )?;
    }
    Ok(())
}

fn size_mib(path: &Path) -> Result<u64, String> {
    let bytes = fs::metadata(path).map_err(|error| error.to_string())?.len();
    Ok(bytes.div_ceil(1024 * 1024))
}

fn ensure_host_command(program: &str, guidance: &str) -> Result<(), String> {
    let status = Command::new("sh")
        .args(["-lc", &format!("command -v {program} >/dev/null 2>&1")])
        .status()
        .map_err(|error| format!("failed to check {program}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(guidance.to_string())
    }
}

fn ensure_docker_daemon() -> Result<(), String> {
    if run_host_command("docker", &["info"]).is_ok() {
        Ok(())
    } else {
        Err("Docker is installed but the daemon is not running".to_string())
    }
}

fn make_executable(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(path)
            .map_err(|error| error.to_string())?
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).map_err(|error| error.to_string())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

fn status(options: &BootstrapOptions, action: &str, detail: &str) {
    if options.verbose {
        if detail.is_empty() {
            eprintln!("fend: {action}");
        } else {
            eprintln!("fend: {action} {detail}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_missing_runtime_artifacts() {
        let runtime_dir = PathBuf::from("/tmp/fend-bootstrap-test-missing");
        let _ = fs::remove_dir_all(&runtime_dir);
        fs::create_dir_all(&runtime_dir).unwrap();
        assert!(runtime_missing(&runtime_dir));
        let _ = fs::remove_dir_all(&runtime_dir);
    }

    #[test]
    fn rootfs_only_appears_once_it_is_complete() {
        let dir = PathBuf::from(format!("/tmp/fend-bootstrap-atomic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rootfs = dir.join("rootfs.img");
        let temp = dir.join("rootfs.img.tmp");
        // Left behind by a build that was killed.
        fs::write(&temp, b"stale").unwrap();

        let error = create_atomically(&rootfs, |image| {
            assert_eq!(image, temp);
            assert!(!image.exists());
            fs::write(image, b"partial").unwrap();
            assert!(!rootfs.exists());
            Err("mke2fs failed".to_string())
        })
        .unwrap_err();
        assert_eq!(error, "mke2fs failed");
        assert!(!rootfs.exists());
        assert!(!temp.exists());

        // Success without an image is still a failure.
        assert!(create_atomically(&rootfs, |_| Ok(())).is_err());
        assert!(!rootfs.exists());

        create_atomically(&rootfs, |image| {
            fs::write(image, b"complete").map_err(|error| error.to_string())
        })
        .unwrap();
        assert_eq!(fs::read(&rootfs).unwrap(), b"complete");
        assert!(!temp.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn relative_runtime_dir_is_refused_before_anything_runs() {
        let options = BootstrapOptions {
            runtime_dir: PathBuf::from("runtime"),
            work_dir: PathBuf::from("/nonexistent/work"),
            tools_dir: PathBuf::from("/nonexistent/tools"),
            rebuild_rootfs: false,
            force_downloads: false,
            skip_claude: true,
            verbose: false,
        };

        let error = ensure_linux_runtime(&options).unwrap_err();

        assert!(error.contains("must be an absolute path"), "{error}");
    }

    #[test]
    fn guest_agent_is_only_looked_up_relative_to_the_host_binary() {
        assert_eq!(
            packaged_fendd_candidates(Path::new("/pkg/cli-linux-x64/bin/fend")),
            [
                PathBuf::from("/pkg/cli-linux-x64/libexec/fendd"),
                PathBuf::from("/pkg/cli-linux-x64/bin/fendd"),
            ]
        );
        assert_eq!(
            packaged_fendd_candidates(Path::new("/repo/target/debug/fend")).last(),
            Some(&PathBuf::from(
                "/repo/fendd/target/x86_64-unknown-linux-musl/release/fendd"
            ))
        );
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

    #[test]
    fn extracts_kernel_version_tokens() {
        assert_eq!(
            extract_kernel_version("Linux version 6.8.0-106-generic (buildd)"),
            Some("6.8.0-106-generic".to_string())
        );
        assert_eq!(extract_kernel_version("garbage"), None);
    }

    #[test]
    fn computes_rootfs_size_with_padding_and_floor() {
        let temp = PathBuf::from(format!(
            "/tmp/fend-bootstrap-size-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        ));
        fs::write(&temp, vec![0_u8; 2 * 1024 * 1024]).unwrap();
        assert_eq!(size_mib(&temp).unwrap(), 2);
        let _ = fs::remove_file(temp);
    }
}
