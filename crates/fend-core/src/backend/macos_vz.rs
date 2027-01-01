//! The macOS backend: `fend-vz-helper`, which runs the VM with
//! Virtualization.framework.
//!
//! The helper reads its configuration as one line of JSON from standard input
//! and prints `{"event":"ready"}` once the VM runs. It stops the VM when its
//! standard input closes, so the VM never outlives this process.

use std::fmt;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::capped_log::{self, LogCompletion};
use super::supervisor::{
    generate_auth_token, prepare_run_dir, prepare_share_source, write_auth_image, SupervisorError,
    LOG_COMPLETION_TIMEOUT,
};
use super::{LaunchError, LaunchRequest, RunningVmHandle};
use crate::auth;
use crate::policy::NetworkMode;
use crate::tools::{resolve_vz_helper, VZ_HELPER_ENV, VZ_HELPER_NAME};
use crate::transport::GuestTransport;

/// The runtime's initrd mounts the root filesystem and starts the guest agent.
const KERNEL_CMDLINE_PREFIX: &str = "console=hvc0 quiet";
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VzOptions {
    /// `None` looks for the installed helper.
    pub helper: Option<PathBuf>,
    /// How long the VM may take to start. Booting the guest is not included.
    pub startup_timeout: Duration,
    /// How long the helper may take to stop before it is killed.
    pub stop_timeout: Duration,
}

impl Default for VzOptions {
    fn default() -> Self {
        Self {
            helper: None,
            startup_timeout: Duration::from_secs(30),
            // The helper itself gives the VM 5 seconds.
            stop_timeout: Duration::from_secs(7),
        }
    }
}

/// Mirrors `HelperConfig` in
/// `macos/fend-vz-helper/Sources/FendVzCore/HelperConfig.swift`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HelperConfig {
    pub kernel_path: PathBuf,
    pub initrd_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub auth_img_path: PathBuf,
    /// Raw disk that the guest can write to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_disk_path: Option<PathBuf>,
    pub cmdline: String,
    pub cpus: u16,
    pub memory_mib: u32,
    pub shares: Vec<ShareSpec>,
    pub network: NetworkMode,
    pub vsock_connect_sock: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_port: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub egress_bridge_sock: Option<PathBuf>,
    pub extra_bridges: Vec<BridgeSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub console_log_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShareSpec {
    pub tag: String,
    pub host_path: PathBuf,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BridgeSpec {
    pub vsock_port: u32,
    pub host_unix_sock: PathBuf,
}

impl HelperConfig {
    /// What the helper is told for `request`. The root filesystem is the VM's
    /// own copy in the run directory, never the installed one or the one that the
    /// user chose.
    pub fn new(request: &LaunchRequest) -> Result<Self, LaunchError> {
        request.validate()?;
        if request.egress_port.is_some() != request.egress_bridge_sock.is_some() {
            return Err(LaunchError::InvalidRequest(
                "the egress port and the egress bridge socket must be set together".to_string(),
            ));
        }
        let artifacts = request.artifacts();
        Ok(Self {
            kernel_path: artifacts.kernel,
            initrd_path: artifacts.initrd,
            rootfs_path: request.run_dir.join("rootfs.img"),
            auth_img_path: auth::image_path(&request.run_dir),
            data_disk_path: request.data_disk_path.clone(),
            cmdline: request.kernel_cmdline(KERNEL_CMDLINE_PREFIX)?,
            cpus: request.cpus,
            memory_mib: request.memory_mib,
            shares: request
                .shares()
                .into_iter()
                .map(|share| ShareSpec {
                    tag: share.name,
                    host_path: share.source,
                    read_only: share.readonly,
                })
                .collect(),
            network: request.network,
            vsock_connect_sock: request.run_dir.join("vsock.sock"),
            egress_port: request.egress_port,
            egress_bridge_sock: request.egress_bridge_sock.clone(),
            extra_bridges: request
                .extra_bridges
                .iter()
                .map(|bridge| BridgeSpec {
                    vsock_port: bridge.host_vsock_port,
                    host_unix_sock: bridge.host_unix_sock.clone(),
                })
                .collect(),
            console_log_path: Some(request.log_dir().join("console.log")),
        })
    }

    /// The config as the single line that the helper reads. JSON escapes line
    /// breaks inside of strings.
    fn to_line(&self) -> Result<Vec<u8>, LaunchError> {
        let mut line = serde_json::to_vec(self)
            .map_err(|error| LaunchError::InvalidRequest(error.to_string()))?;
        line.push(b'\n');
        Ok(line)
    }
}

pub fn launch(request: &LaunchRequest, options: &VzOptions) -> Result<VzVm, LaunchError> {
    let helper = options
        .helper
        .clone()
        .or_else(resolve_vz_helper)
        .ok_or_else(|| {
            LaunchError::MissingRequirement(format!(
                "{VZ_HELPER_NAME} was not found; reinstall fend, or set {VZ_HELPER_ENV} to its path"
            ))
        })?;
    launch_with(request, Command::new(helper), options)
}

fn launch_with(
    request: &LaunchRequest,
    helper: Command,
    options: &VzOptions,
) -> Result<VzVm, LaunchError> {
    let config = HelperConfig::new(request)?;
    let config_line = config.to_line()?;
    request.require_files()?;

    let log_dir = request.log_dir();
    prepare_run_dir(&request.run_dir, &log_dir)?;
    for share in request.shares() {
        prepare_share_source(&share)?;
    }
    // Checked before writing anything, so that a running VM keeps its disks. A
    // socket nobody listens on was left behind by a crash.
    if UnixStream::connect(&config.vsock_connect_sock).is_ok() {
        return Err(SupervisorError::SocketAlreadyExists(config.vsock_connect_sock).into());
    }

    // Dropping `vm` on any early return cleans up whatever was done so far.
    let mut vm = VzVm {
        helper: None,
        auth_token: generate_auth_token()?,
        rootfs: config.rootfs_path,
        auth_image: config.auth_img_path,
        connect_socket: config.vsock_connect_sock,
        log: None,
        stop_timeout: options.stop_timeout,
    };
    clone_rootfs(&request.artifacts().rootfs, &vm.rootfs)
        .map_err(|source| SupervisorError::io("create VM disk", Some(vm.rootfs.clone()), source))?;
    write_auth_image(&vm.auth_image, &vm.auth_token)?;
    vm.start(
        helper,
        &config_line,
        &log_dir.join("vz-helper.log"),
        options.startup_timeout,
    )?;
    Ok(vm)
}

/// A VM run by `fend-vz-helper`. Dropping it stops the VM and deletes its disks.
pub struct VzVm {
    /// Holds the write end of the helper's standard input. Closing that end
    /// stops the VM.
    helper: Option<Child>,
    auth_token: String,
    rootfs: PathBuf,
    auth_image: PathBuf,
    connect_socket: PathBuf,
    log: Option<LogCompletion>,
    stop_timeout: Duration,
}

// Leaves out the auth token so it cannot end up in logs.
impl fmt::Debug for VzVm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VzVm")
            .field("helper_pid", &self.helper.as_ref().map(Child::id))
            .field("connect_socket", &self.connect_socket)
            .finish_non_exhaustive()
    }
}

impl RunningVmHandle for VzVm {
    fn auth_token(&self) -> &str {
        &self.auth_token
    }

    fn transport(&self) -> GuestTransport {
        GuestTransport::UnixBridge {
            socket_path: self.connect_socket.clone(),
        }
    }

    fn is_running(&mut self) -> bool {
        self.helper
            .as_mut()
            .is_some_and(|helper| matches!(helper.try_wait(), Ok(None)))
    }
}

impl VzVm {
    /// Start the helper and wait until the VM runs.
    fn start(
        &mut self,
        mut command: Command,
        config_line: &[u8],
        log: &Path,
        timeout: Duration,
    ) -> Result<(), LaunchError> {
        let (log_pipe, log_completion) = capped_log::create(log).map_err(|source| {
            SupervisorError::io("create helper log", Some(log.to_path_buf()), source)
        })?;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log_pipe)
            .spawn()
            .map_err(|source| {
                let program = PathBuf::from(command.get_program());
                SupervisorError::io("start VM helper", Some(program), source)
            })?;
        // Holds our copy of the pipe, which has to be closed for the log to end.
        drop(command);
        self.log = Some(log_completion);
        let stdout = child.stdout.take();
        let helper = self.helper.insert(child);

        if let Some(stdin) = helper.stdin.as_mut() {
            match stdin.write_all(config_line) {
                // The helper is gone already. Its log tells why.
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                result => result.map_err(|source| {
                    SupervisorError::io("send VM helper configuration", None, source)
                })?,
            }
        }

        let failure = match stdout.map(|stdout| wait_until_ready(stdout, timeout)) {
            Some(Ok(true)) => return Ok(()),
            Some(Err(_)) => format!("did not start the VM within {:.1}s", timeout.as_secs_f64()),
            Some(Ok(false)) | None => {
                // The log is only complete once the helper is gone.
                self.stop_helper();
                "stopped before the VM was running".to_string()
            }
        };
        let reason = last_line(log).map_or_else(String::new, |line| format!(": {line}"));
        Err(LaunchError::Helper(format!(
            "the VM helper {failure}{reason} (see {})",
            log.display()
        )))
    }

    fn stop_helper(&mut self) {
        let Some(mut helper) = self.helper.take() else {
            return;
        };
        drop(helper.stdin.take());
        let start = Instant::now();
        while matches!(helper.try_wait(), Ok(None)) {
            if start.elapsed() >= self.stop_timeout {
                let _ = helper.kill();
                break;
            }
            thread::sleep(STOP_POLL_INTERVAL);
        }
        let _ = helper.wait();
        if let Some(log) = self.log.take() {
            log.wait(LOG_COMPLETION_TIMEOUT);
        }
    }
}

impl Drop for VzVm {
    fn drop(&mut self) {
        self.stop_helper();
        // The helper removes its socket unless it had to be killed.
        for path in [&self.rootfs, &self.auth_image, &self.connect_socket] {
            let _ = fs::remove_file(path);
        }
    }
}

#[derive(Deserialize)]
struct HelperEvent {
    event: String,
}

fn is_ready_event(line: &str) -> bool {
    serde_json::from_str::<HelperEvent>(line).is_ok_and(|message| message.event == "ready")
}

/// Whether the helper reported a running VM before it closed its output. An
/// error means that `timeout` passed first.
fn wait_until_ready(
    stdout: ChildStdout,
    timeout: Duration,
) -> Result<bool, mpsc::RecvTimeoutError> {
    let (sender, receiver) = mpsc::channel();
    // Pipes have no read timeout. The thread ends with the helper at the latest.
    thread::spawn(move || {
        let ready = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .any(|line| is_ready_event(&line));
        let _ = sender.send(ready);
    });
    receiver.recv_timeout(timeout)
}

fn last_line(log: &Path) -> Option<String> {
    let log = fs::read(log).ok()?;
    String::from_utf8_lossy(&log)
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_string())
}

/// Give the VM its own writable copy of the root filesystem, replacing one that
/// a crash left behind.
fn clone_rootfs(source: &Path, destination: &Path) -> io::Result<()> {
    match fs::remove_file(destination) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    if !clone_file(source, destination)? {
        fs::copy(source, destination)?;
    }
    // Both ways keep the permissions of the original, which may be read-only.
    fs::set_permissions(destination, fs::Permissions::from_mode(0o600))
}

/// Create an instant copy-on-write copy. False if that is not possible, for
/// example because the files are on different volumes.
#[cfg(target_os = "macos")]
fn clone_file(source: &Path, destination: &Path) -> io::Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let source = CString::new(source.as_os_str().as_bytes())?;
    let destination = CString::new(destination.as_os_str().as_bytes())?;
    // SAFETY: both are valid C strings for the duration of the call.
    Ok(unsafe { libc::clonefile(source.as_ptr(), destination.as_ptr(), 0) } == 0)
}

#[cfg(not(target_os = "macos"))]
fn clone_file(_source: &Path, _destination: &Path) -> io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{bridge, extra_share, sample_request};
    use super::*;
    use crate::storage::StorageMode;
    use std::os::unix::net::UnixListener;

    /// Stands in for the helper: saves its configuration to `config`, reports a
    /// running VM and creates `stopped` once its standard input closes.
    const WELL_BEHAVED: &str = r#"
        IFS= read -r config
        printf '%s\n' "$config" > "$1/config"
        echo '{"event":"starting"}'
        echo '{"event":"ready"}'
        cat > "$1/rest"
        touch "$1/stopped"
    "#;

    /// A run directory and an installed runtime with a read-only disk.
    struct Fixture {
        root: PathBuf,
        request: LaunchRequest,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            // Not temp_dir(): socket paths have to stay short.
            let root = PathBuf::from(format!("/tmp/fend-core-vz-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let request = sample_request(&root);
            fs::create_dir_all(&request.project).unwrap();
            fs::create_dir_all(&request.runtime_dir).unwrap();
            for file in ["vmlinuz", "initrd", "rootfs.img"] {
                fs::write(request.runtime_dir.join(file), file).unwrap();
            }
            let rootfs = request.runtime_dir.join("rootfs.img");
            fs::set_permissions(rootfs, fs::Permissions::from_mode(0o444)).unwrap();
            Self { root, request }
        }

        fn launch(&self, script: &str, options: &VzOptions) -> Result<VzVm, LaunchError> {
            let mut helper = Command::new("sh");
            helper.args(["-c", script, "sh"]).arg(&self.root);
            launch_with(&self.request, helper, options)
        }

        fn assert_no_vm_files(&self) {
            for file in ["rootfs.img", "auth.img", "vsock.sock"] {
                assert!(!self.request.run_dir.join(file).exists(), "{file}");
            }
            assert!(self.request.runtime_dir.join("rootfs.img").exists());
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn config_matches_the_swift_helper() {
        let mut request = sample_request(Path::new("/fend"));
        request.network = NetworkMode::Proxy;
        request.egress_port = Some(1028);
        request.egress_bridge_sock = Some("/fend/run/egress.sock".into());
        request.extra_bridges = vec![bridge(5432, 2000)];

        let line = HelperConfig::new(&request).unwrap().to_line().unwrap();

        assert_eq!(
            String::from_utf8(line).unwrap(),
            concat!(
                r#"{"kernel_path":"/fend/runtime/vmlinuz","#,
                r#""initrd_path":"/fend/runtime/initrd","#,
                r#""rootfs_path":"/fend/run/rootfs.img","#,
                r#""auth_img_path":"/fend/run/auth.img","#,
                r#""cmdline":"console=hvc0 quiet fend.epoch=12345 fend.cwd=L3dvcmtzcGFjZQ== "#,
                r#"fend.auth=1 fend.storage=direct-rw fend.egress_port=1028 "#,
                r#"fend.bridges=5432:2000","#,
                r#""cpus":4,"memory_mib":4096,"#,
                r#""shares":["#,
                r#"{"tag":"workspace","host_path":"/fend/project with spaces","read_only":false},"#,
                r#"{"tag":"cache","host_path":"/fend/cache","read_only":false},"#,
                r#"{"tag":"tools","host_path":"/fend/tools","read_only":true}],"#,
                r#""network":"proxy","#,
                r#""vsock_connect_sock":"/fend/run/vsock.sock","#,
                r#""egress_port":1028,"egress_bridge_sock":"/fend/run/egress.sock","#,
                r#""extra_bridges":[{"vsock_port":2000,"host_unix_sock":"/run/2000.sock"}],"#,
                r#""console_log_path":"/fend/run/logs/console.log"}"#,
                "\n"
            )
        );
    }

    #[test]
    fn config_is_one_line_and_leaves_out_unset_fields() {
        let mut request = sample_request(Path::new("/fend"));
        request.project = "/fend/a\nb".into();
        for (network, name) in [(NetworkMode::Off, "off"), (NetworkMode::Direct, "direct")] {
            request.network = network;
            let line = HelperConfig::new(&request).unwrap().to_line().unwrap();

            assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1);
            let config: serde_json::Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(config["network"], name);
            assert_eq!(config["shares"][0]["host_path"], "/fend/a\nb");
            assert_eq!(config["extra_bridges"], serde_json::json!([]));
            assert!(config.get("data_disk_path").is_none());
            assert!(config.get("egress_port").is_none());
            assert!(config.get("egress_bridge_sock").is_none());
        }
    }

    #[test]
    fn config_carries_disks_and_extra_shares() {
        let mut request = sample_request(Path::new("/fend"));
        request.storage_mode = StorageMode::PersistentDisk;
        request.data_disk_path = Some("/fend/run/data.img".into());
        request.rootfs_path = Some("/images/root.img".into());
        request.extra_shares = vec![extra_share("docs", "/docs")];
        let line = HelperConfig::new(&request).unwrap().to_line().unwrap();

        let config: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(config["data_disk_path"], "/fend/run/data.img");
        // A copy of the image, which itself is left alone.
        assert_eq!(config["rootfs_path"], "/fend/run/rootfs.img");
        assert_eq!(
            config["shares"],
            serde_json::json!([
                {"tag": "cache", "host_path": "/fend/cache", "read_only": false},
                {"tag": "tools", "host_path": "/fend/tools", "read_only": true},
                {"tag": "docs", "host_path": "/docs", "read_only": true},
            ])
        );
    }

    #[test]
    fn egress_port_and_socket_belong_together() {
        let mut request = sample_request(Path::new("/fend"));
        request.network = NetworkMode::Proxy;
        request.egress_port = Some(1028);
        assert!(matches!(
            HelperConfig::new(&request),
            Err(LaunchError::InvalidRequest(_))
        ));
    }

    #[test]
    fn vm_runs_until_it_is_dropped() {
        let fixture = Fixture::new("run");
        let run_dir = &fixture.request.run_dir;
        // Left behind by a crash. A datagram socket creates the same S_IFSOCK
        // inode without calling listen(), so a sibling test thread's fork()
        // before exec() cannot make UnixStream::connect() succeed against it.
        fs::create_dir_all(run_dir).unwrap();
        fs::write(run_dir.join("rootfs.img"), "stale").unwrap();
        drop(std::os::unix::net::UnixDatagram::bind(run_dir.join("vsock.sock")).unwrap());

        let mut vm = fixture.launch(WELL_BEHAVED, &VzOptions::default()).unwrap();

        assert_eq!(
            fs::read(fixture.root.join("config")).unwrap(),
            HelperConfig::new(&fixture.request)
                .unwrap()
                .to_line()
                .unwrap()
        );
        let rootfs = run_dir.join("rootfs.img");
        assert_eq!(fs::read(&rootfs).unwrap(), b"rootfs.img");
        assert_eq!(mode(&rootfs), 0o600);
        let auth_image = run_dir.join("auth.img");
        assert_eq!(auth::read_image(&auth_image).unwrap(), vm.auth_token());
        assert_eq!(mode(&auth_image), 0o600);
        assert_eq!(mode(run_dir), 0o700);
        assert!(fixture.request.cache_dir.is_dir());
        assert!(!format!("{vm:?}").contains(vm.auth_token()));
        assert_eq!(
            vm.transport(),
            GuestTransport::UnixBridge {
                socket_path: run_dir.join("vsock.sock")
            }
        );

        // The helper would have noticed a closed standard input by now.
        thread::sleep(Duration::from_millis(200));
        assert!(vm.is_running());
        assert!(!fixture.root.join("stopped").exists());

        drop(vm);

        // Only reached by a helper that saw the end of its input, not by one
        // that was killed.
        assert!(fixture.root.join("stopped").exists());
        assert_eq!(fs::read(fixture.root.join("rest")).unwrap(), b"");
        fixture.assert_no_vm_files();
    }

    #[test]
    fn a_replacement_root_filesystem_is_only_copied() {
        let mut fixture = Fixture::new("rootfs");
        let image = fixture.root.join("my.img");
        fs::write(&image, "mine").unwrap();
        fixture.request.rootfs_path = Some(image.clone());
        // Not needed then.
        fs::remove_file(fixture.request.runtime_dir.join("rootfs.img")).unwrap();

        let vm = fixture.launch(WELL_BEHAVED, &VzOptions::default()).unwrap();
        let copy = fixture.request.run_dir.join("rootfs.img");
        assert_eq!(fs::read(&copy).unwrap(), b"mine");
        fs::write(&copy, "changed by the guest").unwrap();
        drop(vm);

        assert!(!copy.exists());
        assert_eq!(fs::read(&image).unwrap(), b"mine");
    }

    #[test]
    fn helper_log_is_limited() {
        let fixture = Fixture::new("log-limit");
        let script = r#"
            head -c 12000000 /dev/zero >&2
            echo '{"event":"ready"}'
            cat > /dev/null
        "#;
        drop(fixture.launch(script, &VzOptions::default()).unwrap());

        let log = fixture.request.log_dir().join("vz-helper.log");
        assert_eq!(
            fs::metadata(log).unwrap().len(),
            capped_log::MAX_LOG_SIZE as u64
        );
    }

    #[test]
    fn helper_that_does_not_stop_is_killed() {
        let fixture = Fixture::new("stuck");
        let options = VzOptions {
            stop_timeout: Duration::from_millis(50),
            ..VzOptions::default()
        };
        let vm = fixture
            .launch(r#"echo '{"event":"ready"}'; exec sleep 60"#, &options)
            .unwrap();

        let start = Instant::now();
        drop(vm);

        assert!(start.elapsed() < Duration::from_secs(30));
        fixture.assert_no_vm_files();
    }

    #[test]
    fn failed_start_reports_the_reason_and_cleans_up() {
        let fixture = Fixture::new("fail");
        let error = fixture
            .launch(
                "echo 'fend-vz-helper: no entitlement' >&2; exit 1",
                &VzOptions::default(),
            )
            .unwrap_err();

        assert!(matches!(error, LaunchError::Helper(_)), "{error}");
        let message = error.to_string();
        assert!(
            message.contains("stopped before the VM was running: fend-vz-helper: no entitlement")
        );
        assert!(message.contains("vz-helper.log"));
        fixture.assert_no_vm_files();
    }

    #[test]
    fn start_times_out_without_a_ready_event() {
        let fixture = Fixture::new("timeout");
        let options = VzOptions {
            startup_timeout: Duration::from_millis(100),
            ..VzOptions::default()
        };
        let error = fixture
            .launch("echo '{\"event\":\"starting\"}'; cat > /dev/null", &options)
            .unwrap_err();

        assert!(error.to_string().contains("within 0.1s"), "{error}");
        fixture.assert_no_vm_files();
    }

    #[test]
    fn run_dir_of_a_running_vm_is_left_alone() {
        let fixture = Fixture::new("busy");
        let run_dir = &fixture.request.run_dir;
        fs::create_dir_all(run_dir).unwrap();
        fs::write(run_dir.join("rootfs.img"), "other vm").unwrap();
        let _listener = UnixListener::bind(run_dir.join("vsock.sock")).unwrap();

        let error = fixture
            .launch(WELL_BEHAVED, &VzOptions::default())
            .unwrap_err();

        assert!(matches!(
            error,
            LaunchError::Supervisor(SupervisorError::SocketAlreadyExists(_))
        ));
        assert_eq!(fs::read(run_dir.join("rootfs.img")).unwrap(), b"other vm");
        assert!(!fixture.root.join("config").exists());
    }

    #[test]
    fn missing_runtime_or_helper_is_reported() {
        let fixture = Fixture::new("missing");
        let options = VzOptions {
            helper: Some(fixture.root.join("no-such-helper")),
            ..VzOptions::default()
        };
        let error = launch(&fixture.request, &options).unwrap_err();
        assert!(error.to_string().contains("no-such-helper"), "{error}");
        fixture.assert_no_vm_files();

        fs::remove_file(fixture.request.runtime_dir.join("initrd")).unwrap();
        let error = launch(&fixture.request, &options).unwrap_err();
        assert!(matches!(error, LaunchError::MissingRequirement(_)));
    }
}
