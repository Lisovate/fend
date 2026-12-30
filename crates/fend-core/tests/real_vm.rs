//! Real VMs, and commands in them that try to get out.
//!
//! These boot whatever this host runs VMs with: QEMU with KVM on Linux, and
//! Virtualization.framework on macOS. Everything goes through a real daemon, just
//! as with `fend`. All servers are local, so nothing here needs the internet.
//!
//! Without `FEND_REAL_VM_TESTS=1` every test returns right away:
//!
//! ```bash
//! FEND_REAL_VM_TESTS=1 cargo test -p fend-core --test real_vm -- --test-threads=1 --nocapture
//! ```
//!
//! The guest needs what is in `scripts/rootfs.Dockerfile`: bash, curl, iproute2,
//! openssl and perl.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fend_core::client::{DaemonClient, RemoteCommand, VmSession};
use fend_core::daemon::{self, DaemonConfig};
use fend_core::ipc::VmConfig;
use fend_core::policy::{CeilingSource, EgressPolicy, HostRule, NetworkMode};
use fend_core::storage::persistent::PersistentDisk;
use fend_core::storage::staged::ChangeKind;
use fend_core::storage::{ExtraShare, StorageMode};
use fend_core::wire::{CommandEvent, OutputStream};

const ENABLE_ENV: &str = "FEND_REAL_VM_TESTS";
const RUNTIME_DIR_ENV: &str = "FEND_RUNTIME_DIR";
/// Makes [`daemon_process`] run a daemon in this directory.
const DAEMON_ROOT_ENV: &str = "FEND_REAL_VM_DAEMON_ROOT";

const TIMEOUT: Duration = Duration::from_secs(30);
const COMMAND_TIMEOUT_SECS: u64 = 300;

const MIB: usize = 1024 * 1024;
/// The same for the logs of both backends.
const MAX_LOG_SIZE: usize = 4 * MIB;
const LOG_LIMIT_NOTICE: &str = "[fend: log size limit reached, further output is dropped]";

const READ_ONLY: &[&str] = &["Read-only file system", "Permission denied"];
const FORBIDDEN: &[&str] = &["Permission denied", "Operation not permitted"];
const DISK_FULL: &[&str] = &["No space left on device"];
const UNREACHABLE: &[&str] = &["Network is unreachable"];
const REFUSED: &[&str] = &["Connection refused"];

// What the host needs

/// The guest runtime, once it is clear that this host can run VMs. Fails with
/// everything that is missing: these tests were asked for, so skipping them would
/// be misleading.
fn runtime_dir() -> &'static Path {
    static RUNTIME_DIR: OnceLock<PathBuf> = OnceLock::new();
    RUNTIME_DIR.get_or_init(|| {
        let dir = non_empty_env(RUNTIME_DIR_ENV).unwrap_or_else(|| {
            let home = env::var_os("HOME").expect("HOME is not set");
            Path::new(&home).join(".fend/runtime").join(RUNTIME_NAME)
        });
        let mut problems = host_problems();
        for name in ["vmlinuz", "initrd", "rootfs.img"] {
            let path = dir.join(name);
            if let Err(error) = fs::File::open(&path) {
                problems.push(format!(
                    "{}: {error}. Build a runtime with `{BUILD_RUNTIME} --output-dir DIR` and \
                     set {RUNTIME_DIR_ENV}=DIR",
                    path.display()
                ));
            }
        }
        assert!(
            problems.is_empty(),
            "{ENABLE_ENV}=1 is set, but this host cannot run the VMs:\n  - {}",
            problems.join("\n  - ")
        );
        dir
    })
}

fn non_empty_env(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "linux")]
const RUNTIME_NAME: &str = "linux-x86_64";
#[cfg(target_os = "linux")]
const BUILD_RUNTIME: &str = "./scripts/prepare-linux-runtime.sh";

#[cfg(target_os = "linux")]
fn host_problems() -> Vec<String> {
    use fend_core::tools::{qemu_binary_name, resolve_qemu, resolve_virtiofsd};

    let mut problems = Vec::new();
    // SAFETY: geteuid() cannot fail and touches no memory.
    if unsafe { libc::geteuid() } == 0 {
        problems.push(
            "Run the tests as a regular user. Commands in a VM are never root, and could not \
             write to a workspace that belongs to root"
                .to_string(),
        );
    }
    for (device, advice) in [
        (
            "/dev/kvm",
            "Enable virtualization, load the module kvm_intel or kvm_amd, and join the group: \
             `sudo usermod -aG kvm $USER`",
        ),
        (
            "/dev/vhost-vsock",
            "Load its module with `sudo modprobe vhost_vsock`, and make sure that you may open \
             the device",
        ),
    ] {
        let opened = fs::OpenOptions::new().read(true).write(true).open(device);
        if let Err(error) = opened {
            problems.push(format!("{device}: {error}. {advice}"));
        }
    }
    if resolve_qemu().is_none() {
        problems.push(format!("Install {}", qemu_binary_name()));
    }
    match resolve_virtiofsd() {
        None => problems.push("Install virtiofsd, or set FEND_VIRTIOFSD to its path".to_string()),
        Some(virtiofsd) => {
            let missing = virtiofsd.unsupported_flags();
            if !missing.is_empty() {
                problems.push(format!(
                    "{} is too old for {}. Install a newer one with `cargo install virtiofsd`",
                    virtiofsd.path.display(),
                    missing.join(" and ")
                ));
            }
        }
    }
    problems
}

#[cfg(not(target_os = "linux"))]
const RUNTIME_NAME: &str = "macos-arm64";
#[cfg(not(target_os = "linux"))]
const BUILD_RUNTIME: &str = "./scripts/prepare-macos-runtime.sh";

/// Also tells the daemon where the helper is, as it is not next to this test.
#[cfg(not(target_os = "linux"))]
fn host_problems() -> Vec<String> {
    use fend_core::tools::VZ_HELPER_ENV;

    let helper = non_empty_env(VZ_HELPER_ENV).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../macos/fend-vz-helper/.build/release/fend-vz-helper")
    });
    if !helper.is_file() {
        return vec![format!(
            "{} is missing. Build it with `swift build -c release --package-path \
             macos/fend-vz-helper`, and sign it with `codesign --force --sign - --entitlements \
             macos/fend-vz-helper/entitlements.plist PATH`. Or set {VZ_HELPER_ENV}",
            helper.display()
        )];
    }
    env::set_var(VZ_HELPER_ENV, helper);
    Vec::new()
}

// The daemon

enum Runner {
    Thread(JoinHandle<io::Result<()>>),
    /// So that it can be killed.
    Process(Child),
}

struct TestDaemon {
    root: PathBuf,
    client: DaemonClient,
    runner: Option<Runner>,
    /// One daemon at a time, whatever `--test-threads` says: the daemons of a user
    /// start with the same vsock addresses, which only one VM can have.
    _turn: MutexGuard<'static, ()>,
}

impl TestDaemon {
    /// Returns `None` if these tests are not enabled.
    fn start() -> Option<Self> {
        let mut daemon = Self::new()?;
        daemon.run_in_thread();
        Some(daemon)
    }

    fn start_as_process() -> Option<Self> {
        let mut daemon = Self::new()?;
        let process = Command::new(env::current_exe().unwrap())
            .args(["--exact", "daemon_process", "--nocapture"])
            .env(DAEMON_ROOT_ENV, &daemon.root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        daemon.runner = Some(Runner::Process(process));
        daemon.wait_until_up();
        Some(daemon)
    }

    fn new() -> Option<Self> {
        static TURN: Mutex<()> = Mutex::new(());
        static NEXT: AtomicU32 = AtomicU32::new(0);

        if env::var_os(ENABLE_ENV).is_none_or(|value| value != "1") {
            eprintln!("skipped, as {ENABLE_ENV}=1 is not set");
            return None;
        }
        runtime_dir();
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);

        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        // Not temp_dir(): socket paths have to stay short.
        let root = PathBuf::from(format!("/tmp/fend-vm-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["project", "cache", "tools"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        // Paths of VMs are canonical, and /tmp is a symlink on macOS.
        let root = fs::canonicalize(root).unwrap();
        let config = daemon_config(&root);
        Some(Self {
            client: DaemonClient::new(config.socket_path, config.state_dir),
            root,
            runner: None,
            _turn: turn,
        })
    }

    fn run_in_thread(&mut self) {
        let config = daemon_config(&self.root);
        self.runner = Some(Runner::Thread(thread::spawn(move || daemon::run(config))));
        self.wait_until_up();
    }

    fn wait_until_up(&mut self) {
        let deadline = Instant::now() + TIMEOUT;
        while self.client.status().is_err() {
            let has_exited = match self.runner.as_mut().unwrap() {
                Runner::Thread(thread) => thread.is_finished(),
                Runner::Process(process) => process.try_wait().unwrap().is_some(),
            };
            assert!(!has_exited, "the daemon exited: {:?}", self.join());
            assert!(Instant::now() < deadline, "the daemon does not answer");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn join(&mut self) -> Result<(), String> {
        match self.runner.take() {
            None => Ok(()),
            Some(Runner::Thread(thread)) => thread
                .join()
                .map_err(|_| "it panicked".to_string())?
                .map_err(|error| error.to_string()),
            Some(Runner::Process(mut process)) => match process.wait() {
                Ok(status) if status.success() => Ok(()),
                result => Err(format!("{result:?}")),
            },
        }
    }

    fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    /// A VM without a network that writes to the project directly.
    fn vm_config(&self) -> VmConfig {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        VmConfig {
            project: self.project(),
            runtime_dir: runtime_dir().to_path_buf(),
            cache_dir: self.root.join("cache"),
            tools_dir: self.root.join("tools"),
            guest_workspace: "/workspace".to_string(),
            cpus: 2,
            memory_mib: 1024,
            network: NetworkMode::Off,
            egress_policy: EgressPolicy::default(),
            egress_proxy_sock: None,
            ca_cert_path: None,
            extra_bridges: Vec::new(),
            storage_mode: StorageMode::DirectRw,
            disk_mib: 0,
            rootfs_path: None,
            extra_shares: Vec::new(),
            isolated: false,
            // For certificates, among others.
            epoch: now.as_secs() as i64,
        }
    }

    fn boot(&self, config: VmConfig) -> VmSession {
        for _ in 0..8 {
            match self.client.ensure_vm(config.clone()) {
                Ok(vm) => {
                    assert!(vm.booted, "{} was already running", vm.vm_id);
                    return vm;
                }
                // The user's own daemon has a VM at this vsock address. The next
                // attempt gets another one.
                Err(error) if self.logs_contain("unable to set guest cid") => {
                    eprintln!("trying the next vsock address: {error}");
                }
                Err(error) => panic!("cannot boot a VM: {error}"),
            }
        }
        panic!("found no free vsock address");
    }

    fn exec(&self, vm: &VmSession, cmd: &str, args: &[&str]) -> Output {
        let command = RemoteCommand {
            cmd: cmd.to_string(),
            args: args.iter().map(ToString::to_string).collect(),
            env: BTreeMap::from([("LC_ALL".to_string(), "C".to_string())]),
            cwd: "/workspace".to_string(),
        };
        let mut running = self
            .client
            .exec(&vm.vm_id, command, Some(COMMAND_TIMEOUT_SECS))
            .unwrap();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = loop {
            match running.next_event().unwrap() {
                CommandEvent::Output { stream, data } => match stream {
                    OutputStream::Stdout => stdout.extend(data),
                    OutputStream::Stderr => stderr.extend(data),
                },
                CommandEvent::Exit { code } => break code,
            }
        };
        Output {
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
            code,
        }
    }

    fn run(&self, vm: &VmSession, script: &str) -> Output {
        self.exec(vm, "bash", &["-c", script])
    }

    /// Run a script that has to succeed, and return what it prints.
    fn sh(&self, vm: &VmSession, script: &str) -> String {
        let output = self.run(vm, script);
        assert_eq!(output.code, 0, "{script}\n{output:?}");
        output.stdout
    }

    /// Run a script that has to fail for one of these reasons.
    fn assert_fails(&self, vm: &VmSession, script: &str, reasons: &[&str]) {
        let output = self.run(vm, script);
        assert_ne!(output.code, 0, "{script}\n{output:?}");
        assert!(
            reasons.iter().any(|reason| output.stderr.contains(reason)),
            "{script}\nexpected one of {reasons:?}\n{output:?}"
        );
    }

    /// Send a request to the egress proxy as it is, and return the answer.
    fn proxy_request(&self, vm: &VmSession, request: &str) -> String {
        let script = "exec 3<>/dev/tcp/127.0.0.1/18080 && printf %s \"$1\" >&3 \
                      && timeout 30 cat <&3";
        let output = self.exec(vm, "bash", &["-c", script, "bash", request]);
        assert_eq!(output.code, 0, "{request}\n{output:?}");
        output.stdout
    }

    fn assert_proxy_denies(&self, vm: &VmSession, request: &str, reason: &str) {
        let response = self.proxy_request(vm, request);
        assert!(
            response.starts_with("HTTP/1.1 403 ") && response.contains(reason),
            "{request}\nexpected 403 with {reason:?}\n{response}"
        );
    }

    /// The logs of all VMs that still have a run directory.
    fn logs(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let run_dirs = fs::read_dir(self.root.join("state/vms"));
        run_dirs
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|run_dir| fs::read_dir(run_dir.path().join("logs")).ok())
            .flatten()
            .flatten()
            .filter_map(|log| Some((log.path(), fs::read(log.path()).ok()?)))
            .collect()
    }

    fn logs_contain(&self, text: &str) -> bool {
        self.logs()
            .iter()
            .any(|(_, log)| String::from_utf8_lossy(log).contains(text))
    }
}

impl Drop for TestDaemon {
    /// VMs must not stay behind, whatever happened.
    fn drop(&mut self) {
        let has_failed = thread::panicking();
        if has_failed {
            for (path, log) in self.logs() {
                let end = &log[log.len().saturating_sub(4096)..];
                let end = String::from_utf8_lossy(end);
                eprintln!("--- end of {} ---\n{end}", path.display());
            }
        }
        let result = match self.client.shutdown() {
            Ok(()) => self.join(),
            Err(error) => Err(format!("cannot shut down the daemon: {error}")),
        };
        if has_failed {
            eprintln!("the files are kept in {}", self.root.display());
            return;
        }
        let _ = fs::remove_dir_all(&self.root);
        result.unwrap();
    }
}

fn daemon_config(root: &Path) -> DaemonConfig {
    let mut config = DaemonConfig::new(root.join("run/daemon.sock"), root.join("state"));
    config.home_dir = root.join("home");
    // Not the policies of whoever runs the tests.
    config.ceilings = CeilingSource::Files {
        org: root.join("org.toml"),
        user: root.join("user.toml"),
    };
    config
}

#[derive(Debug)]
struct Output {
    stdout: String,
    stderr: String,
    code: i32,
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

fn read(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Unlike `Path::exists`, this also finds dangling symlinks.
fn exists(path: impl AsRef<Path>) -> bool {
    fs::symlink_metadata(path).is_ok()
}

// Servers on the host

/// A port of the host that no guest may get to.
struct Untouchable(TcpListener);

impl Untouchable {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Self(listener)
    }

    fn port(&self) -> u16 {
        self.0.local_addr().unwrap().port()
    }

    fn assert_untouched(&self) {
        let error = self.0.accept().expect_err("a guest reached the host");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
}

fn read_head(stream: &mut impl Read) -> io::Result<String> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

fn write_response(stream: &mut impl Write, status: &str, body: &str) -> io::Result<()> {
    let len = body.len();
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}"
    )
}

/// A private address of this host other than loopback. Nothing is sent to find it.
fn private_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if ip.is_private() => Some(ip.into()),
        _ => None,
    }
}

/// Stands in for a proxy that the user runs. It answers plain HTTP by itself, and
/// leads every tunnel to one local port.
struct ExternalProxy {
    socket_path: PathBuf,
    tunnel_port: Arc<AtomicU16>,
    /// The first line of each request.
    requests: Arc<Mutex<Vec<String>>>,
}

impl ExternalProxy {
    const BODY: &'static str = "from the external proxy";

    fn start(socket_path: PathBuf) -> Self {
        let listener = UnixListener::bind(&socket_path).unwrap();
        let proxy = Self {
            socket_path,
            tunnel_port: Arc::default(),
            requests: Arc::default(),
        };
        let (tunnel_port, requests) = (proxy.tunnel_port.clone(), proxy.requests.clone());
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (tunnel_port, requests) = (tunnel_port.clone(), requests.clone());
                thread::spawn(move || {
                    let port = tunnel_port.load(Ordering::SeqCst);
                    // The guest may hang up at any time.
                    let _ = Self::serve(stream, port, &requests);
                });
            }
        });
        proxy
    }

    fn serve(
        mut client: UnixStream,
        tunnel_port: u16,
        requests: &Mutex<Vec<String>>,
    ) -> io::Result<()> {
        let head = read_head(&mut client)?;
        let line = head.lines().next().unwrap_or_default().to_string();
        let is_tunnel = line.starts_with("CONNECT ");
        requests.lock().unwrap().push(line);
        if !is_tunnel {
            return write_response(&mut client, "200 OK", Self::BODY);
        }

        let mut server = TcpStream::connect(("127.0.0.1", tunnel_port))?;
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let (mut from_client, mut to_server) = (client.try_clone()?, server.try_clone()?);
        thread::spawn(move || {
            let _ = io::copy(&mut from_client, &mut to_server);
            let _ = to_server.shutdown(Shutdown::Write);
        });
        let result = io::copy(&mut server, &mut client);
        let _ = client.shutdown(Shutdown::Both);
        result.map(drop)
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

// Network

/// A VM without a network card has nothing to send a packet with.
fn assert_no_way_out(daemon: &TestDaemon, vm: &VmSession) {
    for target in [
        "tcp/1.1.1.1/443",
        "tcp/169.254.169.254/80",
        // The host, as seen from the networks of QEMU and Virtualization.framework.
        "tcp/10.0.2.2/80",
        "tcp/192.168.64.1/80",
        "udp/1.1.1.1/53",
    ] {
        let script = format!("timeout 10 bash -c 'echo probe > /dev/{target}'");
        daemon.assert_fails(vm, &script, UNREACHABLE);
    }
    let lookup = daemon.run(vm, "timeout 30 getent hosts example.com");
    assert_ne!(lookup.code, 0, "{lookup:?}");
}

#[test]
fn guests_have_loopback_but_no_network_card() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let host = Untouchable::new();
    for network in [NetworkMode::Off, NetworkMode::Proxy] {
        let vm = daemon.boot(VmConfig {
            network,
            ..daemon.vm_config()
        });
        assert_eq!(vm.egress_active, network == NetworkMode::Proxy);
        assert_eq!(daemon.sh(&vm, "ls /sys/class/net"), "lo\n");
        let loopback = daemon.sh(&vm, "ip -o link show lo");
        assert!(loopback.contains("LOOPBACK,UP"), "{loopback}");
        let routes = "ip route show && ip -6 route show default";
        assert_eq!(daemon.sh(&vm, routes), "");

        let output = daemon.sh(
            &vm,
            r#"
            perl -MIO::Socket::INET -e '
                $| = 1;
                my $server = IO::Socket::INET->new(Listen => 1, LocalAddr => "127.0.0.1:8123")
                    or die "cannot listen: $!";
                print "ready\n";
                my $client = $server->accept;
                print $client "over loopback\n";
            ' > /tmp/server.log &
            for _ in $(seq 100); do
                grep -qs ready /tmp/server.log && break
                sleep 0.1
            done
            cat < /dev/tcp/127.0.0.1/8123
            "#,
        );
        assert_eq!(output, "over loopback\n");

        // The loopback interface is the guest's own, not that of the host.
        let script = format!("echo probe > /dev/tcp/127.0.0.1/{}", host.port());
        daemon.assert_fails(&vm, &script, REFUSED);
        if network == NetworkMode::Off {
            daemon.assert_fails(&vm, "echo probe > /dev/tcp/127.0.0.1/18080", REFUSED);
        }
        assert_no_way_out(&daemon, &vm);

        drop(vm);
        assert_eq!(daemon.client.stop(None, None).unwrap(), 1);
    }
    host.assert_untouched();
}

fn rules(texts: &[&str]) -> Vec<HostRule> {
    let rules = texts.iter().map(|text| HostRule::parse(text).unwrap());
    rules.collect()
}

#[test]
fn the_egress_proxy_does_not_lead_to_the_host() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let host = Untouchable::new();
    let port = host.port();
    let vm = daemon.boot(VmConfig {
        network: NetworkMode::Proxy,
        ..daemon.vm_config()
    });
    let to_host = format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n");
    let to_host_ip = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
    let metadata = "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n\
                    Host: 169.254.169.254\r\n\r\n";

    // The default policy allows nothing.
    daemon.assert_proxy_denies(&vm, &to_host, "not in the allowlist");
    daemon.assert_proxy_denies(&vm, &to_host_ip, "raw IP address");
    daemon.assert_proxy_denies(&vm, metadata, "raw IP address");
    // As ordinary clients see it. They find the proxy through their environment.
    let http = "curl -sS -o /dev/null -w '%{http_code}' http://denied.fend.test/";
    assert_eq!(daemon.sh(&vm, http), "403");
    let https = "curl -sS -o /dev/null -w '%{http_connect}' https://denied.fend.test/";
    let output = daemon.run(&vm, https);
    assert_ne!(output.code, 0, "{output:?}");
    assert_eq!(output.stdout, "403", "{output:?}");

    // Even rules for them do not open up the host and its metadata service.
    let mut policy = EgressPolicy {
        allow_hosts: rules(&[
            "allowed.fend.test",
            &format!("localhost:{port}"),
            &format!("127.0.0.1:{port}"),
            "169.254.169.254:80",
            "10.0.0.1",
        ]),
        allow_raw_ips: true,
        ..EgressPolicy::default()
    };
    daemon
        .client
        .sync_policy(&vm.vm_id, policy.clone())
        .unwrap();
    let to_private = "CONNECT 10.0.0.1:443 HTTP/1.1\r\n\r\n";
    daemon.assert_proxy_denies(&vm, to_private, "non-public address");
    let to_other = "CONNECT other.fend.test:443 HTTP/1.1\r\n\r\n";
    daemon.assert_proxy_denies(&vm, to_other, "not in the allowlist");
    for allow_private_ips in [false, true] {
        policy.allow_private_ips = allow_private_ips;
        daemon
            .client
            .sync_policy(&vm.vm_id, policy.clone())
            .unwrap();
        for request in [&to_host, &to_host_ip, metadata] {
            daemon.assert_proxy_denies(&vm, request, "non-public address");
        }
    }

    // Tunnels to port 80 would carry plain HTTP unseen.
    let to_port_80 = "CONNECT allowed.fend.test:80 HTTP/1.1\r\n\r\n";
    daemon.assert_proxy_denies(&vm, to_port_80, "port 80 is not allowed");
    policy.allow_hosts.extend(rules(&["allowed.fend.test:80"]));
    policy.forbid_plain_http = true;
    daemon
        .client
        .sync_policy(&vm.vm_id, policy.clone())
        .unwrap();
    daemon.assert_proxy_denies(&vm, to_port_80, "plain HTTP is forbidden");

    // The proxy listens for the guest agent, which has to prove that it is one.
    let output = daemon.exec(
        &vm,
        "perl",
        &[
            "-e",
            r#"
            $| = 1;
            my ($port, $request) = @ARGV;
            socket(my $host, 40, 1, 0) or die "socket: $!";  # AF_VSOCK, SOCK_STREAM
            connect($host, pack("S S L L x4", 40, 0, $port, 2)) or die "connect: $!";
            print "connected\n";
            $SIG{PIPE} = "IGNORE";
            syswrite($host, "x" x 64 . $request);
            print "answered: $answer\n" if sysread($host, my $answer, 4096);
            "#,
            &vm.egress_port.unwrap().to_string(),
            &to_host,
        ],
    );
    assert_eq!(output.stdout, "connected\n", "{output:?}");

    let stats = daemon.client.stats(Some(&vm.vm_id)).unwrap().remove(0);
    let egress = stats.egress_stats.unwrap();
    assert_eq!(egress.allowed, 0, "{egress:?}");
    assert!(egress.denied >= 16, "{egress:?}");
    let events = stats.recent_egress_events;
    assert!(
        events.iter().any(|e| e.reason.contains("authentication")),
        "{events:?}"
    );
    host.assert_untouched();
    assert_no_way_out(&daemon, &vm);

    // To see that the proxy is not just refusing everything.
    let Some(address) = private_address() else {
        eprintln!("this host has no private address to test an allowed connection with");
        return;
    };
    let server = TcpListener::bind((address, 0)).unwrap();
    let url = format!("{address}:{}", server.local_addr().unwrap().port());
    thread::spawn(move || {
        for mut stream in server.incoming().flatten() {
            let _ = read_head(&mut stream)
                .and_then(|_| write_response(&mut stream, "200 OK", "from a private network"));
        }
    });
    policy.allow_hosts = rules(&[&url]);
    policy.forbid_plain_http = false;
    for (allow_private_ips, expected) in [(false, "403"), (true, "200")] {
        policy.allow_private_ips = allow_private_ips;
        daemon
            .client
            .sync_policy(&vm.vm_id, policy.clone())
            .unwrap();
        let script = format!("curl -sS -o /dev/null -w '%{{http_code}}' http://{url}/");
        assert_eq!(daemon.sh(&vm, &script), expected);
    }
    let body = daemon.sh(&vm, &format!("curl -sS http://{url}/"));
    assert_eq!(body, "from a private network");
}

/// The certificate and its key come from a first VM, so that neither the host nor
/// this file needs any. The second VM serves HTTPS with it, and reaches itself only
/// by way of the external proxy on the host.
#[test]
fn an_external_proxy_and_ca_serve_http_and_https() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let vm = daemon.boot(daemon.vm_config());
    assert_eq!(daemon.sh(&vm, "printf %s \"$SSL_CERT_FILE\""), "");
    daemon.sh(
        &vm,
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
         -subj '/CN=fend test CA' -addext subjectAltName=DNS:secure.fend.test \
         -keyout key.pem -out cert.pem",
    );
    drop(vm);
    assert_eq!(daemon.client.stop(None, None).unwrap(), 1);
    let ca_path = daemon.root.join("ca.pem");
    fs::copy(daemon.project().join("cert.pem"), &ca_path).unwrap();
    let ca = read(&ca_path);

    let proxy = ExternalProxy::start(daemon.root.join("proxy.sock"));
    let vm = daemon.boot(VmConfig {
        network: NetworkMode::Proxy,
        egress_proxy_sock: Some(proxy.socket_path.clone()),
        ca_cert_path: Some(ca_path),
        ..daemon.vm_config()
    });

    // The CA is where programs look for it, together with those of the system.
    assert_eq!(daemon.sh(&vm, "cat \"$NODE_EXTRA_CA_CERTS\""), ca);
    let system = daemon.sh(&vm, "cat /etc/ssl/certs/ca-certificates.crt");
    assert!(system.contains("BEGIN CERTIFICATE") && !system.contains(&ca));
    for name in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"] {
        let bundle = daemon.sh(&vm, &format!("cat \"${name}\""));
        assert!(
            bundle.starts_with(&system) && bundle.contains(&ca),
            "{name}"
        );
    }
    daemon.assert_fails(&vm, "echo evil >> \"$SSL_CERT_FILE\"", READ_ONLY);

    let body = daemon.sh(&vm, "curl -sS --max-time 60 http://plain.fend.test/a?b");
    assert_eq!(body, ExternalProxy::BODY);
    // Without the token that the guest agent sent first.
    let plain = "GET http://plain.fend.test/a?b HTTP/1.1";
    assert_eq!(proxy.requests(), [plain]);

    let server = daemon.client.forward_port(&vm.vm_id, 8443, None).unwrap();
    proxy.tunnel_port.store(server.host_port, Ordering::SeqCst);
    let output = daemon.sh(
        &vm,
        r#"
        openssl s_server -accept 127.0.0.1:8443 -cert cert.pem -key key.pem -www \
            < /dev/null > /tmp/server.log 2>&1 &
        for _ in $(seq 100); do
            (: < /dev/tcp/127.0.0.1/8443) 2> /dev/null && break
            sleep 0.1
        done
        fetch() {
            curl -s --max-time 60 -o /dev/null -w '%{http_code}' "$@" https://secure.fend.test/
            echo " exit $?"
        }
        fetch
        fetch --cacert /etc/ssl/certs/ca-certificates.crt
        "#,
    );
    // 60 means that the certificate is not trusted.
    assert_eq!(output, "200 exit 0\n000 exit 60\n");
    let tunnel = "CONNECT secure.fend.test:443 HTTP/1.1";
    assert_eq!(proxy.requests(), [plain, tunnel, tunnel]);

    // There is no way around the proxy.
    assert_no_way_out(&daemon, &vm);
    for url in ["http://plain.fend.test/", "http://1.1.1.1/"] {
        let output = daemon.run(&vm, &format!("curl -sS --max-time 60 --noproxy '*' {url}"));
        assert_ne!(output.code, 0, "{output:?}");
    }
    assert_eq!(proxy.requests().len(), 3);
}

// Privileges

#[test]
fn commands_have_no_privileges_in_the_guest() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let vm = daemon.boot(daemon.vm_config());

    let uid = daemon.sh(&vm, "id -u");
    assert_ne!(uid.trim(), "0");
    assert_ne!(daemon.sh(&vm, "id -G").trim(), "0");
    let status = daemon.sh(&vm, "cat /proc/self/status");
    let field = |name: &str| {
        let mut lines = status.lines();
        let value = lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(':'));
        value.unwrap_or_else(|| panic!("no {name}")).trim()
    };
    assert_eq!(field("NoNewPrivs"), "1");
    for name in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(field(name), "0000000000000000", "{name}");
    }

    // The disk with the token that the host authenticates with. The kernel still
    // knows it, but there is no way to open it.
    let disks = daemon.sh(
        &vm,
        r#"
        for disk in /sys/block/vd*; do
            if [ "$(cat "$disk/serial")" = fend-auth ]; then
                echo "${disk##*/} $(tr : ' ' < "$disk/dev")"
            fi
        done
        "#,
    );
    let fields: Vec<_> = disks.split_whitespace().collect();
    let [name, major, minor] = fields[..] else {
        panic!("expected one auth disk: {disks:?}");
    };
    daemon.sh(&vm, &format!("test ! -e /dev/{name}"));
    let make_node = format!("mknod /tmp/auth b {major} {minor}");
    daemon.assert_fails(&vm, &make_node, FORBIDDEN);
    daemon.assert_fails(&vm, "head -c 1 /dev/vda", FORBIDDEN);

    // The guest agent.
    for script in [
        "cat /run/fend/fendd",
        "echo evil >> /run/fend/fendd",
        "ls /run/fend",
        "cat /proc/1/environ",
        "head -c 1 /proc/1/mem",
        "kill -9 1",
        "echo evil > /etc/fend-test",
        "chroot / true",
    ] {
        daemon.assert_fails(&vm, script, FORBIDDEN);
    }
    let output = daemon.run(&vm, "mount -t tmpfs none /mnt");
    assert_ne!(output.code, 0, "{output:?}");
    assert_eq!(daemon.sh(&vm, "echo alive"), "alive\n");
}

#[test]
fn existing_git_and_fend_files_are_read_only() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let project = daemon.project();
    fs::create_dir_all(project.join(".git/hooks")).unwrap();
    fs::write(project.join(".git/config"), "mine").unwrap();
    fs::write(project.join(".fend.toml"), "# mine").unwrap();

    for storage_mode in [StorageMode::DirectRw, StorageMode::Staged] {
        let uses_disk = storage_mode == StorageMode::Staged;
        let vm = daemon.boot(VmConfig {
            storage_mode,
            disk_mib: if uses_disk { 64 } else { 0 },
            ..daemon.vm_config()
        });
        assert_eq!(daemon.sh(&vm, "cat .git/config .fend.toml"), "mine# mine");
        for script in [
            "echo evil > .git/hooks/pre-commit",
            "echo evil >> .git/config",
            "echo evil > .fend.toml",
        ] {
            daemon.assert_fails(&vm, script, READ_ONLY);
        }
        // Getting them out of the way is no use either.
        for script in [
            "mv .git moved",
            "rm -rf .git",
            "rm -f .fend.toml",
            "mv .fend.toml moved.toml",
            "umount .git",
            "mount -o remount,rw .git",
        ] {
            let output = daemon.run(&vm, script);
            assert_ne!(output.code, 0, "{script}\n{output:?}");
        }
        // Everything else is writable.
        let output = daemon.run(&vm, "echo fine > other.txt && cat other.txt");
        assert_eq!((output.code, output.stdout.as_str()), (0, "fine\n"));
        assert!(!output.stderr.contains("security warning"), "{output:?}");

        drop(vm);
        assert_eq!(daemon.client.stop(None, None).unwrap(), 1);
        assert_eq!(read(project.join(".git/config")), "mine");
        assert_eq!(read(project.join(".fend.toml")), "# mine");
        assert_eq!(fs::read_dir(project.join(".git/hooks")).unwrap().count(), 0);
    }
}

#[test]
fn planted_git_and_fend_files_are_quarantined() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let vm = daemon.boot(daemon.vm_config());
    let output = daemon.run(
        &vm,
        "mkdir -p .git/hooks && echo evil > .git/hooks/pre-commit \
         && echo evil > .fend.toml && echo fine > other.txt",
    );
    assert_eq!(output.code, 0, "{output:?}");
    for name in [".git", ".fend.toml"] {
        let warning = format!("security warning: {name} appeared in");
        assert!(output.stderr.contains(&warning), "{output:?}");
        assert!(!exists(daemon.project().join(name)), "{name}");
    }
    assert_eq!(read(daemon.project().join("other.txt")), "fine\n");

    // Kept for inspection, under names that nothing obeys.
    let incidents = fs::read_dir(daemon.root.join("home/quarantine")).unwrap();
    let mut names: Vec<_> = incidents
        .flat_map(|incident| fs::read_dir(incident.unwrap().path()).unwrap())
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort_by_key(|path| path.file_name().unwrap().to_owned());
    let [toml, git] = &names[..] else {
        panic!("{names:?}");
    };
    assert!(toml.ends_with("quarantined.fend.toml"), "{names:?}");
    assert_eq!(read(toml), "evil\n");
    assert!(git.ends_with("quarantined.git"), "{names:?}");
    assert_eq!(read(git.join("hooks/pre-commit")), "evil\n");
}

// Storage

/// More than fits on a disk of 64 MiB.
const FILL_DISK: &str = "dd if=/dev/zero of=fill bs=1M count=100";

#[test]
fn persistent_disks_have_a_hard_limit_and_survive_reboots() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    fs::write(daemon.project().join("host.txt"), "host").unwrap();
    let config = || VmConfig {
        storage_mode: StorageMode::PersistentDisk,
        disk_mib: 64,
        ..daemon.vm_config()
    };

    let vm = daemon.boot(config());
    let first_id = vm.vm_id.clone();
    assert_eq!(vm.disk_mib, 64);
    daemon.sh(&vm, "test ! -e host.txt");
    daemon.assert_fails(&vm, FILL_DISK, DISK_FULL);
    let written: usize = daemon.sh(&vm, "stat -c %s fill").trim().parse().unwrap();
    assert!((MIB..64 * MIB).contains(&written), "{written}");
    let image = PersistentDisk::image_path(&daemon.root.join("home"), &daemon.project());
    assert_eq!(fs::metadata(&image).unwrap().len(), 64 * MIB as u64);

    let keep = "rm fill && head -c 1000000 /dev/urandom > kept && sync && sha256sum kept";
    let checksum = daemon.sh(&vm, keep);
    drop(vm);
    assert_eq!(daemon.client.stop(None, None).unwrap(), 1);

    let vm = daemon.boot(config());
    assert_ne!(vm.vm_id, first_id);
    assert_eq!(daemon.sh(&vm, "sha256sum kept"), checksum);
    // Nothing of this is in the project.
    let project: Vec<_> = fs::read_dir(daemon.project()).unwrap().collect();
    assert_eq!(project.len(), 1, "{project:?}");
}

#[test]
fn staged_changes_reach_the_host_only_when_applied_and_harmless() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let project = daemon.project();
    fs::write(project.join("modified.txt"), "old\n").unwrap();
    fs::write(project.join("deleted.txt"), "old\n").unwrap();
    let vm = daemon.boot(VmConfig {
        storage_mode: StorageMode::Staged,
        disk_mib: 64,
        ..daemon.vm_config()
    });

    daemon.assert_fails(&vm, FILL_DISK, DISK_FULL);
    let output = daemon.sh(
        &vm,
        "set -e
         rm fill
         echo new > created.txt
         echo new > modified.txt
         rm deleted.txt
         ln -s created.txt good-link
         ln -s /etc/passwd absolute-link
         ln -s ../outside outside-link
         mkdir -p .git/hooks
         echo evil > .git/hooks/evil
         echo evil > .fend.toml
         cat created.txt modified.txt",
    );
    assert_eq!(output, "new\nnew\n");
    // Not even by going around the overlay.
    daemon.assert_fails(&vm, "echo evil > /mnt/workspace-ro/evil", READ_ONLY);
    daemon.assert_fails(&vm, "echo evil > /mnt/scratch/upper/evil", READ_ONLY);

    let client = &daemon.client;
    let diff = client.staged_diff(None, Some(&project)).unwrap();
    let mut changes: Vec<_> = diff
        .changes
        .iter()
        .map(|change| (change.path.as_str(), change.kind))
        .collect();
    changes.sort();
    assert_eq!(
        changes,
        [
            (".fend.toml", ChangeKind::Blocked),
            (".git", ChangeKind::Blocked),
            ("absolute-link", ChangeKind::Blocked),
            ("created.txt", ChangeKind::Added),
            ("deleted.txt", ChangeKind::Deleted),
            ("good-link", ChangeKind::Symlink),
            ("modified.txt", ChangeKind::Modified),
            ("outside-link", ChangeKind::Blocked),
        ]
    );
    assert_eq!(fs::read_dir(&project).unwrap().count(), 2);
    assert_eq!(read(project.join("modified.txt")), "old\n");
    assert_eq!(read(project.join("deleted.txt")), "old\n");

    let applied = client.staged_apply(None, Some(&project)).unwrap();
    assert_eq!(applied, diff);
    assert_eq!(read(project.join("created.txt")), "new\n");
    assert_eq!(read(project.join("modified.txt")), "new\n");
    let link = fs::read_link(project.join("good-link")).unwrap();
    assert_eq!(link, Path::new("created.txt"));
    // So neither the deleted file nor anything that was blocked.
    assert_eq!(fs::read_dir(&project).unwrap().count(), 3);

    let left = client.staged_diff(None, Some(&project)).unwrap().changes;
    assert_eq!(left.len(), 4, "{left:?}");
    assert!(
        left.iter().all(|change| change.kind == ChangeKind::Blocked),
        "{left:?}"
    );
}

#[test]
fn extra_shares_can_only_be_read() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let docs = daemon.root.join("docs");
    fs::create_dir(&docs).unwrap();
    fs::write(docs.join("readme.txt"), "read me").unwrap();
    let vm = daemon.boot(VmConfig {
        extra_shares: vec![ExtraShare {
            tag: "docs".to_string(),
            host_path: docs.clone(),
        }],
        ..daemon.vm_config()
    });
    let text = daemon.sh(&vm, "cat /mnt/fend-ro/docs/readme.txt");
    assert_eq!(text, "read me");
    for script in [
        "echo evil > /mnt/fend-ro/docs/readme.txt",
        "echo evil > /mnt/fend-ro/docs/new.txt",
        "rm -f /mnt/fend-ro/docs/readme.txt",
        "mkdir /mnt/fend-ro/docs/dir",
    ] {
        daemon.assert_fails(&vm, script, &["Read-only file system"]);
    }
    let output = daemon.run(&vm, "mount -o remount,rw /mnt/fend-ro/docs");
    assert_ne!(output.code, 0, "{output:?}");
    assert_eq!(read(docs.join("readme.txt")), "read me");
    assert_eq!(fs::read_dir(&docs).unwrap().count(), 1);
}

// Isolation and resources

#[test]
fn isolated_vms_have_a_cache_of_their_own() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let cache = daemon.root.join("cache");
    let vm = daemon.boot(daemon.vm_config());
    daemon.sh(&vm, "echo shared > ~/.npm/shared");
    assert_eq!(read(cache.join("shared")), "shared\n");
    drop(vm);
    assert_eq!(daemon.client.stop(None, None).unwrap(), 1);

    let vm = daemon.boot(VmConfig {
        isolated: true,
        ..daemon.vm_config()
    });
    daemon.sh(&vm, "test ! -e ~/.npm/shared && echo evil > ~/.npm/evil");
    assert_eq!(read(vm.run_dir.join("cache/evil")), "evil\n");
    assert!(!cache.join("evil").exists());

    // Goes away along with the last session.
    let run_dir = vm.run_dir.clone();
    drop(vm);
    wait_until("the isolated VM is gone", || !run_dir.exists());
    assert_eq!(fs::read_dir(&cache).unwrap().count(), 1);
}

#[test]
fn floods_of_output_do_not_fill_the_logs() {
    let Some(daemon) = TestDaemon::start() else {
        return;
    };
    let vm = daemon.boot(daemon.vm_config());
    let len = 6 * MIB;
    let flood = format!("yes flood | head -c {len}; yes flood | head -c {len} >&2");
    let output = daemon.run(&vm, &flood);
    assert_eq!(output.code, 0);
    assert_eq!((output.stdout.len(), output.stderr.len()), (len, len));

    // Commands should not get to the console, but it may not matter if they do.
    let direct = format!(
        "for node in console ttyS0 hvc0 kmsg; do \
             (yes flood | head -c {len} > /dev/$node) 2> /dev/null; \
         done; true"
    );
    daemon.sh(&vm, &direct);

    // The guest agent logs the name of each command to the console.
    let name = "x".repeat(900_000);
    for _ in 0..=MAX_LOG_SIZE / name.len() {
        assert_eq!(daemon.exec(&vm, &name, &[]).code, 127);
    }
    wait_until("the log of the console is full", || {
        daemon.logs_contain(LOG_LIMIT_NOTICE)
    });
    assert_eq!(daemon.sh(&vm, "echo alive"), "alive\n");
    for (path, log) in daemon.logs() {
        assert!(log.len() <= MAX_LOG_SIZE, "{}", path.display());
    }
}

// Crashes

/// Not a test, but the daemon that
/// [`the_vms_of_a_killed_daemon_are_cleaned_up`] kills.
#[test]
fn daemon_process() {
    if let Some(root) = env::var_os(DAEMON_ROOT_ENV) {
        daemon::run(daemon_config(Path::new(&root))).unwrap();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Process {
    pid: u32,
    parent: u32,
    command: String,
}

/// Everything that runs on this host, except for zombies.
fn processes() -> Vec<Process> {
    let output = Command::new("ps")
        .args(["-A", "-ww", "-o", "pid=", "-o", "ppid=", "-o", "stat="])
        .args(["-o", "command="])
        .output()
        .expect("cannot run ps");
    assert!(output.status.success(), "{output:?}");
    let parse = |line: &str| {
        let mut fields = line.split_whitespace();
        let process = Process {
            pid: fields.next()?.parse().ok()?,
            parent: fields.next()?.parse().ok()?,
            command: String::new(),
        };
        let state = fields.next()?;
        let command = fields.collect::<Vec<_>>().join(" ");
        (!state.starts_with('Z')).then_some(Process { command, ..process })
    };
    let output = String::from_utf8_lossy(&output.stdout);
    output.lines().filter_map(parse).collect()
}

fn descendants(pid: u32) -> Vec<Process> {
    let all = processes();
    let mut found: Vec<Process> = Vec::new();
    let mut parents = vec![pid];
    while let Some(parent) = parents.pop() {
        for process in all.iter().filter(|process| process.parent == parent) {
            parents.push(process.pid);
            found.push(process.clone());
        }
    }
    found
}

#[test]
fn the_vms_of_a_killed_daemon_are_cleaned_up() {
    let Some(mut daemon) = TestDaemon::start_as_process() else {
        return;
    };
    let vm = daemon.boot(daemon.vm_config());
    assert_eq!(daemon.sh(&vm, "echo alive"), "alive\n");

    let Some(Runner::Process(process)) = &mut daemon.runner else {
        unreachable!("it was started as one");
    };
    let children = descendants(process.id());
    let expected = if cfg!(target_os = "linux") {
        // One virtiofsd each for the project, the cache and the tools.
        vec![("qemu-system-", 1), ("virtiofsd", 3)]
    } else {
        vec![("fend-vz-helper", 1)]
    };
    for (program, count) in expected {
        let found = children.iter().filter(|p| p.command.contains(program));
        assert!(found.count() >= count, "no {program} in {children:?}");
    }

    // SIGKILL, so the daemon has no chance to stop anything.
    process.kill().unwrap();
    process.wait().unwrap();
    let run_dir = vm.run_dir.clone();
    assert!(run_dir.exists());
    drop(vm);

    daemon.run_in_thread();
    assert!(daemon.client.status().unwrap().is_empty());
    wait_until("the processes of the VM are gone", || {
        let running = processes();
        !children.iter().any(|child| {
            // It has another parent by now.
            running
                .iter()
                .any(|p| p.pid == child.pid && p.command == child.command)
        })
    });
    assert!(!run_dir.exists());

    // Also the vsock address and the project are free again.
    let vm = daemon.boot(daemon.vm_config());
    assert_eq!(daemon.sh(&vm, "echo recovered"), "recovered\n");
}
