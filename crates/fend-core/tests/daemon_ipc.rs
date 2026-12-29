//! A real daemon on a real socket, with VMs that are played by threads.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fend_core::backend::{ExtraBridgeSpec, LaunchError, LaunchRequest, RunningVmHandle};
use fend_core::client::{ClientError, DaemonClient, RemoteCommand, RunningCommand, VmSession};
use fend_core::daemon::{self, DaemonConfig, MAX_CONNECTIONS};
use fend_core::ipc::{self, Request, Response, VmConfig, VmState};
use fend_core::policy::{CeilingSource, EgressPolicy, HostRule, NetworkMode};
use fend_core::pool::{BridgeKind, VmLauncher};
use fend_core::transport::GuestTransport;
use fend_core::wire::{self, CommandEvent, OutputStream};

const TIMEOUT: Duration = Duration::from_secs(10);
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// The VMs

/// Lines that say what happened to the commands in all VMs of a daemon.
type Journal = Arc<Mutex<Vec<String>>>;

struct MockLauncher {
    journal: Journal,
}

impl VmLauncher for MockLauncher {
    fn launch(
        &self,
        request: &LaunchRequest,
    ) -> Result<Box<dyn RunningVmHandle + Send>, LaunchError> {
        if request.cpus == 0 {
            return Err(LaunchError::InvalidRequest("no CPUs".to_string()));
        }
        // The VM may use these from now on. Connecting would count as traffic.
        let bridges = request.extra_bridges.iter();
        let mut sockets = bridges.map(|bridge| &bridge.host_unix_sock);
        assert!(sockets.all(|socket| socket.exists()));
        assert!(request.egress_bridge_sock.iter().all(|s| s.exists()));
        let socket_path = request.run_dir.join("vsock.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let is_running = Arc::new(AtomicBool::new(true));
        thread::spawn({
            let is_running = is_running.clone();
            let journal = self.journal.clone();
            move || {
                for stream in listener.incoming() {
                    if !is_running.load(Ordering::SeqCst) {
                        return;
                    }
                    let journal = journal.clone();
                    thread::spawn(move || serve_guest_port(stream.unwrap(), &journal));
                }
            }
        });
        Ok(Box::new(MockVm {
            socket_path,
            is_running,
        }))
    }

    fn bridge_kind(&self) -> BridgeKind {
        BridgeKind::Unix
    }
}

struct MockVm {
    socket_path: PathBuf,
    is_running: Arc<AtomicBool>,
}

impl RunningVmHandle for MockVm {
    fn auth_token(&self) -> &str {
        TOKEN
    }

    fn transport(&self) -> GuestTransport {
        GuestTransport::UnixBridge {
            socket_path: self.socket_path.clone(),
        }
    }

    fn is_running(&mut self) -> bool {
        self.is_running.load(Ordering::SeqCst)
    }
}

impl Drop for MockVm {
    fn drop(&mut self) {
        self.is_running.store(false, Ordering::SeqCst);
        // Wakes the listener up.
        let _ = UnixStream::connect(&self.socket_path);
    }
}

fn serve_guest_port(mut stream: UnixStream, journal: &Journal) {
    let mut port = [0u8; 4];
    if stream.read_exact(&mut port).is_err() {
        return;
    }
    stream.write_all(&[0]).unwrap();
    match u32::from_be_bytes(port) {
        wire::PORT_COMMAND => run_guest_command(stream, journal),
        wire::PORT_FORWARD => {
            let mut preamble = [0u8; 66];
            stream.read_exact(&mut preamble).unwrap();
            assert_eq!(&preamble[..64], TOKEN.as_bytes());
            let port = u16::from_be_bytes([preamble[64], preamble[65]]);
            write!(stream, "guest port {port}: ").unwrap();
            let mut reader = stream.try_clone().unwrap();
            let _ = io::copy(&mut reader, &mut stream);
        }
        other => panic!("unexpected guest port {other}"),
    }
}

fn payload(frame: &wire::Frame) -> serde_json::Value {
    serde_json::from_slice(&frame.payload).unwrap()
}

fn run_guest_command(mut stream: UnixStream, journal: &Journal) {
    let auth = wire::read_frame(&mut stream).unwrap();
    assert_eq!(auth.kind, wire::MESSAGE_AUTH);
    assert_eq!(payload(&auth)["token"], TOKEN);
    wire::write_frame(&mut stream, wire::MESSAGE_READY, b"{}").unwrap();
    let execute = wire::read_frame(&mut stream).unwrap();
    assert_eq!(execute.kind, wire::MESSAGE_EXECUTE_COMMAND);
    let command = payload(&execute);

    let mut writer = stream.try_clone().unwrap();
    let mut output = |stream: &str, data: &[u8]| {
        let data = wire::base64_encode(data);
        let output = serde_json::json!({"id": 1, "stream": stream, "data": data}).to_string();
        let _ = wire::write_frame(&mut writer, wire::MESSAGE_OUTPUT_DATA, output.as_bytes());
    };
    let mut frames = stream.try_clone().unwrap();
    let mut next_frame = || wire::read_frame(&mut frames).ok();

    let code = match command["cmd"].as_str().unwrap() {
        // Prints its arguments, directory and environment.
        "describe" => {
            assert_eq!(command["tty"], false);
            let end_of_input = next_frame().unwrap();
            assert_eq!(end_of_input.kind, wire::MESSAGE_INPUT_DATA);
            assert_eq!(payload(&end_of_input)["data"], "");
            let (args, cwd, env) = (&command["args"], &command["cwd"], &command["env"]);
            output("stdout", format!("{args} in {cwd}").as_bytes());
            output("stderr", format!("{env}").as_bytes());
            3
        }
        "flood" => {
            output("stdout", &vec![b'x'; 3_000_000]);
            0
        }
        // Runs until it gets a signal or is ended.
        "wait" => {
            output("stdout", b"waiting");
            loop {
                match next_frame() {
                    Some(frame) if frame.kind == wire::MESSAGE_FORWARD_SIGNAL => {
                        break 128 + payload(&frame)["signal"].as_i64().unwrap();
                    }
                    Some(_) => {}
                    None => {
                        journal.lock().unwrap().push("wait was ended".to_string());
                        return;
                    }
                }
            }
        }
        // Repeats what happens on its terminal, until "exit" is typed.
        "terminal" => {
            assert_eq!(command["tty"], true);
            loop {
                let frame = next_frame().unwrap();
                let payload = payload(&frame);
                match frame.kind {
                    wire::MESSAGE_INPUT_DATA => {
                        let data = payload["data"].as_str().unwrap();
                        let data = wire::base64_decode(data).unwrap();
                        if data == b"exit" {
                            // The agent's own messages come on this stream.
                            output("stderr", b"bye");
                            break 5;
                        }
                        output("stdout", &data.to_ascii_uppercase());
                    }
                    wire::MESSAGE_WINDOW_SIZE => {
                        let (rows, cols) = (&payload["rows"], &payload["cols"]);
                        output("stdout", format!("{rows}x{cols}").as_bytes());
                    }
                    other => panic!("unexpected frame {other}"),
                }
            }
        }
        // The VM breaks down.
        "crash" => return,
        other => panic!("unknown command {other}"),
    };
    let exit = serde_json::json!({"id": 1, "code": code}).to_string();
    let _ = wire::write_frame(&mut stream, wire::MESSAGE_EXIT_STATUS, exit.as_bytes());
}

// The daemon

struct TestDaemon {
    root: PathBuf,
    client: DaemonClient,
    journal: Journal,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl TestDaemon {
    fn start() -> Self {
        Self::start_with(|_| {})
    }

    fn start_with(change: impl FnOnce(&mut DaemonConfig)) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        // Not temp_dir(): socket paths have to stay short.
        let root = PathBuf::from(format!("/tmp/fend-ipc-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["project", "cache"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        // Paths of VMs are canonical, and /tmp is a symlink on macOS.
        let root = fs::canonicalize(root).unwrap();

        let mut config = DaemonConfig::new(root.join("run/daemon.sock"), root.join("state"));
        // Not the policies of whoever runs the tests.
        config.ceilings = CeilingSource::Files {
            org: root.join("org.toml"),
            user: root.join("user.toml"),
        };
        change(&mut config);
        let client = DaemonClient::new(&config.socket_path, &config.state_dir);
        let journal = Journal::default();
        let launcher = Box::new(MockLauncher {
            journal: journal.clone(),
        });
        let thread = thread::spawn(move || daemon::run_with_launcher(config, launcher));
        wait_until("the daemon is up", || client.status().is_ok());
        Self {
            root,
            client,
            journal,
            thread: Some(thread),
        }
    }

    fn vm_config(&self) -> VmConfig {
        VmConfig {
            project: self.root.join("project"),
            runtime_dir: self.root.join("runtime"),
            cache_dir: self.root.join("cache"),
            tools_dir: self.root.join("tools"),
            guest_workspace: "/workspace".to_string(),
            cpus: 2,
            memory_mib: 512,
            network: NetworkMode::Proxy,
            egress_policy: EgressPolicy::default(),
            egress_proxy_sock: None,
            ca_cert_path: None,
            extra_bridges: Vec::new(),
            isolated: false,
            epoch: 0,
        }
    }

    fn ensure_vm(&self) -> VmSession {
        self.client.ensure_vm(self.vm_config()).unwrap()
    }

    fn active_sessions(&self, vm_id: &str) -> usize {
        let vms = self.client.status().unwrap();
        vms.iter()
            .find(|vm| vm.vm_id == vm_id)
            .unwrap()
            .active_sessions
    }

    fn connect(&self) -> UnixStream {
        let stream = UnixStream::connect(self.client.socket_path()).unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        stream
    }

    fn join(&mut self) {
        let thread = self.thread.take().unwrap();
        wait_until("the daemon is down", || thread.is_finished());
        thread.join().unwrap().unwrap();
    }
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        if self.thread.is_some() && !thread::panicking() {
            self.client.shutdown().unwrap();
            self.join();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn command(cmd: &str) -> RemoteCommand {
    RemoteCommand {
        cmd: cmd.to_string(),
        cwd: "/workspace".to_string(),
        ..RemoteCommand::default()
    }
}

fn next_output(command: &mut RunningCommand) -> (OutputStream, String) {
    match command.next_event().unwrap() {
        CommandEvent::Output { stream, data } => (stream, String::from_utf8(data).unwrap()),
        exit => panic!("expected output, got {exit:?}"),
    }
}

fn exit_code(command: &mut RunningCommand) -> i32 {
    match command.next_event().unwrap() {
        CommandEvent::Exit { code } => code,
        output => panic!("expected the exit, got {output:?}"),
    }
}

fn daemon_error<T>(result: Result<T, ClientError>) -> String {
    match result {
        Err(ClientError::Daemon(message)) => message,
        Err(other) => panic!("expected an answer from the daemon, got {other}"),
        Ok(_) => panic!("expected an error"),
    }
}

#[test]
fn vms_are_shared_between_sessions_and_outlive_them() {
    let daemon = TestDaemon::start();
    let first = daemon.ensure_vm();
    assert!(first.booted);
    assert!(first.egress_active);
    assert_eq!(first.egress_port, Some(wire::DEFAULT_EGRESS_VSOCK_PORT));
    assert_eq!(first.guest.auth_token, TOKEN);
    assert!(first.run_dir.starts_with(daemon.root.join("state")));

    let second = daemon.ensure_vm();
    assert!(!second.booted);
    assert_eq!(second.vm_id, first.vm_id);
    let status = daemon.client.status().unwrap();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].state, VmState::Running);
    assert_eq!(status[0].project, daemon.root.join("project"));
    assert_eq!(status[0].active_sessions, 2);

    let vm_id = first.vm_id.clone();
    drop((first, second));
    wait_until("the sessions ended", || daemon.active_sessions(&vm_id) == 0);
    assert_eq!(daemon.client.stop(Some(&vm_id), None).unwrap(), 1);
    assert_eq!(daemon.client.status().unwrap(), []);
}

#[test]
fn isolated_and_idle_vms_are_stopped() {
    let daemon = TestDaemon::start_with(|config| {
        config.reap_interval = Duration::from_millis(20);
        config.idle_ttl = Duration::from_millis(20);
    });
    let shared = daemon.ensure_vm();
    let isolated = VmConfig {
        isolated: true,
        ..daemon.vm_config()
    };
    let isolated = daemon.client.ensure_vm(isolated).unwrap();
    assert_ne!(isolated.vm_id, shared.vm_id);

    let run_dir = isolated.run_dir.clone();
    drop(isolated);
    wait_until("the isolated VM is gone", || !run_dir.exists());
    assert_eq!(daemon.active_sessions(&shared.vm_id), 1);
    drop(shared);
    wait_until("the idle VM is gone", || {
        daemon.client.status().unwrap().is_empty()
    });
}

#[test]
fn exec_streams_output_and_reports_the_exit_code() {
    let daemon = TestDaemon::start();
    let vm_id = daemon.ensure_vm().vm_id.clone();
    let request = RemoteCommand {
        args: vec!["a b".to_string()],
        env: BTreeMap::from([("KEY".to_string(), "value".to_string())]),
        ..command("describe")
    };
    let mut running = daemon.client.exec(&vm_id, request, Some(60)).unwrap();
    let stdout = r#"["a b"] in "/workspace""#.to_string();
    assert_eq!(next_output(&mut running), (OutputStream::Stdout, stdout));
    let stderr = r#"{"KEY":"value"}"#.to_string();
    assert_eq!(next_output(&mut running), (OutputStream::Stderr, stderr));
    assert_eq!(exit_code(&mut running), 3);
    assert!(matches!(
        running.next_event(),
        Err(ClientError::Disconnected)
    ));
    wait_until("the command is accounted for", || {
        daemon.active_sessions(&vm_id) == 0
    });

    // More than fits into one message.
    let mut running = daemon.client.exec(&vm_id, command("flood"), None).unwrap();
    let mut len = 0;
    while let CommandEvent::Output { data, .. } = running.next_event().unwrap() {
        len += data.len();
    }
    assert_eq!(len, 3_000_000);
}

#[test]
fn commands_can_be_signalled_and_end_with_their_client_or_timeout() {
    let daemon = TestDaemon::start();
    let vm = daemon.ensure_vm();
    let was_ended = || daemon.journal.lock().unwrap().pop().is_some();
    let start = |timeout| {
        let mut running = daemon
            .client
            .exec(&vm.vm_id, command("wait"), timeout)
            .unwrap();
        assert_eq!(next_output(&mut running).1, "waiting");
        running
    };

    let mut running = start(None);
    // Ignored, as there is no terminal.
    running.control().input(b"text").unwrap();
    running.control().signal(15).unwrap();
    assert_eq!(exit_code(&mut running), 128 + 15);

    let running = start(None);
    assert_eq!(daemon.active_sessions(&vm.vm_id), 2);
    // Must not keep the command alive.
    let _control = running.control();
    drop(running);
    wait_until("the command ended with its client", was_ended);

    let mut running = start(Some(1));
    let error = daemon_error(running.next_event());
    assert!(error.contains("timed out"), "{error}");
    wait_until("the command ended at its timeout", was_ended);

    let mut running = daemon
        .client
        .exec(&vm.vm_id, command("crash"), None)
        .unwrap();
    let error = daemon_error(running.next_event());
    assert!(error.contains("before the command finished"), "{error}");
}

#[test]
fn pty_passes_on_input_and_resizes() {
    let daemon = TestDaemon::start();
    let vm = daemon.ensure_vm();
    let mut running = daemon
        .client
        .pty(&vm.vm_id, command("terminal"), 24, 80)
        .unwrap();
    let control = running.control();
    let stdout = |text: &str| (OutputStream::Stdout, text.to_string());

    assert_eq!(next_output(&mut running), stdout("24x80"));
    control.input(b"hello").unwrap();
    assert_eq!(next_output(&mut running), stdout("HELLO"));
    control.resize(50, 132).unwrap();
    assert_eq!(next_output(&mut running), stdout("50x132"));
    control.input(b"exit").unwrap();
    assert_eq!(next_output(&mut running), stdout("bye"));
    assert_eq!(exit_code(&mut running), 5);
}

#[test]
fn forwarded_ports_reach_the_guest_until_the_handle_is_dropped() {
    let daemon = TestDaemon::start();
    let vm = daemon.ensure_vm();
    let forward = daemon.client.forward_port(&vm.vm_id, 3000, None).unwrap();
    assert_eq!(forward.guest_port, 3000);
    assert_eq!(daemon.active_sessions(&vm.vm_id), 2);

    let address = ("127.0.0.1", forward.host_port);
    let mut connection = TcpStream::connect(address).unwrap();
    connection.write_all(b"ping").unwrap();
    connection.shutdown(std::net::Shutdown::Write).unwrap();
    let mut received = String::new();
    connection.read_to_string(&mut received).unwrap();
    assert_eq!(received, "guest port 3000: ping");

    let taken = daemon
        .client
        .forward_port(&vm.vm_id, 3001, Some(forward.host_port));
    let error = daemon_error(taken);
    assert!(error.contains("cannot listen"), "{error}");
    drop(forward);
    wait_until("the port is closed", || {
        TcpStream::connect(address).is_err()
    });
    daemon_error(daemon.client.forward_port(&vm.vm_id, 0, None));
}

/// Ask the VM's egress proxy for a destination and return its answer.
fn request_through_proxy(vm: &VmSession) -> String {
    let mut proxy = UnixStream::connect(vm.run_dir.join("egress-bridge.sock")).unwrap();
    proxy.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(proxy, "{TOKEN}CONNECT example.com:443 HTTP/1.1\r\n\r\n").unwrap();
    let mut response = String::new();
    proxy.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn policies_apply_at_once_and_stats_show_what_they_did() {
    let daemon = TestDaemon::start();
    let vm = daemon.ensure_vm();
    let stats = || daemon.client.stats(Some(&vm.vm_id)).unwrap().remove(0);
    assert_eq!(stats().egress_stats.unwrap().total_connections, 0);

    assert!(request_through_proxy(&vm).starts_with("HTTP/1.1 403 "));
    let policy = EgressPolicy {
        deny_hosts: vec![HostRule::parse("example.com").unwrap()],
        ..EgressPolicy::default()
    };
    daemon.client.sync_policy(&vm.vm_id, policy).unwrap();
    assert!(request_through_proxy(&vm).starts_with("HTTP/1.1 403 "));

    wait_until("both requests are recorded", || {
        stats().recent_egress_events.len() == 2
    });
    let stats = stats();
    assert_eq!(stats.egress_stats.unwrap().denied, 2);
    let events = &stats.recent_egress_events;
    assert!(events[0].reason.contains("allowlist"), "{events:?}");
    assert!(events[1].reason.contains("denied by rule"), "{events:?}");
    assert_eq!(daemon.client.stats(None).unwrap().len(), 1);

    let offline = VmConfig {
        network: NetworkMode::Off,
        ..daemon.vm_config()
    };
    let offline = daemon.client.ensure_vm(offline).unwrap();
    assert!(!offline.egress_active);
    let result = daemon
        .client
        .sync_policy(&offline.vm_id, EgressPolicy::default());
    let error = daemon_error(result);
    assert!(error.contains("no egress policy"), "{error}");
}

#[test]
fn another_egress_policy_needs_an_idle_vm_or_an_explicit_sync() {
    let daemon = TestDaemon::start();
    let denying = |host: &str| EgressPolicy {
        deny_hosts: vec![HostRule::parse(host).unwrap()],
        ..EgressPolicy::default()
    };
    let ensure = |policy: &EgressPolicy| {
        daemon.client.ensure_vm(VmConfig {
            egress_policy: policy.clone(),
            ..daemon.vm_config()
        })
    };
    let original = EgressPolicy::default();
    let other = denying("example.com");

    let vm = ensure(&original).unwrap();
    let error = daemon_error(ensure(&other));
    assert!(error.contains("in use"), "{error}");
    assert!(error.contains("different egress policy"), "{error}");
    assert_eq!(daemon.active_sessions(&vm.vm_id), 1);
    // The refused policy was not applied.
    assert!(request_through_proxy(&vm).contains("allowlist"));

    // On demand the policy changes at once, and requests have to match it.
    daemon.client.sync_policy(&vm.vm_id, other.clone()).unwrap();
    assert!(request_through_proxy(&vm).contains("denied by rule"));
    daemon_error(ensure(&original));
    let shared = ensure(&other).unwrap();
    assert_eq!(shared.vm_id, vm.vm_id);
    assert!(request_through_proxy(&vm).contains("denied by rule"));

    let (old_id, old_run_dir) = (vm.vm_id.clone(), vm.run_dir.clone());
    drop((vm, shared));
    wait_until("the VM is idle", || daemon.active_sessions(&old_id) == 0);
    let replacement = ensure(&original).unwrap();
    assert!(replacement.booted);
    assert_ne!(replacement.vm_id, old_id);
    assert!(!old_run_dir.exists());
    assert_eq!(daemon.client.status().unwrap().len(), 1);
    assert!(request_through_proxy(&replacement).contains("allowlist"));
}

fn allowing(host: &str) -> EgressPolicy {
    EgressPolicy {
        allow_hosts: vec![HostRule::parse(host).unwrap()],
        ..EgressPolicy::default()
    }
}

#[test]
fn direct_requests_cannot_exceed_the_ceilings() {
    type Change = fn(&mut VmConfig);
    let cases: [(&str, Change, &str); 12] = [
        (
            "[resources]\nmax_cpus = 1",
            |_| {},
            "2 CPUs exceed the {} policy's maximum of 1",
        ),
        (
            "[resources]\nmax_memory_mib = 256",
            |_| {},
            "512 MiB of memory exceed the {} policy",
        ),
        (
            "[network]\nmode = \"off\"",
            |_| {},
            "network mode proxy exceeds the {} policy's maximum of off",
        ),
        (
            "[egress]\npresets = [\"offline\"]",
            |_| {},
            "network mode proxy exceeds the {} policy's maximum of off",
        ),
        (
            "[network]\nmode = \"proxy\"",
            |c| c.network = NetworkMode::Direct,
            "network mode direct exceeds the {} policy",
        ),
        // Direct mode would get around the list.
        (
            "[egress]\ndeny_hosts = [\"evil.com\"]",
            |c| c.network = NetworkMode::Direct,
            "network mode direct exceeds the {} policy",
        ),
        (
            "[egress]\ndeny_hosts = [\"evil.com\"]",
            |c| c.egress_policy = allowing("evil.com"),
            "evil.com, which the {} policy denies",
        ),
        (
            "[egress]\nallowed_hosts_ceiling = [\"good.com\"]",
            |c| c.egress_policy = allowing("evil.com"),
            "evil.com is not allowed by the {} policy",
        ),
        (
            "[egress]\nallowed_presets = [\"npm\"]",
            |c| c.egress_policy = allowing("evil.com"),
            "evil.com is not allowed by the {} policy",
        ),
        (
            "[egress]\nallow_raw_ips = false",
            |c| c.egress_policy.allow_raw_ips = true,
            "allow_raw_ips is forbidden by the {} policy",
        ),
        (
            "[egress]\nallow_private_ips = false",
            |c| c.egress_policy.allow_private_ips = true,
            "allow_private_ips is forbidden by the {} policy",
        ),
        (
            "[egress]\nallow_plain_http = false",
            |_| {},
            "forbid_plain_http must be set, because the {} policy",
        ),
    ];
    let daemon = TestDaemon::start();
    for source in ["org", "user"] {
        let file = daemon.root.join(format!("{source}.toml"));
        for (ceiling, change, expected) in &cases {
            let expected = expected.replace("{}", source);
            for isolated in [false, true] {
                let mut config = VmConfig {
                    isolated,
                    ..daemon.vm_config()
                };
                change(&mut config);
                fs::write(&file, ceiling).unwrap();
                let error = daemon_error(daemon.client.ensure_vm(config));
                assert!(error.contains(&expected), "{ceiling}: {error}");
            }
            assert_eq!(daemon.client.status().unwrap(), [], "{ceiling}");
        }
        fs::write(&file, "").unwrap();
    }

    // An external proxy would not know the limits.
    fs::write(
        daemon.root.join("user.toml"),
        "[egress]\nallow_raw_ips = false",
    )
    .unwrap();
    let external = VmConfig {
        egress_proxy_sock: Some(daemon.root.join("proxy.sock")),
        ..daemon.vm_config()
    };
    let error = daemon_error(daemon.client.ensure_vm(external));
    assert!(error.contains("external egress proxy"), "{error}");
    daemon.ensure_vm();
}

#[test]
fn syncing_a_policy_cannot_exceed_the_ceilings() {
    let daemon = TestDaemon::start();
    let vm = daemon.ensure_vm();
    let sync = |policy: &EgressPolicy| daemon.client.sync_policy(&vm.vm_id, policy.clone());

    for source in ["org", "user"] {
        let file = daemon.root.join(format!("{source}.toml"));
        let limits = "[egress]\n\
                      deny_hosts = [\"evil.com\"]\n\
                      allowed_hosts_ceiling = [\"good.com\", \"evil.com\"]\n\
                      allow_raw_ips = false\n\
                      allow_private_ips = false\n\
                      allow_plain_http = false\n";
        fs::write(&file, limits).unwrap();
        let compliant = EgressPolicy {
            deny_hosts: vec![HostRule::parse("evil.com").unwrap()],
            forbid_plain_http: true,
            ..allowing("good.com")
        };
        type Change = fn(&mut EgressPolicy);
        let changes: [(Change, &str); 6] = [
            (|p| p.deny_hosts.clear(), "deny_hosts lacks evil.com"),
            (
                |p| p.allow_hosts = allowing("example.com").allow_hosts,
                "example.com is not allowed",
            ),
            (|p| p.allow_raw_ips = true, "allow_raw_ips is forbidden"),
            (
                |p| p.allow_private_ips = true,
                "allow_private_ips is forbidden",
            ),
            (
                |p| p.allow_plain_http = true,
                "allow_plain_http is forbidden",
            ),
            (|p| p.forbid_plain_http = false, "forbid_plain_http must"),
        ];
        for (change, expected) in changes {
            let mut policy = compliant.clone();
            change(&mut policy);
            let error = daemon_error(sync(&policy));
            assert!(error.contains(expected), "{error}");
            assert!(error.contains(source), "{error}");
            // The old policy stays in force.
            assert!(request_through_proxy(&vm).contains("allowlist"));
        }
        sync(&compliant).unwrap();

        // Nor does a broken file lift the limits.
        fs::write(&file, "[egress]\nallow_raw_ips = maybe").unwrap();
        let error = daemon_error(sync(&compliant));
        assert!(error.contains(&format!("{source}.toml")), "{error}");
        fs::write(&file, "").unwrap();
        sync(&EgressPolicy::default()).unwrap();
    }
}

#[test]
fn vms_with_other_resources_or_directories_are_not_shared() {
    type Change = fn(&Path, &mut VmConfig);
    let changes: [(Change, &str); 6] = [
        (|root, c| c.runtime_dir = root.join("other"), "runtime"),
        (|root, c| c.cache_dir = root.join("other"), "cache"),
        (|root, c| c.tools_dir = root.join("other"), "tools"),
        (|_, c| c.cpus = 1, "2 CPU(s)"),
        (|_, c| c.memory_mib = 1024, "512 MiB"),
        (
            |root, c| {
                c.extra_bridges.push(ExtraBridgeSpec {
                    guest_port: 5000,
                    host_vsock_port: 5000,
                    host_unix_sock: root.join("service.sock"),
                });
            },
            "bridges",
        ),
    ];
    let daemon = TestDaemon::start();
    for (change, expected) in changes {
        let vm = daemon.ensure_vm();
        let mut config = daemon.vm_config();
        change(&daemon.root, &mut config);
        let error = daemon_error(daemon.client.ensure_vm(config.clone()));
        assert!(error.contains("in use"), "{error}");
        assert!(error.contains(expected), "{error}");

        let old_id = vm.vm_id.clone();
        drop(vm);
        wait_until("the VM is idle", || daemon.active_sessions(&old_id) == 0);
        let replacement = daemon.client.ensure_vm(config).unwrap();
        assert!(replacement.booted, "{expected}");
        assert_eq!(daemon.client.status().unwrap().len(), 1);
        daemon.client.stop(None, None).unwrap();
    }
}

#[test]
fn isolated_vms_do_not_touch_the_projects_cache() {
    let daemon = TestDaemon::start();
    let cached = daemon.root.join("cache/package");
    fs::write(&cached, b"data").unwrap();
    let isolated = VmConfig {
        isolated: true,
        ..daemon.vm_config()
    };
    let vm = daemon.client.ensure_vm(isolated).unwrap();
    let own_cache = vm.run_dir.join("cache");
    assert_eq!(fs::read_dir(&own_cache).unwrap().count(), 0);
    let mode = fs::metadata(&own_cache).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    fs::write(own_cache.join("package"), b"poison").unwrap();

    // Not even wiping its cache does.
    let destroyed = daemon.client.destroy(Some(&vm.vm_id), None, true).unwrap();
    assert_eq!(destroyed, 1);
    assert!(!vm.run_dir.exists());
    assert_eq!(fs::read(&cached).unwrap(), b"data");
}

#[test]
fn destroy_empties_the_cache_only_on_request() {
    let daemon = TestDaemon::start();
    let cached = daemon.root.join("cache/npm/package");
    fs::create_dir_all(cached.parent().unwrap()).unwrap();
    fs::write(&cached, b"data").unwrap();
    let project = daemon.root.join("project");

    let vm = daemon.ensure_vm();
    let elsewhere = Path::new("/nonexistent");
    let destroy = |vm_id, project, wipe| daemon.client.destroy(vm_id, project, wipe).unwrap();
    assert_eq!(destroy(Some(&vm.vm_id), Some(elsewhere), true), 0);
    assert_eq!(destroy(Some(&vm.vm_id), None, false), 1);
    assert!(!vm.run_dir.exists());
    assert!(cached.exists());

    let _vm = daemon.ensure_vm();
    assert_eq!(destroy(None, Some(&project), true), 1);
    assert_eq!(fs::read_dir(daemon.root.join("cache")).unwrap().count(), 0);
}

#[test]
fn shutdown_ends_everything_and_removes_the_socket() {
    let mut daemon = TestDaemon::start();
    let vm = daemon.ensure_vm();
    let mut running = daemon
        .client
        .exec(&vm.vm_id, command("wait"), None)
        .unwrap();
    assert_eq!(next_output(&mut running).1, "waiting");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(daemon.client.socket_path()), 0o600);
    assert_eq!(mode(&daemon.root.join("run")), 0o700);
    assert_eq!(mode(&daemon.root.join("state")), 0o700);

    daemon.client.shutdown().unwrap();
    let error = daemon_error(running.next_event());
    assert!(error.contains("shutting down"), "{error}");
    daemon.join();
    assert!(!vm.run_dir.exists());
    assert!(!daemon.client.socket_path().exists());
    assert!(matches!(
        daemon.client.status(),
        Err(ClientError::NotRunning(_))
    ));
}

#[test]
fn second_daemon_is_refused_and_leaves_the_first_one_alone() {
    let daemon = TestDaemon::start();
    let state_dir = daemon.root.join("state");
    let config = DaemonConfig::new(daemon.client.socket_path().into(), state_dir);
    let error = daemon::run(config).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    let pid = std::process::id().to_string();
    assert!(error.to_string().contains(&pid), "{error}");

    let config = DaemonConfig::new(
        daemon.client.socket_path().into(),
        daemon.root.join("other"),
    );
    let error = daemon::run(config).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
    daemon.client.status().unwrap();
}

#[test]
fn unusable_requests_get_an_explanation() {
    let daemon = TestDaemon::start();
    let no_cpus = VmConfig {
        cpus: 0,
        ..daemon.vm_config()
    };
    let error = daemon_error(daemon.client.ensure_vm(no_cpus));
    assert!(error.contains("no CPUs"), "{error}");
    let mut running = daemon.client.exec("vm-0", command("wait"), None).unwrap();
    let error = daemon_error(running.next_event());
    assert!(error.contains("no VM \"vm-0\""), "{error}");

    let answer = |mut stream: UnixStream| match ipc::read_message(&mut stream).unwrap() {
        Response::Error { message } => message,
        other => panic!("unexpected response {other:?}"),
    };
    let mut stream = daemon.connect();
    ipc::write_message(&mut stream, &Request::Shutdown { version: 2 }).unwrap();
    let error = answer(stream);
    assert!(error.contains("daemon=3, client=2"), "{error}");
    // How older clients ask for the status.
    let mut stream = daemon.connect();
    ipc::write_message(&mut stream, &serde_json::json!({"kind": "status"})).unwrap();
    let error = answer(stream);
    assert!(error.contains("protocol version 3"), "{error}");
    daemon.client.status().unwrap();
}

#[test]
fn connections_are_limited_and_must_send_a_request() {
    let daemon = TestDaemon::start_with(|config| config.request_timeout = TIMEOUT * 6);
    let mut open: Vec<_> = (0..MAX_CONNECTIONS).map(|_| daemon.connect()).collect();
    let error = daemon_error(daemon.client.status());
    assert!(error.contains("too many connections"), "{error}");
    open.pop();
    wait_until("there is room again", || daemon.client.status().is_ok());
    drop(open);
    wait_until("there is room for shutdown", || {
        daemon.client.status().is_ok()
    });

    let daemon =
        TestDaemon::start_with(|config| config.request_timeout = Duration::from_millis(50));
    assert_eq!(daemon.connect().read(&mut [0u8; 1]).unwrap(), 0);
}
