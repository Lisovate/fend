use crate::ca_cert::{self, CaFiles};
use crate::cgroup;
use crate::egress_proxy;
use crate::protocol::*;
use crate::reaper::{self, TrackedChild};
use crate::vsock::{set_cloexec, VsockStream};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// Identity for commands whose working directory is missing or owned by root.
const DEFAULT_UID: u32 = 1000;
const DEFAULT_GID: u32 = 1000;

/// Output still accepted after a command and its process group are gone. Covers
/// the largest pipe buffer an unprivileged process can have filled.
const DRAIN_LIMIT: usize = 1024 * 1024;

/// How long to wait for more output while draining.
const DRAIN_POLL_MS: libc::c_int = 100;

pub type SharedWriter = Arc<Mutex<VsockStream>>;

/// A command supervised by a waiter thread that reports its exit to the host.
pub struct RunningCommand {
    pub child: TrackedChild,
    /// Input pipe, unless running on a terminal.
    pub stdin: Option<ChildStdin>,
    /// PTY master, if running on a terminal.
    pub terminal: Option<File>,
    waiter: JoinHandle<()>,
}

impl RunningCommand {
    /// Close the command's input and wait until its exit has been reported.
    pub fn finish(self) {
        drop(self.stdin);
        drop(self.terminal);
        self.waiter.join().ok();
    }
}

/// Spawn a command. Failures are reported to the host as exit code 127.
pub fn spawn(writer: &SharedWriter, cmd: &ExecuteCommand) -> Option<RunningCommand> {
    let result = if cmd.tty {
        spawn_pty(writer, cmd)
    } else {
        spawn_piped(writer, cmd)
    };
    result
        .map_err(|error| report_spawn_failure(writer, cmd, &error))
        .ok()
}

fn report_spawn_failure(writer: &SharedWriter, cmd: &ExecuteCommand, error: &io::Error) {
    let reason = if error.kind() != io::ErrorKind::NotFound {
        format!("exec {}: {}", cmd.cmd, error)
    } else if !std::path::Path::new(&cmd.cwd).is_dir() {
        format!("working directory not found: {}", cmd.cwd)
    } else {
        format!("command not found: {}", cmd.cmd)
    };
    // Host might be in TTY raw mode; use \r\n so the error doesn't
    // staircase across the user's terminal.
    let newline = if cmd.tty { "\r\n" } else { "\n" };
    let message = format!("fendd: {reason}{newline}");
    let _ = send_output(writer, cmd.id, "stderr", message.as_bytes());
    send_exit(writer, cmd.id, 127);
}

/// Spawn in pipe mode (separate stdout/stderr streams).
fn spawn_piped(writer: &SharedWriter, cmd: &ExecuteCommand) -> io::Result<RunningCommand> {
    let (exit_signal, exited) = UnixStream::pair()?;
    let exited_stderr = exited.try_clone()?;

    let mut command = sandboxed_command(cmd);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe { command.pre_exec(become_group_leader) };

    let (mut stdio, child) = reaper::spawn(command)?;
    let stdin = stdio.stdin.take();
    let stdout = File::from(OwnedFd::from(stdio.stdout.take().unwrap()));
    let stderr = File::from(OwnedFd::from(stdio.stderr.take().unwrap()));

    let readers = vec![
        stream_output(writer.clone(), cmd.id, "stdout", stdout, exited),
        stream_output(writer.clone(), cmd.id, "stderr", stderr, exited_stderr),
    ];
    let waiter = supervise(writer.clone(), cmd.id, child.clone(), readers, exit_signal);

    Ok(RunningCommand {
        child,
        stdin,
        terminal: None,
        waiter,
    })
}

/// Spawn in PTY mode (single combined terminal stream).
fn spawn_pty(writer: &SharedWriter, cmd: &ExecuteCommand) -> io::Result<RunningCommand> {
    let (exit_signal, exited) = UnixStream::pair()?;
    let (master, slave) =
        open_pty().map_err(|error| io::Error::other(format!("openpty: {error}")))?;
    let output = master.try_clone()?;

    let mut command = sandboxed_command(cmd);
    command
        .stdin(slave.try_clone()?)
        .stdout(slave.try_clone()?)
        .stderr(slave);
    unsafe { command.pre_exec(become_session_leader) };

    // Consumes the command and with it our copies of the slave, so the master
    // sees a hangup once the last process using the terminal exits.
    let (_, child) = reaper::spawn(command)?;

    let readers = vec![stream_output(
        writer.clone(),
        cmd.id,
        "stdout",
        output,
        exited,
    )];
    let waiter = supervise(writer.clone(), cmd.id, child.clone(), readers, exit_signal);

    Ok(RunningCommand {
        child,
        stdin: None,
        terminal: Some(master),
        waiter,
    })
}

fn open_pty() -> io::Result<(File, OwnedFd)> {
    // openpty() can't set close-on-exec atomically, so keep other commands from
    // forking until the flag is in place.
    reaper::without_forks(|| {
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        let ret = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        set_cloexec(&master)?;
        set_cloexec(&slave)?;
        Ok((File::from(master), slave))
    })
}

/// Command with environment, working directory, resource limits and privilege
/// drop applied.
///
/// Network access is decided by the host, which gives the VM no network card
/// and no egress proxy in mode "off". Commands always share the VM's network
/// namespace, so that servers on its loopback interface stay reachable.
fn sandboxed_command(cmd: &ExecuteCommand) -> Command {
    let (uid, gid) = resolve_command_identity(&cmd.cwd);

    let mut command = Command::new(&cmd.cmd);
    command
        .args(&cmd.args)
        .envs(build_env(cmd))
        .current_dir(&cmd.cwd);
    // Joining from the child itself, and before exec, leaves no moment in which
    // the command could fork outside of the cgroup.
    let workload = cgroup::workload_procs();
    unsafe {
        command.pre_exec(move || {
            if let Some(procs) = workload {
                cgroup::join(procs)?;
            }
            drop_root(uid, gid)
        })
    };
    command
}

fn become_group_leader() -> io::Result<()> {
    if unsafe { libc::setpgid(0, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Start a new session (and process group) with stdin as controlling terminal.
fn become_session_leader() -> io::Result<()> {
    unsafe {
        if libc::setsid() < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Wait for the command on its own thread, clean up, and report the exit.
///
/// Leftover processes are killed before the output readers are joined, because
/// they may hold the output open and would otherwise block completion.
/// Dropping `exit_signal` tells the readers to stop once drained.
fn supervise(
    writer: SharedWriter,
    id: u64,
    child: TrackedChild,
    readers: Vec<JoinHandle<()>>,
    exit_signal: UnixStream,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let code = child.wait();
        child.terminate_descendants();
        drop(exit_signal);
        for reader in readers {
            reader.join().ok();
        }
        send_exit(&writer, id, code);
    })
}

/// Drop privileges before exec. Linux path:
///   1. Apply PR_SET_NO_NEW_PRIVS so setuid/file-caps can't escalate later.
///   2. Clear supplementary groups so root's groups don't leak.
///   3. setgid/setuid to the resolved unprivileged identity.
///   4. Clear the process capability sets (belt-and-suspenders — exec'ing a
///      non-root binary already drops ambient caps, but this closes any gap
///      if KEEP_CAPS was ever set upstream).
///
/// macOS host-check path: compile-only stub, since the guest workload only
/// runs inside the Linux VM where this function is actually called.
#[cfg(target_os = "linux")]
fn drop_root(uid: u32, gid: u32) -> io::Result<()> {
    unsafe {
        // Block setuid/file-cap escalation for this process + any children.
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }

        // Only when running outside the VM (tests): there is no root to drop.
        if libc::geteuid() != 0 {
            return Ok(());
        }

        if libc::setgroups(0, std::ptr::null()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setgid(gid) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::setuid(uid) != 0 {
            return Err(io::Error::last_os_error());
        }

        // Clear capability sets via raw capset syscall. cap_user_header_t
        // and cap_user_data_t aren't exposed by libc, so we lay them out here.
        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let mut header = CapHeader {
            version: 0x20080522, // _LINUX_CAPABILITY_VERSION_3
            pid: 0,
        };
        let data = [
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        // Failure is not fatal: setuid() from root has already cleared the
        // effective and permitted sets.
        libc::syscall(libc::SYS_capset, &mut header as *mut _, data.as_ptr());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn drop_root(_uid: u32, _gid: u32) -> io::Result<()> {
    Ok(())
}

/// Run commands as the owner of their working directory, but never as root.
fn resolve_command_identity(cwd: &str) -> (u32, u32) {
    std::fs::metadata(cwd)
        .map(|metadata| unprivileged_identity(metadata.uid(), metadata.gid()))
        .unwrap_or((DEFAULT_UID, DEFAULT_GID))
}

pub fn unprivileged_identity(uid: u32, gid: u32) -> (u32, u32) {
    (
        if uid == 0 { DEFAULT_UID } else { uid },
        if gid == 0 { DEFAULT_GID } else { gid },
    )
}

fn build_env(cmd: &ExecuteCommand) -> HashMap<String, String> {
    let mut env = cmd.env.clone();
    let mut path_entries = Vec::new();
    if let Some(prepend) = env
        .remove("FEND_TOOL_PATH_PREPEND")
        .filter(|value| !value.is_empty())
    {
        path_entries.push(prepend);
    }
    path_entries.push("/home/user/.local/bin".to_string());
    let inherited_path = std::env::var("PATH").unwrap_or_default();
    if !inherited_path.is_empty() {
        path_entries.push(inherited_path);
    }
    env.insert("PATH".to_string(), path_entries.join(":"));
    env.insert("HOME".to_string(), "/home/user".to_string());
    env.insert("USER".to_string(), "user".to_string());
    env.entry("NPM_CONFIG_CACHE".to_string())
        .or_insert_with(|| "/home/user/.npm".to_string());
    env.entry("COREPACK_HOME".to_string())
        .or_insert_with(|| "/home/user/.cache/node/corepack".to_string());
    if cmd.tty {
        env.entry("TERM".to_string())
            .or_insert_with(|| "xterm-256color".to_string());
    }
    if let Some(url) = egress_proxy::proxy_url() {
        add_proxy_env(&mut env, &url);
    }
    if let Some(files) = ca_cert::installed() {
        add_ca_env(&mut env, &files);
    }
    env
}

/// Route HTTP clients through the egress proxy unless configured otherwise.
/// Checks each upper/lower case pair together so an explicit override in one
/// case (e.g. `HTTPS_PROXY=...` or `http_proxy=""`) is not shadowed by an
/// auto-injected opposite-case default.
fn add_proxy_env(env: &mut HashMap<String, String>, url: &str) {
    const NO_PROXY_DEFAULT: &str = "localhost,127.0.0.1,::1";
    for (upper, lower, default_val) in [
        ("HTTP_PROXY", "http_proxy", url),
        ("HTTPS_PROXY", "https_proxy", url),
        ("NO_PROXY", "no_proxy", NO_PROXY_DEFAULT),
    ] {
        if !env.contains_key(upper) && !env.contains_key(lower) {
            env.insert(upper.to_string(), default_val.to_string());
            env.insert(lower.to_string(), default_val.to_string());
        }
    }
}

/// Make common TLS clients trust the extra CA unless configured otherwise.
fn add_ca_env(env: &mut HashMap<String, String>, files: &CaFiles) {
    for (key, path) in [
        ("SSL_CERT_FILE", &files.bundle),
        ("REQUESTS_CA_BUNDLE", &files.bundle),
        ("CURL_CA_BUNDLE", &files.bundle),
        // Node adds this file to its built-in CAs.
        ("NODE_EXTRA_CA_CERTS", &files.extra),
    ] {
        env.entry(key.to_string())
            .or_insert_with(|| path.display().to_string());
    }
}

/// Forward output to the host until end-of-stream. Once `exited` hangs up, only
/// what is already buffered is forwarded, so a process that escaped cleanup
/// can't keep the stream open.
fn stream_output(
    writer: SharedWriter,
    id: u64,
    stream: &'static str,
    mut source: File,
    exited: UnixStream,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        let mut drain_left: Option<usize> = None;
        loop {
            match drain_left {
                None => {
                    let [_, has_exited] =
                        poll_readable([source.as_raw_fd(), exited.as_raw_fd()], -1);
                    if has_exited {
                        drain_left = Some(DRAIN_LIMIT);
                        continue;
                    }
                }
                Some(0) => break,
                Some(_) => {
                    let [readable] = poll_readable([source.as_raw_fd()], DRAIN_POLL_MS);
                    if !readable {
                        break;
                    }
                }
            }

            match source.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if send_output(&writer, id, stream, &buf[..n]).is_err() {
                        break;
                    }
                    drain_left = drain_left.map(|left| left.saturating_sub(n));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                // Includes EIO, which a PTY master returns after hangup.
                Err(_) => break,
            }
        }
    })
}

/// Wait until any descriptor is readable or hung up; -1 waits indefinitely.
fn poll_readable<const N: usize>(fds: [RawFd; N], timeout_ms: libc::c_int) -> [bool; N] {
    let mut poll_fds = fds.map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    loop {
        let ret = unsafe { libc::poll(poll_fds.as_mut_ptr(), N as libc::nfds_t, timeout_ms) };
        if ret >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return poll_fds.map(|poll_fd| poll_fd.revents != 0);
        }
    }
}

fn send_output(writer: &SharedWriter, id: u64, stream: &str, data: &[u8]) -> io::Result<()> {
    let msg = OutputData {
        id,
        stream: stream.to_string(),
        data: base64_encode(data),
    };
    let json = serde_json::to_vec(&msg).map_err(io::Error::other)?;
    let mut w = writer.lock().unwrap();
    write_frame(&mut *w, MessageType::OutputData, &json)
}

fn send_exit(writer: &SharedWriter, id: u64, code: i32) {
    let msg = ExitStatusMsg { id, code };
    if let Ok(json) = serde_json::to_vec(&msg) {
        let _ = write_frame(&mut *writer.lock().unwrap(), MessageType::ExitStatus, &json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::{Duration, Instant};

    fn command(tty: bool, env: &[(&str, &str)]) -> ExecuteCommand {
        ExecuteCommand {
            id: 1,
            cmd: "test".to_string(),
            args: vec![],
            env: env
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            cwd: "/tmp".to_string(),
            tty,
        }
    }

    fn shell(tty: bool, script: &str) -> ExecuteCommand {
        ExecuteCommand {
            cmd: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), script.to_string()],
            ..command(tty, &[])
        }
    }

    fn start(cmd: &ExecuteCommand) -> (Option<RunningCommand>, VsockStream) {
        reaper::start_for_tests();
        let (host, guest) = VsockStream::pair();
        host.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        (spawn(&Arc::new(Mutex::new(guest)), cmd), host)
    }

    /// Read frames until ExitStatus; returns (stdout, stderr, exit code).
    fn collect(host: &mut VsockStream) -> (String, String, i64) {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        loop {
            let (msg_type, payload) = read_frame(host).unwrap();
            let json: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            if msg_type == MessageType::ExitStatus {
                return (
                    String::from_utf8(stdout).unwrap(),
                    String::from_utf8(stderr).unwrap(),
                    json["code"].as_i64().unwrap(),
                );
            }
            let data = base64_decode(json["data"].as_str().unwrap()).unwrap();
            match json["stream"].as_str().unwrap() {
                "stdout" => stdout.extend(data),
                _ => stderr.extend(data),
            }
        }
    }

    fn run(cmd: &ExecuteCommand) -> (String, String, i64) {
        let (running, mut host) = start(cmd);
        let result = collect(&mut host);
        if let Some(running) = running {
            running.finish();
        }
        result
    }

    fn is_alive(pid: &str) -> bool {
        // Zombies awaiting reaping by another init don't count.
        std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()))
            .is_ok_and(|stat| !stat.contains(") Z "))
    }

    #[test]
    fn test_piped_command_reports_output_and_exit_code() {
        let result = run(&shell(false, "echo out; echo err >&2; exit 7"));
        assert_eq!(result, ("out\n".to_string(), "err\n".to_string(), 7));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_network_off_keeps_the_shared_loopback() {
        let own_namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        let mut cmd = shell(false, "readlink /proc/self/ns/net");
        cmd.env
            .insert("FEND_NETWORK_MODE".to_string(), "off".to_string());

        let (stdout, stderr, code) = run(&cmd);

        assert_eq!(code, 0, "{stderr}");
        assert_eq!(stdout.trim_end(), own_namespace.to_str().unwrap());
    }

    #[test]
    fn test_large_output_is_complete() {
        let (stdout, _, code) = run(&shell(false, "head -c 3000000 /dev/zero | tr '\\0' x"));
        assert_eq!((stdout.len(), code), (3_000_000, 0));
    }

    #[test]
    fn test_missing_command_reports_127() {
        let mut cmd = command(false, &[]);
        cmd.cmd = "/nonexistent/fendd-test".to_string();
        let (_, stderr, code) = run(&cmd);
        assert_eq!(code, 127);
        assert!(stderr.contains("command not found"), "{stderr}");

        cmd.cwd = "/nonexistent".to_string();
        let (_, stderr, _) = run(&cmd);
        assert!(stderr.contains("working directory not found"), "{stderr}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_background_process_holding_output_is_killed() {
        let started = Instant::now();
        let (stdout, _, code) = run(&shell(false, "sleep 60 & echo $!"));
        assert_eq!(code, 0);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!is_alive(&stdout));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_background_job_in_terminal_session_is_killed() {
        // Job control puts the job in its own process group.
        let (stdout, _, code) = run(&shell(
            true,
            "set -m; (trap '' HUP; exec sleep 60) & echo $!",
        ));
        assert_eq!(code, 0);
        assert!(!is_alive(stdout.lines().next().unwrap()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_escaped_session_cannot_block_completion() {
        let started = Instant::now();
        let (_, _, code) = run(&shell(false, "setsid sleep 8 & sleep 0.2; exit 3"));
        assert_eq!(code, 3);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn test_signal_reaches_whole_process_group() {
        // The shell waits on a child, so only a group signal ends both at once.
        let (running, mut host) = start(&shell(false, "sleep 60; echo survived"));
        let running = running.unwrap();
        running.child.signal_group(libc::SIGINT);
        let (stdout, _, code) = collect(&mut host);
        assert_eq!((stdout.as_str(), code), ("", -1));
        running.finish();
    }

    #[test]
    fn test_pty_command_has_terminal_and_accepts_input() {
        let (running, mut host) =
            start(&shell(true, "test -t 0 && test -t 2 && read x; echo =$x="));
        let mut running = running.unwrap();
        let terminal = running.terminal.as_mut().unwrap();
        terminal.write_all(b"hello\n").unwrap();

        let (stdout, _, code) = collect(&mut host);
        assert_eq!(code, 0);
        assert!(stdout.contains("=hello="), "{stdout}");
        running.finish();
    }

    #[test]
    fn test_concurrent_pty_commands_keep_their_descriptors() {
        // A double close would hit descriptors owned by another thread.
        let workers: Vec<_> = (0..8)
            .map(|worker| {
                std::thread::spawn(move || {
                    for round in 0..5 {
                        let marker = format!("m-{worker}-{round}");
                        let (stdout, _, code) = run(&shell(true, &format!("echo {marker}")));
                        assert_eq!((stdout.trim_end(), code), (marker.as_str(), 0));
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
    }

    #[test]
    fn test_pty_descriptors_are_close_on_exec() {
        let (master, slave) = open_pty().unwrap();
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
    }

    #[test]
    fn test_root_identity_is_clamped() {
        assert_eq!(unprivileged_identity(0, 0), (1000, 1000));
        assert_eq!(unprivileged_identity(0, 501), (1000, 501));
        assert_eq!(unprivileged_identity(501, 0), (501, 1000));
        assert_eq!(unprivileged_identity(501, 20), (501, 20));
    }

    #[test]
    fn test_resolve_command_identity_never_returns_root() {
        // "/" is owned by root on every supported host.
        assert_eq!(resolve_command_identity("/"), (1000, 1000));
        assert_eq!(resolve_command_identity("/nonexistent"), (1000, 1000));
    }

    #[test]
    fn test_build_env_sets_defaults() {
        let env = build_env(&command(false, &[]));
        assert!(env.get("PATH").unwrap().contains("/home/user/.local/bin"));
        assert_eq!(env.get("HOME").unwrap(), "/home/user");
        assert_eq!(env.get("USER").unwrap(), "user");
        assert_eq!(env.get("NPM_CONFIG_CACHE").unwrap(), "/home/user/.npm");
        assert_eq!(
            env.get("COREPACK_HOME").unwrap(),
            "/home/user/.cache/node/corepack"
        );
    }

    #[test]
    fn test_build_env_preserves_cmd_env() {
        let env = build_env(&command(false, &[("MY_VAR", "my_value")]));
        assert_eq!(env.get("MY_VAR").unwrap(), "my_value");
    }

    #[test]
    fn test_build_env_prepends_selected_tool_path() {
        let env = build_env(&command(
            false,
            &[(
                "FEND_TOOL_PATH_PREPEND",
                "/opt/tools/node-22.11.0-linux-x64/bin",
            )],
        ));
        let path = env.get("PATH").unwrap();
        assert!(path.starts_with("/opt/tools/node-22.11.0-linux-x64/bin:/home/user/.local/bin:"));
        assert!(!env.contains_key("FEND_TOOL_PATH_PREPEND"));
    }

    #[test]
    fn test_build_env_preserves_explicit_npm_cache() {
        let env = build_env(&command(false, &[("NPM_CONFIG_CACHE", "/tmp/npm-cache")]));
        assert_eq!(env.get("NPM_CONFIG_CACHE").unwrap(), "/tmp/npm-cache");
    }

    fn env_of<const N: usize>(entries: [(&str, &str); N]) -> HashMap<String, String> {
        entries
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .into()
    }

    #[test]
    fn test_proxy_env_defaults_do_not_override_explicit_values() {
        const URL: &str = "http://127.0.0.1:18080";
        const NO_PROXY: &str = "localhost,127.0.0.1,::1";

        let mut env = HashMap::new();
        add_proxy_env(&mut env, URL);
        assert_eq!(
            env,
            env_of([
                ("HTTP_PROXY", URL),
                ("HTTPS_PROXY", URL),
                ("http_proxy", URL),
                ("https_proxy", URL),
                ("NO_PROXY", NO_PROXY),
                ("no_proxy", NO_PROXY),
            ])
        );

        // An empty value is explicit too: it disables the proxy, and setting
        // either case prevents injecting the opposite case.
        let mut env = env_of([
            ("HTTPS_PROXY", "http://127.0.0.1:9000"),
            ("http_proxy", ""),
            ("NO_PROXY", "example.com"),
        ]);
        add_proxy_env(&mut env, URL);
        assert_eq!(
            env,
            env_of([
                ("HTTPS_PROXY", "http://127.0.0.1:9000"),
                ("http_proxy", ""),
                ("NO_PROXY", "example.com"),
            ])
        );

        // Unset pairs still receive both upper and lower defaults.
        let mut env = env_of([("HTTPS_PROXY", "http://127.0.0.1:9000")]);
        add_proxy_env(&mut env, URL);
        assert_eq!(
            env,
            env_of([
                ("HTTP_PROXY", URL),
                ("http_proxy", URL),
                ("HTTPS_PROXY", "http://127.0.0.1:9000"),
                ("NO_PROXY", NO_PROXY),
                ("no_proxy", NO_PROXY),
            ])
        );
    }

    #[test]
    fn test_ca_env_defaults_do_not_override_explicit_values() {
        let files = CaFiles {
            extra: "/etc/fend/extra-ca.pem".into(),
            bundle: "/etc/fend/ca-bundle.pem".into(),
        };
        let mut env = env_of([("CURL_CA_BUNDLE", "/custom.pem")]);
        add_ca_env(&mut env, &files);
        assert_eq!(
            env,
            env_of([
                ("SSL_CERT_FILE", "/etc/fend/ca-bundle.pem"),
                ("REQUESTS_CA_BUNDLE", "/etc/fend/ca-bundle.pem"),
                ("CURL_CA_BUNDLE", "/custom.pem"),
                ("NODE_EXTRA_CA_CERTS", "/etc/fend/extra-ca.pem"),
            ])
        );
    }

    #[test]
    fn test_build_env_has_no_proxy_unless_enabled() {
        let env = build_env(&command(false, &[]));
        assert!(!env.contains_key("HTTP_PROXY"));
        assert!(!env.contains_key("no_proxy"));
    }

    #[test]
    fn test_build_env_tty_adds_term() {
        let env = build_env(&command(true, &[]));
        assert_eq!(env.get("TERM").unwrap(), "xterm-256color");
    }

    #[test]
    fn test_build_env_tty_preserves_term() {
        let env = build_env(&command(true, &[("TERM", "screen-256color")]));
        assert_eq!(env.get("TERM").unwrap(), "screen-256color");
    }
}
