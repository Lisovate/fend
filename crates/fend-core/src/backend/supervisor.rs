//! Starts, supervises, and stops the QEMU and virtiofsd processes of one VM.
//!
//! QEMU outlives a supervisor that crashes, so on Linux `stop_run_dir` cleans
//! up after one. The macOS helper stops by itself and needs no such thing.

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::capped_log::{self, LogCompletion};
use super::linux_qemu::LaunchPlan;
use super::{RunningVmHandle, Share};
use crate::auth;
use crate::private_dir::ensure_private_dir;
use crate::tools::SYSTEMD_SCOPE_ARGS;
use crate::transport::GuestTransport;

const QEMU_LABEL: &str = "qemu";
const VIRTIOFSD_LABEL_PREFIX: &str = "virtiofsd-";

/// How long the last output of a process may take to reach its log file.
pub(super) const LOG_COMPLETION_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessIo {
    Inherit,
    /// Write to a file of limited size.
    Log(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSpec {
    pub label: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Set in addition to the environment of this process.
    pub env: Vec<(&'static str, PathBuf)>,
    pub io: ProcessIo,
}

impl ProcessSpec {
    /// The same process in a systemd scope of its own, so that it is accounted
    /// for by itself and does not end with the service or terminal fend was
    /// started from. It keeps its PID: `systemd-run` becomes the program.
    fn in_scope(self, systemd_run: Option<&Path>) -> Self {
        let Some(systemd_run) = systemd_run else {
            return self;
        };
        let mut args: Vec<String> = SYSTEMD_SCOPE_ARGS.map(str::to_string).into();
        args.push("--".to_string());
        args.push(self.program.display().to_string());
        args.extend(self.args);
        Self {
            program: systemd_run.to_path_buf(),
            args,
            ..self
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessExit {
    pub code: Option<i32>,
}

impl fmt::Display for ProcessExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            Some(code) => write!(f, "exit code {code}"),
            None => write!(f, "terminated by signal"),
        }
    }
}

impl From<std::process::ExitStatus> for ProcessExit {
    fn from(status: std::process::ExitStatus) -> Self {
        Self {
            code: status.code(),
        }
    }
}

pub trait ManagedChild {
    fn id(&self) -> u32;
    fn try_wait(&mut self) -> io::Result<Option<ProcessExit>>;
    fn kill(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ProcessExit>;
}

pub trait ProcessSpawner {
    type Child: ManagedChild;

    fn spawn(&mut self, spec: &ProcessSpec) -> io::Result<Self::Child>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorOptions {
    pub socket_timeout: Duration,
    pub poll_interval: Duration,
    /// How long QEMU has to stay up before a launch counts as successful.
    pub qemu_settle_time: Duration,
    pub qemu_io: ProcessIo,
    /// Path of a `systemd-run` that can create scopes for this user. `None` runs
    /// everything directly.
    pub systemd_run: Option<PathBuf>,
}

impl Default for SupervisorOptions {
    fn default() -> Self {
        Self {
            socket_timeout: Duration::from_secs(10),
            poll_interval: Duration::from_millis(100),
            // Costs nothing in practice: the guest takes longer than this to boot.
            qemu_settle_time: Duration::from_millis(500),
            qemu_io: ProcessIo::Inherit,
            systemd_run: None,
        }
    }
}

#[derive(Debug)]
pub enum SupervisorError {
    Io {
        action: &'static str,
        path: Option<PathBuf>,
        source: io::Error,
    },
    /// Another VM seems to use the same run directory.
    SocketAlreadyExists(PathBuf),
    SocketTimeout {
        label: String,
        path: PathBuf,
        log_path: PathBuf,
        timeout: Duration,
    },
    ShareSourceMissing {
        label: String,
        path: PathBuf,
    },
    ShareSourceNotDirectory {
        label: String,
        path: PathBuf,
    },
    ProcessExited {
        label: String,
        status: ProcessExit,
        /// `None` when the process wrote to the terminal instead.
        log_path: Option<PathBuf>,
    },
}

impl SupervisorError {
    pub(super) fn io(action: &'static str, path: Option<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            action,
            path,
            source,
        }
    }
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                action,
                path,
                source,
            } => {
                if let Some(path) = path {
                    write!(f, "{action} {}: {source}", path.display())
                } else {
                    write!(f, "{action}: {source}")
                }
            }
            Self::SocketAlreadyExists(path) => write!(
                f,
                "another VM may be using this run directory: {} already exists",
                path.display()
            ),
            Self::SocketTimeout {
                label,
                path,
                log_path,
                timeout,
            } => write!(
                f,
                "timed out after {:.1}s waiting for {label} socket {} (see {})",
                timeout.as_secs_f64(),
                path.display(),
                log_path.display()
            ),
            Self::ShareSourceMissing { label, path } => {
                write!(f, "{label} share source is missing: {}", path.display())
            }
            Self::ShareSourceNotDirectory { label, path } => {
                write!(
                    f,
                    "{label} share source is not a directory: {}",
                    path.display()
                )
            }
            Self::ProcessExited {
                label,
                status,
                log_path,
            } => {
                write!(f, "{label} exited before becoming ready ({status})")?;
                match log_path {
                    Some(path) => write!(f, "; see {}", path.display()),
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for SupervisorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub struct StdProcessSpawner;

impl ProcessSpawner for StdProcessSpawner {
    type Child = StdChild;

    fn spawn(&mut self, spec: &ProcessSpec) -> io::Result<Self::Child> {
        let mut command = Command::new(&spec.program);
        command.args(&spec.args);
        command.envs(spec.env.iter().map(|(name, value)| (name, value)));

        let log = match &spec.io {
            ProcessIo::Inherit => {
                command
                    .stdin(Stdio::inherit())
                    .stdout(Stdio::inherit())
                    .stderr(Stdio::inherit());
                None
            }
            ProcessIo::Log(path) => {
                let (output, log) = capped_log::create(path)?;
                command
                    .stdin(Stdio::null())
                    .stdout(output.try_clone()?)
                    .stderr(output);
                Some(log)
            }
        };

        // Returning drops `command` and with it our copies of the pipe, so the
        // log is complete once the process is gone.
        let child = command.spawn()?;
        Ok(StdChild { child, log })
    }
}

/// A process of the operating system. Once it is reported as exited, its log
/// file holds everything it wrote.
#[derive(Debug)]
pub struct StdChild {
    child: std::process::Child,
    log: Option<LogCompletion>,
}

impl StdChild {
    fn finish_log(&mut self) {
        if let Some(log) = self.log.take() {
            // Limited, as a process it started may still hold the pipe open.
            log.wait(LOG_COMPLETION_TIMEOUT);
        }
    }
}

impl ManagedChild for StdChild {
    fn id(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> io::Result<Option<ProcessExit>> {
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.finish_log();
        }
        Ok(status.map(ProcessExit::from))
    }

    fn kill(&mut self) -> io::Result<()> {
        self.child.kill()
    }

    fn wait(&mut self) -> io::Result<ProcessExit> {
        let status = self.child.wait()?;
        self.finish_log();
        Ok(status.into())
    }
}

pub struct Supervisor<S: ProcessSpawner = StdProcessSpawner> {
    spawner: S,
    options: SupervisorOptions,
}

impl Supervisor<StdProcessSpawner> {
    pub fn new(options: SupervisorOptions) -> Self {
        Self {
            spawner: StdProcessSpawner,
            options,
        }
    }
}

impl<S: ProcessSpawner> Supervisor<S> {
    pub fn with_spawner(spawner: S, options: SupervisorOptions) -> Self {
        Self { spawner, options }
    }

    pub fn launch_plan(
        &mut self,
        plan: &LaunchPlan,
    ) -> Result<RunningVm<S::Child>, SupervisorError> {
        // Sockets, pidfiles, and the auth image all live directly in the run dir.
        prepare_run_dir(&plan.run_dir, &plan.log_dir)?;
        for share in &plan.shares {
            prepare_share_source(&share.share)?;
        }

        // Existing sockets mean another VM may own this run dir. Check before
        // writing anything so its auth image is left alone.
        if let Some(share) = plan.shares.iter().find(|share| share.socket.exists()) {
            return Err(SupervisorError::SocketAlreadyExists(share.socket.clone()));
        }

        // Dropping `vm` on any early return stops whatever was started so far.
        let mut vm = RunningVm {
            qemu: None,
            virtiofsd: Vec::new(),
            sockets: Vec::new(),
            pid_files: Vec::new(),
            auth_image: plan.auth_image.clone(),
            auth_token: generate_auth_token()?,
            guest_cid: plan.guest_cid,
        };
        write_auth_image(&vm.auth_image, &vm.auth_token)?;

        for share in &plan.shares {
            let (program, args) = share
                .virtiofsd_command()
                .map_err(|source| SupervisorError::io("configure virtiofsd", None, source))?;
            let spec = ProcessSpec {
                label: format!("{VIRTIOFSD_LABEL_PREFIX}{}", share.share.name),
                program: program.into(),
                args,
                env: Vec::new(),
                io: ProcessIo::Log(share.log.clone()),
            }
            .in_scope(self.options.systemd_run.as_deref());
            let mut child = self
                .spawner
                .spawn(&spec)
                .map_err(|source| SupervisorError::io("spawn virtiofsd", None, source))?;
            let pid = child.id();
            let ready = wait_for_socket(
                &mut child,
                &spec.label,
                &share.socket,
                &share.log,
                &self.options,
            );
            vm.sockets.push(share.socket.clone());
            vm.virtiofsd.push(child);
            ready?;
            vm.record_pid(&plan.run_dir, &spec.label, pid)?;
        }

        let qemu_spec = ProcessSpec {
            label: QEMU_LABEL.to_string(),
            program: plan.qemu_program.clone(),
            args: plan.qemu_args.clone(),
            // Where QEMU keeps the changes to the root filesystem, instead of in
            // a directory that others use as well.
            env: vec![("TMPDIR", plan.run_dir.clone())],
            io: self.options.qemu_io.clone(),
        }
        .in_scope(self.options.systemd_run.as_deref());
        let qemu = self
            .spawner
            .spawn(&qemu_spec)
            .map_err(|source| SupervisorError::io("spawn qemu", None, source))?;
        let pid = qemu.id();
        vm.qemu = Some(qemu);
        vm.record_pid(&plan.run_dir, &qemu_spec.label, pid)?;
        vm.ensure_qemu_stays_up(&qemu_spec, &self.options)?;

        Ok(vm)
    }
}

/// A supervised VM. Dropping it stops all processes and removes its sockets,
/// pidfiles, and auth image.
pub struct RunningVm<C: ManagedChild> {
    qemu: Option<C>,
    virtiofsd: Vec<C>,
    sockets: Vec<PathBuf>,
    pid_files: Vec<PathBuf>,
    auth_image: PathBuf,
    auth_token: String,
    guest_cid: u32,
}

// Leaves out the auth token so it cannot end up in logs.
impl<C: ManagedChild> fmt::Debug for RunningVm<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningVm")
            .field("qemu_pid", &self.qemu.as_ref().map(ManagedChild::id))
            .field("guest_cid", &self.guest_cid)
            .finish_non_exhaustive()
    }
}

impl<C: ManagedChild> RunningVmHandle for RunningVm<C> {
    fn auth_token(&self) -> &str {
        &self.auth_token
    }

    fn transport(&self) -> GuestTransport {
        GuestTransport::LinuxVsock {
            cid: self.guest_cid,
        }
    }

    fn is_running(&mut self) -> bool {
        self.qemu
            .as_mut()
            .is_some_and(|qemu| matches!(qemu.try_wait(), Ok(None)))
    }
}

impl<C: ManagedChild> RunningVm<C> {
    pub fn wait_for_qemu(&mut self) -> io::Result<ProcessExit> {
        let Some(mut qemu) = self.qemu.take() else {
            return Ok(ProcessExit { code: Some(0) });
        };
        qemu.wait()
    }

    /// Fail if QEMU exits right after starting, e.g. because its vsock CID is
    /// taken. Connecting to that CID would reach someone else's VM.
    fn ensure_qemu_stays_up(
        &mut self,
        spec: &ProcessSpec,
        options: &SupervisorOptions,
    ) -> Result<(), SupervisorError> {
        let Some(qemu) = self.qemu.as_mut() else {
            return Ok(());
        };
        let start = Instant::now();
        loop {
            if let Some(status) = qemu
                .try_wait()
                .map_err(|source| SupervisorError::io("check qemu status", None, source))?
            {
                return Err(SupervisorError::ProcessExited {
                    label: spec.label.clone(),
                    status,
                    log_path: match &spec.io {
                        ProcessIo::Log(path) => Some(path.clone()),
                        ProcessIo::Inherit => None,
                    },
                });
            }
            if start.elapsed() >= options.qemu_settle_time {
                return Ok(());
            }
            thread::sleep(options.poll_interval);
        }
    }

    fn record_pid(&mut self, run_dir: &Path, label: &str, pid: u32) -> Result<(), SupervisorError> {
        let path = run_dir.join(format!("{label}.pid"));
        self.pid_files.push(path.clone());
        fs::write(&path, format!("{pid}\n"))
            .map_err(|source| SupervisorError::io("write pid file", Some(path), source))
    }
}

impl<C: ManagedChild> Drop for RunningVm<C> {
    fn drop(&mut self) {
        for child in self.qemu.iter_mut().chain(&mut self.virtiofsd) {
            cleanup_child(child);
        }
        for path in self.pid_files.iter().chain([&self.auth_image]) {
            let _ = fs::remove_file(path);
        }
        for socket in &self.sockets {
            if path_is_socket(socket) {
                let _ = fs::remove_file(socket);
            }
        }
    }
}

/// Create the owner-only directories of a VM.
pub(super) fn prepare_run_dir(run_dir: &Path, log_dir: &Path) -> Result<(), SupervisorError> {
    ensure_private_dir(run_dir).map_err(|source| {
        SupervisorError::io("prepare run directory", Some(run_dir.to_path_buf()), source)
    })?;
    ensure_private_dir(log_dir).map_err(|source| {
        SupervisorError::io("prepare log directory", Some(log_dir.to_path_buf()), source)
    })
}

/// Make sure that a shared directory exists. Those that the user names have to
/// exist already: creating a mistyped directory would hide the mistake.
pub(super) fn prepare_share_source(share: &Share) -> Result<(), SupervisorError> {
    if share.name == "workspace" || share.is_extra {
        return require_existing_directory(&share.name, &share.source);
    }

    fs::create_dir_all(&share.source).map_err(|source| {
        SupervisorError::io("create share source", Some(share.source.clone()), source)
    })
}

pub(super) fn generate_auth_token() -> Result<String, SupervisorError> {
    auth::generate_token()
        .map_err(|source| SupervisorError::io("generate guest auth token", None, source))
}

pub(super) fn write_auth_image(path: &Path, token: &str) -> Result<(), SupervisorError> {
    auth::write_image(path, token)
        .map_err(|source| SupervisorError::io("write auth image", Some(path.to_path_buf()), source))
}

fn require_existing_directory(label: &str, path: &Path) -> Result<(), SupervisorError> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(source) if source.kind() == io::ErrorKind::NotFound => {
            return Err(SupervisorError::ShareSourceMissing {
                label: label.to_string(),
                path: path.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(SupervisorError::io(
                "inspect share source",
                Some(path.to_path_buf()),
                source,
            ));
        }
    };

    if metadata.is_dir() {
        Ok(())
    } else {
        Err(SupervisorError::ShareSourceNotDirectory {
            label: label.to_string(),
            path: path.to_path_buf(),
        })
    }
}

fn wait_for_socket<C: ManagedChild>(
    child: &mut C,
    label: &str,
    socket: &Path,
    log_path: &Path,
    options: &SupervisorOptions,
) -> Result<(), SupervisorError> {
    let start = Instant::now();
    loop {
        if path_is_socket(socket) {
            return Ok(());
        }
        if let Some(status) = child
            .try_wait()
            .map_err(|source| SupervisorError::io("check child status", None, source))?
        {
            return Err(SupervisorError::ProcessExited {
                label: label.to_string(),
                status,
                log_path: Some(log_path.to_path_buf()),
            });
        }
        if start.elapsed() >= options.socket_timeout {
            return Err(SupervisorError::SocketTimeout {
                label: label.to_string(),
                path: socket.to_path_buf(),
                log_path: log_path.to_path_buf(),
                timeout: options.socket_timeout,
            });
        }
        thread::sleep(options.poll_interval);
    }
}

fn path_is_socket(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
}

fn cleanup_child<C: ManagedChild>(child: &mut C) {
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
    }
    let _ = child.wait();
}

#[cfg(target_os = "linux")]
pub use orphans::{stop_run_dir, StopReport};

/// Stopping VMs whose supervisor is gone. Relies on `/proc`.
#[cfg(target_os = "linux")]
mod orphans {
    use super::*;
    use crate::tools::qemu_binary_name;

    const STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);
    const STOP_KILL_TIMEOUT: Duration = Duration::from_secs(1);

    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    pub struct StopReport {
        pub terminated: Vec<String>,
        pub stale: Vec<String>,
    }

    /// Stop the processes recorded in `run_dir` by a supervisor that is gone.
    pub fn stop_run_dir(run_dir: &Path, timeout: Duration) -> Result<StopReport, SupervisorError> {
        stop_run_dir_with(run_dir, timeout, &pid_runs_program)
    }

    /// `is_program(pid, name)` guards every signal: a stale pidfile may name a
    /// PID that now belongs to an unrelated process.
    fn stop_run_dir_with(
        run_dir: &Path,
        timeout: Duration,
        is_program: &dyn Fn(u32, &str) -> bool,
    ) -> Result<StopReport, SupervisorError> {
        let mut report = StopReport::default();

        for (label, program, pid_file) in recorded_processes(run_dir)? {
            let stopped = match read_pid_file(&pid_file)? {
                Some(pid) => terminate_pid(pid, timeout, &|| is_program(pid, &program)).map_err(
                    |source| SupervisorError::io("stop process", Some(pid_file.clone()), source),
                )?,
                None => false,
            };
            if stopped {
                report.terminated.push(label);
            } else {
                report.stale.push(label);
            }
            let _ = fs::remove_file(&pid_file);
        }

        let _ = fs::remove_file(auth::image_path(run_dir));
        cleanup_run_dir_sockets(run_dir)?;
        Ok(report)
    }

    /// Program a pidfile label stands for, or `None` if fend does not write it.
    fn expected_program(label: &str) -> Option<String> {
        if label == QEMU_LABEL {
            Some(qemu_binary_name())
        } else if label.starts_with(VIRTIOFSD_LABEL_PREFIX) {
            Some("virtiofsd".to_string())
        } else {
            None
        }
    }

    /// Label, expected program, and pidfile of each recorded process, QEMU first.
    fn recorded_processes(
        run_dir: &Path,
    ) -> Result<Vec<(String, String, PathBuf)>, SupervisorError> {
        let mut processes = run_dir_entries(run_dir)?
            .filter_map(|path| {
                let label = path
                    .file_name()?
                    .to_str()?
                    .strip_suffix(".pid")?
                    .to_string();
                let program = expected_program(&label)?;
                Some((label, program, path))
            })
            .collect::<Vec<_>>();
        processes.sort_by_key(|(label, ..)| (label != QEMU_LABEL, label.clone()));
        Ok(processes)
    }

    fn run_dir_entries(run_dir: &Path) -> Result<impl Iterator<Item = PathBuf>, SupervisorError> {
        let entries = fs::read_dir(run_dir).map_err(|source| {
            SupervisorError::io("read run directory", Some(run_dir.to_path_buf()), source)
        })?;
        Ok(entries.flatten().map(|entry| entry.path()))
    }

    fn read_pid_file(path: &Path) -> Result<Option<u32>, SupervisorError> {
        let contents = fs::read_to_string(path).map_err(|source| {
            SupervisorError::io("read pid file", Some(path.to_path_buf()), source)
        })?;
        // kill() treats zero and negative PIDs as process groups.
        Ok(contents
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|pid| (1..=i32::MAX as u32).contains(pid)))
    }

    /// Whether `/proc/<pid>/cmdline` shows `program` running, either directly or
    /// through the `systemd-run` or `unshare` wrapper. False for exited and
    /// zombie processes.
    fn pid_runs_program(pid: u32, program: &str) -> bool {
        fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|cmdline| cmdline_runs_program(&cmdline, program))
    }

    fn cmdline_runs_program(cmdline: &[u8], program: &str) -> bool {
        let mut names = cmdline
            .split(|byte| *byte == 0)
            .map(|arg| arg.rsplit(|byte| *byte == b'/').next().unwrap_or(arg));
        match names.next() {
            Some(b"unshare" | b"systemd-run") => names.any(|name| name == program.as_bytes()),
            Some(name) => name == program.as_bytes(),
            None => false,
        }
    }

    /// Stop `pid`, escalating to SIGKILL after `timeout`. Returns false without
    /// signaling anything when `pid` is not the target process.
    fn terminate_pid(
        pid: u32,
        timeout: Duration,
        is_target: &dyn Fn() -> bool,
    ) -> io::Result<bool> {
        if !is_target() || !send_signal(pid, libc::SIGTERM)? {
            return Ok(false);
        }
        if !wait_until_gone(is_target, timeout) && send_signal(pid, libc::SIGKILL)? {
            wait_until_gone(is_target, STOP_KILL_TIMEOUT);
        }
        Ok(true)
    }

    fn wait_until_gone(is_target: &dyn Fn() -> bool, timeout: Duration) -> bool {
        let start = Instant::now();
        while is_target() {
            if start.elapsed() >= timeout {
                return false;
            }
            thread::sleep(STOP_POLL_INTERVAL);
        }
        true
    }

    fn send_signal(pid: u32, signal: libc::c_int) -> io::Result<bool> {
        // SAFETY: kill() has no memory-safety requirements.
        let ret = unsafe { libc::kill(pid as i32, signal) };
        if ret == 0 {
            return Ok(true);
        }

        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ESRCH) => Ok(false),
            _ => Err(error),
        }
    }

    fn cleanup_run_dir_sockets(run_dir: &Path) -> Result<(), SupervisorError> {
        for path in run_dir_entries(run_dir)? {
            if path
                .extension()
                .is_some_and(|extension| extension == "sock")
            {
                let _ = fs::remove_file(path);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::super::tests::TestDir;
        use super::*;

        #[test]
        fn stop_run_dir_terminates_recorded_processes_and_removes_run_files() {
            let temp = TestDir::new("stop");
            let mut child = Command::new("sleep").arg("60").spawn().unwrap();
            // The new command line shows up in /proc slightly after spawn returns.
            let started = Instant::now();
            while !pid_runs_program(child.id(), "sleep") {
                assert!(started.elapsed() < Duration::from_secs(5));
                thread::sleep(Duration::from_millis(1));
            }
            fs::write(temp.path().join("qemu.pid"), format!("{}\n", child.id())).unwrap();
            fs::write(temp.path().join("workspace.sock"), b"").unwrap();
            fs::write(auth::image_path(temp.path()), b"token").unwrap();

            let report = stop_run_dir_with(temp.path(), Duration::from_secs(5), &|pid, program| {
                assert_eq!(program, qemu_binary_name());
                pid_runs_program(pid, "sleep")
            })
            .unwrap();

            assert_eq!(report.terminated, ["qemu"]);
            assert!(report.stale.is_empty());
            assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
            assert!(!child.wait().unwrap().success());
        }

        #[test]
        fn stop_run_dir_never_signals_a_reused_pid() {
            let temp = TestDir::new("reused-pid");
            let mut child = Command::new("sleep").arg("60").spawn().unwrap();
            let pid = format!("{}\n", child.id());
            fs::write(temp.path().join("qemu.pid"), &pid).unwrap();
            fs::write(temp.path().join("virtiofsd-cache.pid"), "0\n").unwrap();
            fs::write(temp.path().join("unrelated.pid"), &pid).unwrap();

            let report = stop_run_dir(temp.path(), Duration::ZERO).unwrap();

            assert!(report.terminated.is_empty());
            assert_eq!(report.stale, ["qemu", "virtiofsd-cache"]);
            assert!(!temp.path().join("qemu.pid").exists());
            assert!(temp.path().join("unrelated.pid").exists());
            assert!(child.try_wait().unwrap().is_none());

            child.kill().unwrap();
            child.wait().unwrap();
        }

        #[test]
        fn cmdline_match_requires_the_program_itself() {
            for (cmdline, program, expected) in [
                (
                    "/usr/bin/qemu-system-x86_64\0-smp\0",
                    "qemu-system-x86_64",
                    true,
                ),
                ("vim\0qemu-system-x86_64\0", "qemu-system-x86_64", false),
                ("unshare\0-r\0--\0/usr/lib/virtiofsd\0", "virtiofsd", true),
                ("/usr/lib/virtiofsd\0--socket-path=/x\0", "virtiofsd", true),
                (
                    "systemd-run\0--user\0--\0unshare\0-r\0--\0/usr/lib/virtiofsd\0",
                    "virtiofsd",
                    true,
                ),
                ("", "virtiofsd", false),
            ] {
                assert_eq!(
                    cmdline_runs_program(cmdline.as_bytes(), program),
                    expected,
                    "{cmdline:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashSet;
    use std::os::unix::net::UnixListener;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::linux_qemu::{build_launch_plan, HostTools};
    use super::super::tests::{extra_share, sample_request};
    use super::*;
    use crate::tools::ResolvedVirtiofsd;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn launch_plan_spawns_virtiofsd_then_qemu_and_drop_cleans_up() {
        let temp = TestDir::new("happy");
        let plan = sample_plan(temp.path());
        let spawner = FakeSpawner::new().with_socket_creation(true);
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        {
            let mut vm = supervisor.launch_plan(&plan).unwrap();

            assert!(vm.is_running());
            assert_eq!(vm.transport(), GuestTransport::LinuxVsock { cid: 42 });
            assert_eq!(auth::read_image(&plan.auth_image).unwrap(), vm.auth_token());
            assert_eq!(mode(&plan.auth_image), 0o600);
            assert_eq!(mode(&plan.run_dir), 0o700);
            assert!(!format!("{vm:?}").contains(vm.auth_token()));
            assert!(!state
                .borrow()
                .calls
                .iter()
                .flat_map(|call| &call.args)
                .any(|arg| arg.contains(vm.auth_token())));
            assert!(path_is_socket(&plan.shares[0].socket));
            assert!(plan.run_dir.join("virtiofsd-workspace.pid").exists());
            assert!(plan.run_dir.join("virtiofsd-cache.pid").exists());
            assert!(plan.run_dir.join("virtiofsd-tools.pid").exists());
            assert!(plan.run_dir.join("qemu.pid").exists());
            assert!(plan.shares[1].share.source.is_dir());
            assert!(plan.shares[2].share.source.is_dir());
            assert!(plan.log_dir.is_dir());
        }

        let state = state.borrow();
        assert_eq!(
            state
                .calls
                .iter()
                .map(|call| call.label.as_str())
                .collect::<Vec<_>>(),
            [
                "virtiofsd-workspace",
                "virtiofsd-cache",
                "virtiofsd-tools",
                "qemu"
            ]
        );
        assert!(matches!(state.calls[0].io, ProcessIo::Log(_)));
        assert!(matches!(state.calls[3].io, ProcessIo::Inherit));
        // The changes to the root filesystem stay in the run directory.
        assert_eq!(state.calls[3].env, [("TMPDIR", plan.run_dir.clone())]);
        assert!(state.children.iter().all(|child| child.borrow().killed));
        assert!(state.children.iter().all(|child| child.borrow().waited));
        assert!(!plan.shares[0].socket.exists());
        assert!(!plan.auth_image.exists());
        assert!(!plan.run_dir.join("qemu.pid").exists());
    }

    #[test]
    fn processes_get_scopes_where_systemd_can_create_them() {
        let temp = TestDir::new("scope");
        let plan = sample_plan(temp.path());
        let spawner = FakeSpawner::new().with_socket_creation(true);
        let state = spawner.state.clone();
        let options = SupervisorOptions {
            systemd_run: Some("/usr/bin/systemd-run".into()),
            ..fast_options()
        };
        let _vm = Supervisor::with_spawner(spawner, options)
            .launch_plan(&plan)
            .unwrap();

        let state = state.borrow();
        assert_eq!(state.calls.len(), 4);
        let scope = ["--user", "--scope", "--quiet", "--collect", "--"];
        for call in &state.calls {
            assert_eq!(call.program, Path::new("/usr/bin/systemd-run"));
            assert_eq!(call.args[..5], scope);
        }
        assert_eq!(state.calls[0].args[5], "virtiofsd");
        let qemu = &state.calls[3];
        assert_eq!(qemu.args[5], "/usr/bin/qemu-system-x86_64");
        assert_eq!(qemu.args[6..], plan.qemu_args);
        assert_eq!(qemu.label, "qemu");
        assert_eq!(qemu.env, [("TMPDIR", plan.run_dir.clone())]);
    }

    #[test]
    fn missing_extra_shares_are_refused_instead_of_created() {
        let temp = TestDir::new("extra-share");
        let missing = temp.path().join("docs");
        let mut request = sample_request(temp.path());
        fs::create_dir_all(&request.project).unwrap();
        request.extra_shares = vec![extra_share("docs", missing.to_str().unwrap())];
        let plan = build_launch_plan(&request, sample_tools()).unwrap();
        let spawner = FakeSpawner::new().with_socket_creation(true);
        let state = spawner.state.clone();

        let error = Supervisor::with_spawner(spawner, fast_options())
            .launch_plan(&plan)
            .unwrap_err();

        assert!(matches!(error, SupervisorError::ShareSourceMissing { .. }));
        assert!(state.borrow().calls.is_empty());
        assert!(!missing.exists());
    }

    #[test]
    fn launch_plan_leaves_a_busy_run_dir_untouched() {
        let temp = TestDir::new("busy");
        let plan = sample_plan(temp.path());
        fs::create_dir_all(&plan.run_dir).unwrap();
        fs::write(&plan.shares[2].socket, b"in use").unwrap();
        fs::write(&plan.auth_image, b"other vm").unwrap();
        let spawner = FakeSpawner::new().with_socket_creation(true);
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        let error = supervisor.launch_plan(&plan).unwrap_err();

        assert!(matches!(error, SupervisorError::SocketAlreadyExists(_)));
        assert!(state.borrow().calls.is_empty());
        assert_eq!(fs::read(&plan.auth_image).unwrap(), b"other vm");
        assert!(plan.shares[2].socket.exists());
    }

    #[test]
    fn launch_plan_rejects_missing_workspace_before_spawning() {
        let temp = TestDir::new("missing-workspace");
        let plan = sample_plan(temp.path());
        let workspace = &plan.shares[0].share.source;
        fs::remove_dir_all(workspace).unwrap();
        let spawner = FakeSpawner::new().with_socket_creation(true);
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        let error = supervisor.launch_plan(&plan).unwrap_err();

        assert!(matches!(
            error,
            SupervisorError::ShareSourceMissing {
                ref label,
                ref path
            } if label == "workspace" && path == workspace
        ));
        assert!(state.borrow().calls.is_empty());
    }

    #[test]
    fn launch_plan_rejects_workspace_file_before_spawning() {
        let temp = TestDir::new("workspace-file");
        let plan = sample_plan(temp.path());
        let workspace = &plan.shares[0].share.source;
        fs::remove_dir_all(workspace).unwrap();
        fs::write(workspace, b"not a directory").unwrap();
        let spawner = FakeSpawner::new().with_socket_creation(true);
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        let error = supervisor.launch_plan(&plan).unwrap_err();

        assert!(matches!(
            error,
            SupervisorError::ShareSourceNotDirectory {
                ref label,
                ref path
            } if label == "workspace" && path == workspace
        ));
        assert!(state.borrow().calls.is_empty());
    }

    #[test]
    fn launch_plan_cleans_up_started_children_when_socket_times_out() {
        let temp = TestDir::new("timeout");
        let plan = sample_plan(temp.path());
        let spawner = FakeSpawner::new();
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        let error = supervisor.launch_plan(&plan).unwrap_err();

        assert!(matches!(error, SupervisorError::SocketTimeout { .. }));
        let state = state.borrow();
        assert_eq!(state.calls.len(), 1);
        assert_eq!(state.calls[0].label, "virtiofsd-workspace");
        assert!(state.children[0].borrow().killed);
        assert!(state.children[0].borrow().waited);
    }

    #[test]
    fn launch_plan_cleans_up_virtiofsd_when_qemu_spawn_fails() {
        let temp = TestDir::new("qemu-fail");
        let plan = sample_plan(temp.path());
        let spawner = FakeSpawner::new()
            .with_socket_creation(true)
            .with_failed_program(&plan.qemu_program);
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        let error = supervisor.launch_plan(&plan).unwrap_err();

        assert!(matches!(
            error,
            SupervisorError::Io {
                action: "spawn qemu",
                ..
            }
        ));
        let state = state.borrow();
        assert_eq!(state.calls.len(), 4);
        assert!(state.children.iter().all(|child| child.borrow().killed));
        assert!(state.children.iter().all(|child| child.borrow().waited));
        assert!(!plan.shares[0].socket.exists());
        assert!(!plan.auth_image.exists());
    }

    #[test]
    fn launch_plan_reports_child_exit_before_socket_ready() {
        let temp = TestDir::new("child-exit");
        let plan = sample_plan(temp.path());
        let spawner = FakeSpawner::new().with_exited_label("virtiofsd-workspace");
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        let error = supervisor.launch_plan(&plan).unwrap_err();

        assert!(matches!(
            error,
            SupervisorError::ProcessExited {
                ref label,
                status: ProcessExit { code: Some(1) },
                ..
            } if label == "virtiofsd-workspace"
        ));
    }

    #[test]
    fn launch_plan_fails_and_cleans_up_when_qemu_exits_immediately() {
        let temp = TestDir::new("qemu-exit");
        let plan = sample_plan(temp.path());
        let log = plan.log_dir.join("qemu.log");
        let spawner = FakeSpawner::new()
            .with_socket_creation(true)
            .with_exited_label("qemu");
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(
            spawner,
            SupervisorOptions {
                qemu_io: ProcessIo::Log(log.clone()),
                ..fast_options()
            },
        );

        let error = supervisor.launch_plan(&plan).unwrap_err();

        assert!(matches!(
            error,
            SupervisorError::ProcessExited {
                ref label,
                log_path: Some(ref path),
                ..
            } if label == "qemu" && path == &log
        ));
        let state = state.borrow();
        assert_eq!(state.children.len(), 4);
        assert!(state.children[..3]
            .iter()
            .all(|child| child.borrow().killed));
        assert!(!plan.run_dir.join("qemu.pid").exists());
        assert!(!plan.auth_image.exists());
    }

    #[test]
    fn wait_for_qemu_leaves_sidecars_for_drop_cleanup() {
        let temp = TestDir::new("wait");
        let plan = sample_plan(temp.path());
        let spawner = FakeSpawner::new().with_socket_creation(true);
        let state = spawner.state.clone();
        let mut supervisor = Supervisor::with_spawner(spawner, fast_options());

        let mut vm = supervisor.launch_plan(&plan).unwrap();
        state.borrow().children[3].borrow_mut().exited = true;
        assert!(!vm.is_running());
        let status = vm.wait_for_qemu().unwrap();

        assert_eq!(status, ProcessExit { code: Some(1) });
        drop(vm);

        let state = state.borrow();
        let qemu = state
            .children
            .iter()
            .find(|child| child.borrow().label == "qemu")
            .unwrap();
        assert!(!qemu.borrow().killed);
        assert!(qemu.borrow().waited);
        let mut sidecars = state
            .children
            .iter()
            .filter(|child| child.borrow().label.starts_with("virtiofsd-"));
        assert!(sidecars.all(|child| child.borrow().killed));
    }

    fn spawn_logged(log: &Path, script: &str) -> StdChild {
        StdProcessSpawner
            .spawn(&ProcessSpec {
                label: "test".to_string(),
                program: "sh".into(),
                args: vec!["-c".to_string(), script.to_string()],
                env: vec![("FEND_TEST_DIR", "/some/dir".into())],
                io: ProcessIo::Log(log.to_path_buf()),
            })
            .unwrap()
    }

    #[test]
    fn log_is_complete_once_the_process_has_exited() {
        let temp = TestDir::new("log");
        let log = temp.path().join("test.log");
        fs::write(&log, "previous run").unwrap();

        let mut child = spawn_logged(&log, "echo out; echo err >&2; exit 3");
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            thread::sleep(Duration::from_millis(1));
        };

        assert_eq!(status, ProcessExit { code: Some(3) });
        assert_eq!(fs::read_to_string(&log).unwrap(), "out\nerr\n");
    }

    #[test]
    fn processes_get_the_requested_environment() {
        let temp = TestDir::new("env");
        let log = temp.path().join("test.log");
        spawn_logged(&log, "echo $FEND_TEST_DIR").wait().unwrap();
        assert_eq!(fs::read_to_string(&log).unwrap(), "/some/dir\n");
    }

    #[test]
    fn runaway_output_neither_exceeds_the_limit_nor_blocks_the_process() {
        let temp = TestDir::new("log-limit");
        let log = temp.path().join("test.log");

        let mut child = spawn_logged(&log, "head -c 12000000 /dev/zero; echo end >&2");

        assert_eq!(child.wait().unwrap(), ProcessExit { code: Some(0) });
        let contents = fs::read(&log).unwrap();
        assert_eq!(contents.len(), capped_log::MAX_LOG_SIZE);
        assert!(contents.ends_with(b"further output is dropped]\n"));
    }

    #[test]
    fn inherited_log_pipe_does_not_block_waiting() {
        let temp = TestDir::new("log-inherited");
        let log = temp.path().join("test.log");
        let started = Instant::now();

        let mut child = spawn_logged(&log, "sleep 20 & echo started");
        child.wait().unwrap();

        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(fs::read_to_string(&log).unwrap(), "started\n");
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn sample_plan(root: &Path) -> LaunchPlan {
        let request = sample_request(root);
        fs::create_dir_all(&request.project).unwrap();
        build_launch_plan(&request, sample_tools()).unwrap()
    }

    fn sample_tools() -> HostTools {
        HostTools {
            qemu: "/usr/bin/qemu-system-x86_64".into(),
            virtiofsd: ResolvedVirtiofsd::direct("virtiofsd"),
        }
    }

    fn fast_options() -> SupervisorOptions {
        SupervisorOptions {
            socket_timeout: Duration::ZERO,
            poll_interval: Duration::ZERO,
            qemu_settle_time: Duration::ZERO,
            qemu_io: ProcessIo::Inherit,
            systemd_run: None,
        }
    }

    pub(super) struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        pub(super) fn new(name: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
            // Not temp_dir(): socket paths have to stay short.
            let path = PathBuf::from("/tmp").join(format!(
                "fend-core-supervisor-{name}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        pub(super) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct FakeSpawner {
        state: Rc<RefCell<FakeState>>,
    }

    impl FakeSpawner {
        fn new() -> Self {
            Self {
                state: Rc::new(RefCell::new(FakeState::default())),
            }
        }

        fn with_socket_creation(self, create_sockets: bool) -> Self {
            self.state.borrow_mut().create_sockets = create_sockets;
            self
        }

        fn with_failed_program(self, program: &Path) -> Self {
            self.state.borrow_mut().failed_program = Some(program.to_path_buf());
            self
        }

        fn with_exited_label(self, label: &str) -> Self {
            self.state
                .borrow_mut()
                .exited_labels
                .insert(label.to_string());
            self
        }
    }

    #[derive(Default)]
    struct FakeState {
        calls: Vec<ProcessSpec>,
        children: Vec<Rc<RefCell<FakeChildState>>>,
        next_id: u32,
        create_sockets: bool,
        failed_program: Option<PathBuf>,
        exited_labels: HashSet<String>,
    }

    impl ProcessSpawner for FakeSpawner {
        type Child = FakeChild;

        fn spawn(&mut self, spec: &ProcessSpec) -> io::Result<Self::Child> {
            let mut state = self.state.borrow_mut();
            state.calls.push(spec.clone());
            if state.failed_program.as_ref() == Some(&spec.program) {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "missing fake program",
                ));
            }

            if state.create_sockets && spec.label.starts_with("virtiofsd-") {
                let socket = spec
                    .args
                    .iter()
                    .find_map(|arg| arg.strip_prefix("--socket-path="))
                    .expect("virtiofsd socket path");
                // The socket file outlives the listener.
                UnixListener::bind(socket).unwrap();
            }

            state.next_id += 1;
            let child = Rc::new(RefCell::new(FakeChildState {
                id: state.next_id,
                label: spec.label.clone(),
                exited: state.exited_labels.contains(&spec.label),
                killed: false,
                waited: false,
            }));
            state.children.push(child.clone());
            Ok(FakeChild { state: child })
        }
    }

    struct FakeChild {
        state: Rc<RefCell<FakeChildState>>,
    }

    struct FakeChildState {
        id: u32,
        label: String,
        exited: bool,
        killed: bool,
        waited: bool,
    }

    impl ManagedChild for FakeChild {
        fn id(&self) -> u32 {
            self.state.borrow().id
        }

        fn try_wait(&mut self) -> io::Result<Option<ProcessExit>> {
            if self.state.borrow().exited {
                Ok(Some(ProcessExit { code: Some(1) }))
            } else {
                Ok(None)
            }
        }

        fn kill(&mut self) -> io::Result<()> {
            let mut state = self.state.borrow_mut();
            state.killed = true;
            state.exited = true;
            Ok(())
        }

        fn wait(&mut self) -> io::Result<ProcessExit> {
            let mut state = self.state.borrow_mut();
            state.waited = true;
            state.exited = true;
            Ok(ProcessExit { code: Some(1) })
        }
    }
}
