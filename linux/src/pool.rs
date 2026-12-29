//! Per-host VM pool: one warm VM per canonical project path and VM network
//! mode, with active CLI sessions tracked so idle VMs can be reaped.
//!
//! VMs with different network modes never stand in for each other, so a
//! command that asked for an isolated VM cannot land in a connected one.
//!
//! Concurrency model: a single mutex guards the entries. Booting happens
//! outside the lock so different projects don't serialize on the slow QEMU
//! spawn; an entry without a process reserves the slot meanwhile, and requests
//! for the same VM wait on a condition variable until it is up.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::ipc::{self, VmConfig, VmStatus};
use crate::qemu::{self, LaunchConfig, LaunchPlan, NetworkMode, PlanError, RuntimeArtifacts};
use crate::supervisor::{
    ManagedChild, ProcessIo, RunningVm, Supervisor, SupervisorError, SupervisorOptions,
};
use crate::tools::resolve_virtiofsd;

/// CIDs are global to the host, so every user's daemon starts in a block of its
/// own. The blocks lie above the CIDs used for disposable VMs.
const CID_POOL_START: u32 = 100_000;
const CID_BLOCK_SIZE: u32 = 1 << 16;
const CID_BLOCKS: u32 = (u32::MAX / 2 - CID_POOL_START) / CID_BLOCK_SIZE;
const CID_MAX: u32 = u32::MAX - 1;
pub const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(30 * 60);

/// A launched QEMU/virtiofsd stack. Dropping it stops every process.
pub trait VmProcess: Send {
    fn auth_token(&self) -> &str;
    fn is_running(&mut self) -> bool;
}

impl<C: ManagedChild + Send> VmProcess for RunningVm<C> {
    fn auth_token(&self) -> &str {
        RunningVm::auth_token(self)
    }

    fn is_running(&mut self) -> bool {
        RunningVm::is_running(self)
    }
}

pub trait VmLauncher: Send + Sync + 'static {
    fn launch(&self, plan: &LaunchPlan) -> Result<Box<dyn VmProcess>, PoolError>;
}

pub struct StdLauncher;

impl VmLauncher for StdLauncher {
    fn launch(&self, plan: &LaunchPlan) -> Result<Box<dyn VmProcess>, PoolError> {
        let mut supervisor = Supervisor::new(SupervisorOptions {
            qemu_io: ProcessIo::Log(plan.log_dir.join("qemu.log")),
            ..SupervisorOptions::default()
        });
        let vm = supervisor
            .launch_plan(plan)
            .map_err(PoolError::Supervisor)?;
        Ok(Box::new(vm))
    }
}

#[derive(Debug)]
pub enum PoolError {
    Supervisor(SupervisorError),
    Plan(PlanError),
    Canonicalize {
        path: PathBuf,
        source: io::Error,
    },
    CidExhausted,
    /// The VM was stopped, or failed to start, before this request got it.
    Unavailable {
        project: PathBuf,
    },
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Supervisor(error) => write!(f, "{error}"),
            Self::Plan(error) => write!(f, "{error}"),
            Self::Canonicalize { path, source } => {
                write!(f, "canonicalize {}: {source}", path.display())
            }
            Self::CidExhausted => write!(f, "exhausted vsock CID allocation space"),
            Self::Unavailable { project } => write!(
                f,
                "VM for {} was stopped or failed while starting",
                project.display()
            ),
        }
    }
}

impl std::error::Error for PoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Supervisor(error) => Some(error),
            Self::Plan(error) => Some(error),
            Self::Canonicalize { source, .. } => Some(source),
            Self::CidExhausted | Self::Unavailable { .. } => None,
        }
    }
}

struct VmEntry {
    project: PathBuf,
    network: NetworkMode,
    cid: u32,
    run_dir: PathBuf,
    active_sessions: usize,
    last_used: Instant,
    /// `None` while the VM is booting.
    process: Option<Box<dyn VmProcess>>,
    /// Set when a stop arrives mid-boot; the booting thread then discards the
    /// VM instead of handing it out.
    cancelled: bool,
}

impl VmEntry {
    fn has_exited(&mut self) -> bool {
        self.process
            .as_mut()
            .is_some_and(|process| !process.is_running())
    }

    fn status(&mut self) -> VmStatus {
        let state = if self.process.is_none() {
            "booting"
        } else if self.has_exited() {
            "exited"
        } else {
            "running"
        };
        let idle_secs = if self.active_sessions == 0 {
            self.last_used.elapsed().as_secs()
        } else {
            0
        };
        VmStatus {
            project: self.project.clone(),
            cid: self.cid,
            state: state.to_string(),
            active_sessions: self.active_sessions,
            idle_secs,
            run_dir: self.run_dir.clone(),
        }
    }

    /// Stop the VM and delete its run dir.
    fn shut_down(mut self) {
        self.process = None;
        let _ = fs::remove_dir_all(&self.run_dir);
    }

    /// Clean up after a VM whose QEMU exited by itself. Its run dir stays for
    /// diagnosis until the next daemon start sweeps it.
    fn discard_exited(self) {
        eprintln!(
            "fend-daemon: vm {} for {} exited unexpectedly; logs in {}",
            self.cid,
            self.project.display(),
            self.run_dir.join("logs").display()
        );
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EnsureOutcome {
    pub cid: u32,
    pub run_dir: PathBuf,
    pub booted: bool,
    /// Secret that authenticates connections to this VM's guest agent.
    pub auth_token: String,
}

// Leaves out the auth token so it cannot end up in logs.
impl fmt::Debug for EnsureOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnsureOutcome")
            .field("cid", &self.cid)
            .field("run_dir", &self.run_dir)
            .field("booted", &self.booted)
            .finish_non_exhaustive()
    }
}

pub struct VmPool {
    entries: Mutex<Vec<VmEntry>>,
    /// Signalled whenever a boot finishes, fails, or is cancelled.
    boot_finished: Condvar,
    next_cid: AtomicU32,
    state_dir: PathBuf,
    idle_ttl: Duration,
    launcher: Box<dyn VmLauncher>,
}

impl VmPool {
    pub fn new(state_dir: PathBuf) -> Self {
        Self::with_launcher(state_dir, Box::new(StdLauncher))
    }

    pub fn with_launcher(state_dir: PathBuf, launcher: Box<dyn VmLauncher>) -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            boot_finished: Condvar::new(),
            next_cid: AtomicU32::new(cid_base(current_uid())),
            state_dir,
            idle_ttl: DEFAULT_IDLE_TTL,
            launcher,
        }
    }

    pub fn set_idle_ttl(&mut self, ttl: Duration) {
        self.idle_ttl = ttl;
    }

    /// Hand out the project's warm VM, booting one if there is none or if the
    /// previous one has exited. Counts as a session until [`Self::release`].
    pub fn ensure(&self, config: VmConfig) -> Result<EnsureOutcome, PoolError> {
        let project =
            fs::canonicalize(&config.project).map_err(|source| PoolError::Canonicalize {
                path: config.project.clone(),
                source,
            })?;

        let mut entries = self.lock();
        let mut awaited_cid = None;
        let mut exited = None;
        while let Some(index) = entries
            .iter()
            .position(|entry| entry.project == project && entry.network == config.network)
        {
            let entry = &mut entries[index];
            if awaited_cid.is_some_and(|cid| cid != entry.cid) {
                break;
            }
            if entry.has_exited() {
                exited = Some(entries.swap_remove(index));
                break;
            }
            if let Some(process) = &entry.process {
                let auth_token = process.auth_token().to_string();
                entry.active_sessions += 1;
                entry.last_used = Instant::now();
                return Ok(EnsureOutcome {
                    cid: entry.cid,
                    run_dir: entry.run_dir.clone(),
                    booted: false,
                    auth_token,
                });
            }
            awaited_cid = Some(entry.cid);
            entries = self.wait(entries);
        }
        if awaited_cid.is_some() && exited.is_none() {
            return Err(PoolError::Unavailable { project });
        }

        // Reserve the slot before unlocking so that concurrent requests for
        // the same VM wait for this boot instead of starting another.
        let cid = self.allocate_cid()?;
        let run_dir = self
            .state_dir
            .join("vms")
            .join(format!("{}-{cid}", ipc::project_key(&project)));
        entries.push(VmEntry {
            project: project.clone(),
            network: config.network,
            cid,
            run_dir: run_dir.clone(),
            active_sessions: 1,
            last_used: Instant::now(),
            process: None,
            cancelled: false,
        });
        drop(entries);

        if let Some(entry) = exited {
            entry.discard_exited();
        }
        let booted = self.boot(&project, &config, cid, &run_dir);
        self.finish_boot(cid, booted)
    }

    /// Record the result of booting `cid` and wake everyone waiting for it.
    fn finish_boot(
        &self,
        cid: u32,
        booted: Result<Box<dyn VmProcess>, PoolError>,
    ) -> Result<EnsureOutcome, PoolError> {
        let mut entries = self.lock();
        // Only this thread removes an entry that is still booting.
        let index = entries
            .iter()
            .position(|entry| entry.cid == cid)
            .expect("booting entry stays in the pool");

        let result = match booted {
            Ok(process) if entries[index].cancelled => {
                // Stop the VM before removing its entry, so that a `stop`
                // waiting for the entry to go away really means it is down.
                drop(entries);
                drop(process);
                entries = self.lock();
                let entry = remove_cid(&mut entries, cid);
                let project = entry.project.clone();
                entry.shut_down();
                Err(PoolError::Unavailable { project })
            }
            Ok(process) => {
                let entry = &mut entries[index];
                let outcome = EnsureOutcome {
                    cid,
                    run_dir: entry.run_dir.clone(),
                    booted: true,
                    auth_token: process.auth_token().to_string(),
                };
                entry.last_used = Instant::now();
                entry.process = Some(process);
                Ok(outcome)
            }
            // The run dir stays: launch errors point at the logs inside it.
            Err(error) => {
                entries.swap_remove(index);
                Err(error)
            }
        };
        drop(entries);
        self.boot_finished.notify_all();
        result
    }

    /// End a session on the VM `cid` of `project`. Does nothing if that VM is
    /// gone, even when a newer VM of the project has taken its place.
    pub fn release(&self, project: &Path, cid: u32) {
        let project = canonical_or_given(project);
        let mut entries = self.lock();
        if let Some(entry) = entries
            .iter_mut()
            .find(|entry| entry.cid == cid && entry.project == project)
        {
            entry.active_sessions = entry.active_sessions.saturating_sub(1);
            entry.last_used = Instant::now();
        }
    }

    /// Stop all VMs of a project (or every VM when `project` is `None`) and
    /// return how many there were. They are down when this returns, including
    /// those that were still booting.
    pub fn stop(&self, project: Option<&Path>) -> usize {
        let project = project.map(canonical_or_given);
        let selected = |entry: &VmEntry| {
            project
                .as_ref()
                .is_none_or(|project| entry.project == *project)
        };

        let mut entries = self.lock();
        let mut booting = Vec::new();
        for entry in entries
            .iter_mut()
            .filter(|entry| entry.process.is_none() && selected(entry))
        {
            entry.cancelled = true;
            booting.push(entry.cid);
        }
        let stopped = remove_where(&mut entries, |entry| {
            entry.process.is_some() && selected(entry)
        });
        drop(entries);

        let count = stopped.len() + booting.len();
        // Outside the lock: killing QEMU must not block other requests.
        stopped.into_iter().for_each(VmEntry::shut_down);

        let mut entries = self.lock();
        while entries.iter().any(|entry| booting.contains(&entry.cid)) {
            entries = self.wait(entries);
        }
        count
    }

    /// Stop VMs that have been without a session for longer than the idle TTL
    /// and clean up after VMs that exited. Returns how many were removed.
    pub fn reap(&self) -> usize {
        let mut entries = self.lock();
        let exited = remove_where(&mut entries, VmEntry::has_exited);
        let idle = remove_where(&mut entries, |entry| {
            entry.process.is_some()
                && entry.active_sessions == 0
                && entry.last_used.elapsed() > self.idle_ttl
        });
        drop(entries);

        let count = exited.len() + idle.len();
        exited.into_iter().for_each(VmEntry::discard_exited);
        idle.into_iter().for_each(VmEntry::shut_down);
        count
    }

    pub fn status(&self) -> Vec<VmStatus> {
        let mut vms: Vec<VmStatus> = self.lock().iter_mut().map(VmEntry::status).collect();
        vms.sort_by(|a, b| (&a.project, a.cid).cmp(&(&b.project, b.cid)));
        vms
    }

    fn allocate_cid(&self) -> Result<u32, PoolError> {
        let cid = self.next_cid.fetch_add(1, Ordering::SeqCst);
        if cid >= CID_MAX {
            return Err(PoolError::CidExhausted);
        }
        Ok(cid)
    }

    fn boot(
        &self,
        project: &Path,
        config: &VmConfig,
        cid: u32,
        run_dir: &Path,
    ) -> Result<Box<dyn VmProcess>, PoolError> {
        let mut launch_config = LaunchConfig::new(
            RuntimeArtifacts::from_runtime_dir(&config.runtime_dir),
            project,
            &config.cache_dir,
            &config.tools_dir,
            run_dir,
            config.epoch,
        );
        if let Some(virtiofsd) = resolve_virtiofsd() {
            launch_config.virtiofsd = virtiofsd;
        }
        launch_config.guest_cid = cid;
        launch_config.cpus = config.cpus;
        launch_config.memory_mib = config.memory_mib;
        launch_config.network = config.network;
        launch_config.guest_workspace = config.guest_workspace.clone();

        let plan = qemu::build_launch_plan(&launch_config).map_err(PoolError::Plan)?;
        self.launcher.launch(&plan)
    }

    fn lock(&self) -> MutexGuard<'_, Vec<VmEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wait<'a>(&self, entries: MutexGuard<'a, Vec<VmEntry>>) -> MutexGuard<'a, Vec<VmEntry>> {
        self.boot_finished
            .wait(entries)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// First CID for the VMs of user `uid`. Users only share a block when their
/// UIDs are a multiple of [`CID_BLOCKS`] apart; QEMU then refuses to start on a
/// CID that is in use, and the next attempt gets a new one.
fn cid_base(uid: u32) -> u32 {
    CID_POOL_START + (uid % CID_BLOCKS) * CID_BLOCK_SIZE
}

fn current_uid() -> u32 {
    // SAFETY: geteuid() cannot fail and touches no memory.
    unsafe { libc::geteuid() }
}

/// Projects may be deleted while their VM is up; it was registered under the
/// canonical path, which is what clients send.
fn canonical_or_given(project: &Path) -> PathBuf {
    fs::canonicalize(project).unwrap_or_else(|_| project.to_path_buf())
}

fn remove_cid(entries: &mut Vec<VmEntry>, cid: u32) -> VmEntry {
    let index = entries
        .iter()
        .position(|entry| entry.cid == cid)
        .expect("booting entry stays in the pool");
    entries.swap_remove(index)
}

fn remove_where(
    entries: &mut Vec<VmEntry>,
    mut condition: impl FnMut(&mut VmEntry) -> bool,
) -> Vec<VmEntry> {
    let mut removed = Vec::new();
    let mut index = 0;
    while index < entries.len() {
        if condition(&mut entries[index]) {
            removed.push(entries.swap_remove(index));
        } else {
            index += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::{Arc, Barrier};
    use std::thread;

    /// Launches fake VMs whose state the test can observe and change.
    #[derive(Clone, Default)]
    struct FakeLauncher {
        launches: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
        /// Makes every VM launched so far look like its QEMU exited.
        crashed: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
        fail: bool,
        /// Met once when a boot starts and once before it finishes.
        boot_gate: Option<Arc<Barrier>>,
    }

    impl FakeLauncher {
        fn launches(&self) -> usize {
            self.launches.load(Ordering::SeqCst)
        }

        fn drops(&self) -> usize {
            self.drops.load(Ordering::SeqCst)
        }

        fn crash_all(&self) {
            for crashed in self.crashed.lock().unwrap().iter() {
                crashed.store(true, Ordering::SeqCst);
            }
        }
    }

    impl VmLauncher for FakeLauncher {
        fn launch(&self, plan: &LaunchPlan) -> Result<Box<dyn VmProcess>, PoolError> {
            let launch = self.launches.fetch_add(1, Ordering::SeqCst) + 1;
            fs::create_dir_all(&plan.log_dir).unwrap();
            if let Some(gate) = &self.boot_gate {
                gate.wait();
                gate.wait();
            }
            if self.fail {
                return Err(PoolError::Plan(PlanError::EmptyGuestWorkspace));
            }
            let crashed = Arc::new(AtomicBool::new(false));
            self.crashed.lock().unwrap().push(crashed.clone());
            Ok(Box::new(FakeVm {
                auth_token: format!("token-{launch}"),
                crashed,
                drops: self.drops.clone(),
            }))
        }
    }

    struct FakeVm {
        auth_token: String,
        crashed: Arc<AtomicBool>,
        drops: Arc<AtomicUsize>,
    }

    impl VmProcess for FakeVm {
        fn auth_token(&self) -> &str {
            &self.auth_token
        }

        fn is_running(&mut self) -> bool {
            !self.crashed.load(Ordering::SeqCst)
        }
    }

    impl Drop for FakeVm {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct Fixture {
        root: PathBuf,
        pool: VmPool,
        launcher: FakeLauncher,
    }

    impl Fixture {
        fn new() -> Self {
            Self::with_launcher(FakeLauncher::default())
        }

        fn with_launcher(launcher: FakeLauncher) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let root = PathBuf::from(format!(
                "/tmp/fend-pool-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            Self {
                pool: VmPool::with_launcher(root.join("state"), Box::new(launcher.clone())),
                root: fs::canonicalize(root).unwrap(),
                launcher,
            }
        }

        fn config(&self, project: &str) -> VmConfig {
            let project = self.root.join(project);
            fs::create_dir_all(&project).unwrap();
            VmConfig {
                project,
                runtime_dir: PathBuf::from("/nonexistent/runtime"),
                cache_dir: PathBuf::from("/nonexistent/cache"),
                tools_dir: PathBuf::from("/nonexistent/tools"),
                guest_workspace: "/workspace".into(),
                cpus: 2,
                memory_mib: 2048,
                network: NetworkMode::Off,
                epoch: 1,
            }
        }

        fn ensure(&self, project: &str) -> EnsureOutcome {
            self.pool.ensure(self.config(project)).unwrap()
        }

        fn release(&self, project: &str, cid: u32) {
            self.pool.release(&self.root.join(project), cid);
        }

        fn stop(&self, project: &str) -> usize {
            self.pool.stop(Some(&self.root.join(project)))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn ensure_boots_a_new_vm_then_reuses_it() {
        let fixture = Fixture::new();

        let first = fixture.ensure("a");
        let second = fixture.ensure("a");

        assert!(first.booted);
        assert!(!second.booted);
        assert_eq!(second.cid, first.cid);
        assert_eq!(first.auth_token, "token-1");
        assert_eq!(second.auth_token, "token-1");
        assert!(!format!("{first:?}").contains("token-1"));
        assert_eq!(fixture.launcher.launches(), 1);
        let status = fixture.pool.status();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].active_sessions, 2);
        assert_eq!(status[0].state, "running");
    }

    #[test]
    fn projects_get_separate_vms() {
        let fixture = Fixture::new();

        let a = fixture.ensure("a");
        let b = fixture.ensure("b");

        assert_eq!(a.cid, cid_base(current_uid()));
        assert_eq!(b.cid, a.cid + 1);
        assert_ne!(a.auth_token, b.auth_token);
        assert_ne!(a.run_dir, b.run_dir);
    }

    #[test]
    fn users_start_in_separate_cid_blocks() {
        for (a, b) in [(0, 1000), (1000, 1001), (1000, 65534)] {
            assert!(
                cid_base(a).abs_diff(cid_base(b)) >= CID_BLOCK_SIZE,
                "{a} and {b}"
            );
        }
        for uid in [0, 1000, CID_BLOCKS - 1, CID_BLOCKS, u32::MAX] {
            assert!((1000..u32::MAX / 2).contains(&cid_base(uid)), "{uid}");
        }
    }

    #[test]
    fn network_modes_get_separate_vms() {
        let fixture = Fixture::new();
        let mut online = fixture.config("a");
        online.network = NetworkMode::Passt;

        let isolated = fixture.ensure("a");
        let connected = fixture.pool.ensure(online.clone()).unwrap();

        assert!(connected.booted);
        assert_ne!(connected.cid, isolated.cid);
        assert_eq!(fixture.pool.ensure(online).unwrap().cid, connected.cid);
        assert_eq!(fixture.ensure("a").cid, isolated.cid);
        assert_eq!(fixture.stop("a"), 2);
    }

    #[test]
    fn exited_vm_is_replaced_on_the_next_ensure() {
        let fixture = Fixture::new();
        let dead = fixture.ensure("a");
        fixture.launcher.crash_all();
        assert_eq!(fixture.pool.status()[0].state, "exited");

        let fresh = fixture.ensure("a");

        assert!(fresh.booted);
        assert_ne!(fresh.cid, dead.cid);
        assert_eq!(fresh.auth_token, "token-2");
        assert_eq!(fixture.launcher.drops(), 1);
        assert_eq!(fixture.pool.status().len(), 1);

        // The dead VM's session ends late and must not count against the new VM.
        fixture.release("a", dead.cid);
        assert_eq!(fixture.pool.status()[0].active_sessions, 1);
    }

    #[test]
    fn release_ends_one_session() {
        let fixture = Fixture::new();
        let cid = fixture.ensure("a").cid;
        fixture.ensure("a");

        fixture.release("a", cid);
        assert_eq!(fixture.pool.status()[0].active_sessions, 1);
        fixture.release("b", cid);
        assert_eq!(fixture.pool.status()[0].active_sessions, 1);
        fixture.release("a", cid);
        fixture.release("a", cid);
        assert_eq!(fixture.pool.status()[0].active_sessions, 0);
    }

    #[test]
    fn stop_shuts_down_only_the_given_project() {
        let fixture = Fixture::new();
        let a = fixture.ensure("a");
        let b = fixture.ensure("b");

        assert_eq!(fixture.stop("a"), 1);

        assert_eq!(fixture.launcher.drops(), 1);
        assert!(!a.run_dir.exists());
        assert!(b.run_dir.exists());
        assert_eq!(fixture.pool.status()[0].cid, b.cid);
        assert_eq!(fixture.stop("a"), 0);
    }

    #[test]
    fn stop_without_a_project_shuts_down_every_vm() {
        let fixture = Fixture::new();
        fixture.ensure("a");
        fixture.ensure("b");

        assert_eq!(fixture.pool.stop(None), 2);

        assert_eq!(fixture.launcher.drops(), 2);
        assert!(fixture.pool.status().is_empty());
    }

    #[test]
    fn concurrent_requests_share_one_boot() {
        let gate = Arc::new(Barrier::new(2));
        let fixture = Fixture::with_launcher(FakeLauncher {
            boot_gate: Some(gate.clone()),
            ..FakeLauncher::default()
        });

        let (first, second) = thread::scope(|scope| {
            let first = scope.spawn(|| fixture.ensure("a"));
            gate.wait();
            assert_eq!(fixture.pool.status()[0].state, "booting");
            let second = scope.spawn(|| fixture.ensure("a"));
            gate.wait();
            (first.join().unwrap(), second.join().unwrap())
        });

        assert!(first.booted);
        assert!(!second.booted);
        assert_eq!(first.auth_token, second.auth_token);
        assert_eq!(fixture.launcher.launches(), 1);
        assert_eq!(fixture.pool.status()[0].active_sessions, 2);
    }

    #[test]
    fn stop_during_boot_discards_the_vm() {
        let gate = Arc::new(Barrier::new(2));
        let fixture = Fixture::with_launcher(FakeLauncher {
            boot_gate: Some(gate.clone()),
            ..FakeLauncher::default()
        });

        thread::scope(|scope| {
            let boot = scope.spawn(|| fixture.pool.ensure(fixture.config("a")));
            gate.wait();
            let stop = scope.spawn(|| {
                let count = fixture.stop("a");
                (count, fixture.launcher.drops())
            });
            while !fixture.pool.lock()[0].cancelled {
                thread::yield_now();
            }
            gate.wait();

            assert_eq!(stop.join().unwrap(), (1, 1));
            assert!(matches!(
                boot.join().unwrap(),
                Err(PoolError::Unavailable { .. })
            ));
        });
        assert!(fixture.pool.status().is_empty());
    }

    #[test]
    fn reap_removes_idle_and_exited_vms() {
        let mut fixture = Fixture::new();
        fixture.pool.set_idle_ttl(Duration::ZERO);
        let idle = fixture.ensure("idle");
        fixture.release("idle", idle.cid);
        let busy = fixture.ensure("busy");
        thread::sleep(Duration::from_millis(2));

        assert_eq!(fixture.pool.reap(), 1);
        assert!(!idle.run_dir.exists());
        assert_eq!(fixture.pool.status()[0].cid, busy.cid);

        fixture.launcher.crash_all();
        assert_eq!(fixture.pool.reap(), 1);
        assert!(fixture.pool.status().is_empty());
        assert!(busy.run_dir.exists());
    }

    #[test]
    fn boot_failure_frees_the_slot_and_keeps_the_logs() {
        let fixture = Fixture::with_launcher(FakeLauncher {
            fail: true,
            ..FakeLauncher::default()
        });

        let error = fixture.pool.ensure(fixture.config("a")).unwrap_err();

        assert!(matches!(error, PoolError::Plan(_)));
        assert!(fixture.pool.status().is_empty());
        let run_dirs = fs::read_dir(fixture.root.join("state/vms")).unwrap();
        assert_eq!(run_dirs.count(), 1);
    }

    #[test]
    fn ensure_rejects_a_missing_project() {
        let fixture = Fixture::new();
        let mut config = fixture.config("a");
        config.project = fixture.root.join("missing");

        let error = fixture.pool.ensure(config).unwrap_err();

        assert!(matches!(error, PoolError::Canonicalize { .. }));
    }
}
