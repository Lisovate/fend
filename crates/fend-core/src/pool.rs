//! The VMs of one daemon.
//!
//! A project's VM stays up between sessions and is shared by all requests that
//! want exactly the same VM: the same project, network mode, external proxy, CA
//! certificate, egress policy, directories, bridges, CPUs and memory. Whoever
//! asks for an isolated VM gets one of their own, which is destroyed when its last
//! session ends, together with everything in its cache.
//!
//! No request gets more than the org and user policies permit, whoever sends it.
//!
//! A single mutex guards the list of VMs. Starting and stopping them happens
//! outside of it, so that projects do not wait for each other. A VM that is
//! starting already has its place in the list, and requests for the same VM
//! wait on a condition variable until it is up.

use std::collections::BTreeSet;
use std::env;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::auth;
use crate::backend::{self, ExtraBridgeSpec, LaunchError, LaunchRequest, RunningVmHandle};
use crate::egress::{AuthToken, EgressPolicyHandle, EgressService, ExternalProxyRelay};
use crate::host_bridge::{HostBridge, PendingBridge};
use crate::ipc::{VmConfig, VmState, VmStats, VmStatus};
use crate::policy::{CeilingSource, EgressPolicy, NetworkMode, PolicyError};
use crate::private_dir::{ensure_private_dir, remove_guest_dir};
use crate::sha256::sha256_hex;
use crate::transport::GuestAccess;
use crate::wire::{self, WireError, DEFAULT_EGRESS_VSOCK_PORT};

pub use crate::host_bridge::BridgeKind;

/// How long a VM may be without a session before it is stopped.
pub const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(30 * 60);

/// How long a guest may take to boot.
pub const DEFAULT_GUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Holds one run directory per VM, below the state directory.
pub(crate) const VMS_DIR: &str = "vms";
pub const AUDIT_LOG_NAME: &str = "egress.jsonl";
const EGRESS_SOCKET_NAME: &str = "egress-bridge.sock";
/// The cache of an isolated VM, in its run directory.
const DISPOSABLE_CACHE_NAME: &str = "cache";

/// The guest agent accepts no more.
const MAX_CA_CERT_LEN: u64 = 256 * 1024;

/// CIDs are global to the host, so every user's daemon starts in a block of its
/// own. The blocks lie above the CIDs used for disposable VMs.
const CID_POOL_START: u32 = 100_000;
const CID_BLOCK_SIZE: u32 = 1 << 16;
const CID_BLOCKS: u32 = (u32::MAX / 2 - CID_POOL_START) / CID_BLOCK_SIZE;
const CID_MAX: u32 = u32::MAX - 1;

/// What the pool needs from the host. The defaults are the real thing.
pub trait VmLauncher: Send + Sync + 'static {
    fn launch(
        &self,
        request: &LaunchRequest,
    ) -> Result<Box<dyn RunningVmHandle + Send>, LaunchError> {
        backend::launch(request)
    }

    /// How the launched VMs reach the host.
    fn bridge_kind(&self) -> BridgeKind {
        BridgeKind::native()
    }

    /// Make the guest trust `pem`, waiting up to `timeout` for it to boot.
    fn install_ca_cert(
        &self,
        guest: &GuestAccess,
        pem: &str,
        timeout: Duration,
    ) -> Result<(), WireError> {
        wire::install_ca_cert(&guest.transport, &guest.auth_token, pem, timeout)
    }
}

/// Starts VMs with this host's backend: QEMU on Linux and Virtualization.framework
/// on macOS.
pub struct NativeLauncher;

impl VmLauncher for NativeLauncher {}

#[derive(Debug)]
pub enum PoolError {
    InvalidConfig(String),
    /// The org or user policy does not permit this, or cannot be read.
    Policy(PolicyError),
    Io {
        context: String,
        source: io::Error,
    },
    Launch(LaunchError),
    /// The guest did not accept the CA certificate.
    CaCert(WireError),
    CidExhausted,
    /// The VM was stopped, or failed to start, before this request got it.
    Unavailable {
        project: PathBuf,
    },
    /// The project's VM is in use, and does not fit the request.
    Conflict {
        project: PathBuf,
        reason: String,
    },
    UnknownVm(String),
    /// The VM is still starting, or has exited.
    NotRunning(String),
    /// There is no policy to change.
    NoPolicy {
        vm_id: String,
        reason: &'static str,
    },
    /// The VMs are gone, but a cache directory still has content.
    CacheNotWiped {
        path: PathBuf,
        reason: String,
    },
    ShuttingDown,
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "invalid VM configuration: {message}"),
            Self::Policy(error) => write!(f, "refused by policy: {error}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::Launch(error) => write!(f, "{error}"),
            Self::CaCert(error) => write!(f, "cannot install the CA certificate: {error}"),
            Self::CidExhausted => write!(f, "exhausted vsock CID allocation space"),
            Self::Unavailable { project } => write!(
                f,
                "VM for {} was stopped or failed while starting",
                project.display()
            ),
            Self::Conflict { project, reason } => write!(
                f,
                "the VM for {} is in use and {reason}; end its sessions, stop it, or ask for \
                 an isolated VM",
                project.display()
            ),
            Self::UnknownVm(vm_id) => write!(f, "there is no VM {vm_id:?}"),
            Self::NotRunning(vm_id) => write!(f, "VM {vm_id} is not running"),
            Self::NoPolicy { vm_id, reason } => {
                write!(f, "VM {vm_id} has no egress policy to change: {reason}")
            }
            Self::CacheNotWiped { path, reason } => write!(
                f,
                "the VMs were destroyed, but the cache {} was not emptied: {reason}",
                path.display()
            ),
            Self::ShuttingDown => write!(f, "fend-daemon is shutting down"),
        }
    }
}

impl std::error::Error for PoolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(error) => Some(error),
            Self::Io { source, .. } => Some(source),
            Self::Launch(error) => Some(error),
            Self::CaCert(error) => Some(error),
            _ => None,
        }
    }
}

fn io_context(context: impl Into<String>) -> impl FnOnce(io::Error) -> PoolError {
    let context = context.into();
    |source| PoolError::Io { context, source }
}

/// VMs with different keys never stand in for each other, and can run at the same
/// time. For what else has to be the same, see [`VmEntry::mismatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct VmKey {
    project: PathBuf,
    network: NetworkMode,
    isolated: bool,
    egress_proxy_sock: Option<PathBuf>,
    ca_cert_sha256: Option<String>,
}

/// A checked [`VmConfig`].
struct ResolvedConfig {
    key: VmKey,
    ca_cert: Option<String>,
    config: VmConfig,
}

impl ResolvedConfig {
    fn new(mut config: VmConfig) -> Result<Self, PoolError> {
        if config.network != NetworkMode::Proxy {
            config.egress_proxy_sock = None;
        }
        // The daemon's working directory means nothing to the client.
        let dirs = [
            &config.project,
            &config.runtime_dir,
            &config.cache_dir,
            &config.tools_dir,
        ];
        let paths = dirs
            .into_iter()
            .chain(&config.egress_proxy_sock)
            .chain(&config.ca_cert_path)
            .chain(config.extra_bridges.iter().map(|b| &b.host_unix_sock));
        for path in paths {
            if !path.is_absolute() {
                let message = format!("{} is not an absolute path", path.display());
                return Err(PoolError::InvalidConfig(message));
            }
        }
        config.project = fs::canonicalize(&config.project)
            .map_err(io_context(format!("project {}", config.project.display())))?;
        // Requests are compared by these.
        for dir in [
            &mut config.runtime_dir,
            &mut config.cache_dir,
            &mut config.tools_dir,
        ] {
            *dir = canonical_or_given(dir);
        }
        let ca_cert = config.ca_cert_path.as_deref().map(read_ca_cert);
        let ca_cert = ca_cert.transpose()?;
        Ok(Self {
            key: VmKey {
                project: config.project.clone(),
                network: config.network,
                isolated: config.isolated,
                egress_proxy_sock: config.egress_proxy_sock.clone(),
                ca_cert_sha256: ca_cert.as_ref().map(|pem| sha256_hex(pem.as_bytes())),
            },
            ca_cert,
            config,
        })
    }
}

fn read_ca_cert(path: &Path) -> Result<String, PoolError> {
    let context = || format!("CA certificate {}", path.display());
    let invalid = |problem: &str| PoolError::InvalidConfig(format!("{} {problem}", context()));

    // Opening anything but a regular file might block.
    let metadata = fs::metadata(path).map_err(io_context(context()))?;
    if !metadata.is_file() {
        return Err(invalid("is not a regular file"));
    }
    let mut pem = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_CA_CERT_LEN + 1).read_to_end(&mut pem))
        .map_err(io_context(context()))?;
    if pem.len() as u64 > MAX_CA_CERT_LEN {
        return Err(invalid("is larger than 256 KiB"));
    }
    let pem = String::from_utf8(pem).map_err(|_| invalid("is not a PEM file"))?;
    if !pem.contains("-----BEGIN CERTIFICATE-----") {
        return Err(invalid("contains no PEM certificate"));
    }
    // Every guest process can read the installed file.
    if pem.contains("PRIVATE KEY-----") {
        return Err(invalid(
            "contains a private key, which the guest must not get",
        ));
    }
    Ok(pem)
}

/// Fields are dropped in order: the VM goes before what it depends on.
struct LiveVm {
    handle: Box<dyn RunningVmHandle + Send>,
    _bridges: Vec<HostBridge>,
    egress: Option<Egress>,
}

impl LiveVm {
    fn access(&self) -> GuestAccess {
        GuestAccess {
            transport: self.handle.transport(),
            auth_token: self.handle.auth_token().to_string(),
        }
    }
}

struct Egress {
    port: u32,
    handle: EgressPolicyHandle,
    /// Whether the policy of `handle` is what is applied.
    built_in: bool,
}

struct VmEntry {
    vm_id: String,
    key: VmKey,
    /// Its egress policy is the one in force, also after a
    /// [`sync_policy`](VmPool::sync_policy).
    config: VmConfig,
    run_dir: PathBuf,
    active_sessions: usize,
    started: Instant,
    last_used: Instant,
    /// `None` while the VM is starting.
    vm: Option<LiveVm>,
    /// Set when a stop arrives while the VM is starting; the starting thread
    /// then discards the VM instead of handing it out.
    cancelled: bool,
}

impl VmEntry {
    fn state(&mut self) -> VmState {
        let Some(vm) = &mut self.vm else {
            return VmState::Booting;
        };
        if vm.handle.is_running() {
            VmState::Running
        } else {
            VmState::Exited
        }
    }

    fn has_exited(&mut self) -> bool {
        self.state() == VmState::Exited
    }

    fn idle_time(&self) -> Duration {
        if self.active_sessions == 0 {
            self.last_used.elapsed()
        } else {
            Duration::ZERO
        }
    }

    fn status(&mut self) -> VmStatus {
        VmStatus {
            vm_id: self.vm_id.clone(),
            project: self.key.project.clone(),
            network: self.key.network,
            isolated: self.key.isolated,
            state: self.state(),
            active_sessions: self.active_sessions,
            uptime_secs: self.started.elapsed().as_secs(),
            idle_secs: self.idle_time().as_secs(),
            cpus: self.config.cpus,
            memory_mib: self.config.memory_mib,
            run_dir: self.run_dir.clone(),
        }
    }

    fn stats(&mut self) -> VmStats {
        let status = self.status();
        let egress = self.vm.as_ref().and_then(|vm| vm.egress.as_ref());
        VmStats {
            vm_id: status.vm_id,
            project: status.project,
            network: status.network,
            isolated: status.isolated,
            state: status.state,
            active_sessions: status.active_sessions,
            uptime_secs: status.uptime_secs,
            idle_secs: status.idle_secs,
            cpus: status.cpus,
            memory_mib: status.memory_mib,
            egress_stats: egress.map(|egress| egress.handle.stats()),
            recent_egress_events: egress
                .map(|egress| egress.handle.recent_events())
                .unwrap_or_default(),
        }
    }

    /// Why this VM cannot serve a request with the same key.
    fn mismatch(&self, config: &VmConfig) -> Option<String> {
        if self.config.guest_workspace != config.guest_workspace {
            return Some(format!(
                "has its workspace at {}",
                self.config.guest_workspace
            ));
        }
        // The policy applies to the whole VM. Changing it for one session would
        // silently change what all the others may reach. Without the built-in
        // proxy there is nothing that applies it.
        if config.network == NetworkMode::Proxy
            && config.egress_proxy_sock.is_none()
            && self.config.egress_policy != config.egress_policy
        {
            return Some("has a different egress policy".to_string());
        }
        // The guest runs what is in these directories, or leaves things there.
        let own = &self.config;
        for (name, own, wanted) in [
            ("runtime", &own.runtime_dir, &config.runtime_dir),
            ("cache", &own.cache_dir, &config.cache_dir),
            ("tools", &own.tools_dir, &config.tools_dir),
        ] {
            if own != wanted {
                return Some(format!("has its {name} directory at {}", own.display()));
            }
        }
        if own.cpus != config.cpus {
            return Some(format!("has {} CPU(s)", own.cpus));
        }
        if own.memory_mib != config.memory_mib {
            return Some(format!("has {} MiB of memory", own.memory_mib));
        }
        // One bridge too many would give access that was not asked for.
        if bridge_targets(&own.extra_bridges) != bridge_targets(&config.extra_bridges) {
            return Some("has different bridges to the host".to_string());
        }
        None
    }

    /// Stop the VM and delete its run directory.
    fn shut_down(mut self) {
        self.vm = None;
        let _ = remove_guest_dir(&self.run_dir);
    }

    /// Clean up after a VM that exited by itself. Its run directory stays for
    /// diagnosis until the next daemon start sweeps it, but not its cache if that
    /// is its own.
    fn discard_exited(mut self) {
        self.vm = None;
        if self.key.isolated {
            let _ = remove_guest_dir(&self.config.cache_dir);
        }
        eprintln!(
            "fend-daemon: {} for {} exited unexpectedly; logs in {}",
            self.vm_id,
            self.key.project.display(),
            self.run_dir.join("logs").display()
        );
    }
}

/// A VM that is ready for use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsureOutcome {
    pub vm_id: String,
    pub run_dir: PathBuf,
    /// False if the VM was already running.
    pub booted: bool,
    pub guest: GuestAccess,
    /// Host vsock port of the egress proxy, if the VM has one.
    pub egress_port: Option<u32>,
}

struct State {
    entries: Vec<VmEntry>,
    next_cid: u32,
    /// Cache directories that are being emptied. No VM may start on them.
    wiping: Vec<PathBuf>,
    shutting_down: bool,
}

impl State {
    fn find(&mut self, vm_id: &str) -> Result<&mut VmEntry, PoolError> {
        self.entries
            .iter_mut()
            .find(|entry| entry.vm_id == vm_id)
            .ok_or_else(|| PoolError::UnknownVm(vm_id.to_string()))
    }

    fn find_running(&mut self, vm_id: &str) -> Result<&mut VmEntry, PoolError> {
        let entry = self.find(vm_id)?;
        if entry.state() == VmState::Running {
            Ok(entry)
        } else {
            Err(PoolError::NotRunning(vm_id.to_string()))
        }
    }

    fn remove_where(&mut self, mut condition: impl FnMut(&mut VmEntry) -> bool) -> Vec<VmEntry> {
        let mut removed = Vec::new();
        let mut index = 0;
        while index < self.entries.len() {
            if condition(&mut self.entries[index]) {
                removed.push(self.entries.swap_remove(index));
            } else {
                index += 1;
            }
        }
        removed
    }

    /// Take out the VM `vm_id`, which the calling thread is starting. Nobody
    /// else removes it until it has started.
    fn remove_booting(&mut self, vm_id: &str) -> VmEntry {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.vm_id == vm_id)
            .expect("a starting VM stays in the pool");
        self.entries.swap_remove(index)
    }

    fn allocate_cid(&mut self) -> Result<u32, PoolError> {
        let cid = self.next_cid;
        if cid >= CID_MAX {
            return Err(PoolError::CidExhausted);
        }
        self.next_cid += 1;
        Ok(cid)
    }
}

/// What a request finds in the pool.
enum Lookup {
    Ready(EnsureOutcome),
    /// Boot a VM, after getting rid of one that is of no more use.
    Boot {
        replaced: Option<Box<VmEntry>>,
    },
}

pub struct VmPool {
    state: Mutex<State>,
    /// Signalled when a VM has started or failed to, or a cache is empty.
    changed: Condvar,
    state_dir: PathBuf,
    idle_ttl: Duration,
    guest_timeout: Duration,
    ceilings: CeilingSource,
    launcher: Box<dyn VmLauncher>,
}

impl VmPool {
    /// `state_dir` must be absolute and private to the user.
    pub fn new(state_dir: PathBuf) -> Self {
        Self::with_launcher(state_dir, Box::new(NativeLauncher))
    }

    pub fn with_launcher(state_dir: PathBuf, launcher: Box<dyn VmLauncher>) -> Self {
        Self {
            state: Mutex::new(State {
                entries: Vec::new(),
                next_cid: cid_base(current_uid()),
                wiping: Vec::new(),
                shutting_down: false,
            }),
            changed: Condvar::new(),
            state_dir,
            idle_ttl: DEFAULT_IDLE_TTL,
            guest_timeout: DEFAULT_GUEST_TIMEOUT,
            ceilings: CeilingSource::default(),
            launcher,
        }
    }

    pub fn set_idle_ttl(&mut self, ttl: Duration) {
        self.idle_ttl = ttl;
    }

    pub fn set_guest_timeout(&mut self, timeout: Duration) {
        self.guest_timeout = timeout;
    }

    /// Where to read the org and user policies. This happens for every request,
    /// so changes to them need no restart.
    pub fn set_ceilings(&mut self, ceilings: CeilingSource) {
        self.ceilings = ceilings;
    }

    /// Hand out a VM, booting one if there is none to share. Counts as a
    /// session until [`release`](Self::release).
    ///
    /// If the project's VM differs in anything from what is asked for, it is
    /// replaced if nobody uses it, and otherwise the request is refused. Only
    /// [`sync_policy`](Self::sync_policy) changes the policy of a VM.
    ///
    /// An isolated VM gets an empty cache of its own instead of the one asked for,
    /// so that it cannot tamper with what other VMs use.
    pub fn ensure(&self, config: VmConfig) -> Result<EnsureOutcome, PoolError> {
        let ResolvedConfig {
            key,
            ca_cert,
            mut config,
        } = ResolvedConfig::new(config)?;
        self.check_ceilings(&config)?;
        let vm_id = new_vm_id()?;
        let run_dir = self.state_dir.join(VMS_DIR).join(&vm_id);
        if config.isolated {
            config.cache_dir = run_dir.join(DISPOSABLE_CACHE_NAME);
        }

        let mut state = self.lock();
        let replaced;
        (state, replaced) = match self.look_up(state, &key, &config)? {
            (_, Lookup::Ready(outcome)) => return Ok(outcome),
            (state, Lookup::Boot { replaced }) => (state, replaced),
        };
        // Take the place before unlocking, so that concurrent requests for the
        // same VM wait for this one instead of booting another.
        let cid = state.allocate_cid()?;
        let now = Instant::now();
        state.entries.push(VmEntry {
            vm_id: vm_id.clone(),
            key,
            config: config.clone(),
            run_dir: run_dir.clone(),
            active_sessions: 1,
            started: now,
            last_used: now,
            vm: None,
            cancelled: false,
        });
        drop(state);

        if let Some(mut entry) = replaced {
            if entry.has_exited() {
                entry.discard_exited();
            } else {
                entry.shut_down();
            }
        }
        let booted = self.boot(&config, ca_cert.as_deref(), cid, &run_dir);
        if booted.is_err() && config.isolated {
            let _ = remove_guest_dir(&config.cache_dir);
        }
        self.finish_boot(&vm_id, booted)
    }

    /// Clients are expected to respect the ceilings, but anything that runs as
    /// this user can be a client.
    fn check_ceilings(&self, config: &VmConfig) -> Result<(), PoolError> {
        let check = || {
            let ceilings = self.ceilings.load()?;
            ceilings.check_resources(config.cpus.into(), config.memory_mib.into())?;
            ceilings.check_network(config.network)?;
            match (config.network, &config.egress_proxy_sock) {
                (NetworkMode::Proxy, None) => ceilings.check_egress(&config.egress_policy),
                (NetworkMode::Proxy, Some(_)) => ceilings.check_external_proxy(),
                // Nothing applies the policy.
                (NetworkMode::Off | NetworkMode::Direct, _) => Ok(()),
            }
        };
        check().map_err(PoolError::Policy)
    }

    fn look_up<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        key: &VmKey,
        config: &VmConfig,
    ) -> Result<(MutexGuard<'a, State>, Lookup), PoolError> {
        let cache_dir = canonical_or_given(&config.cache_dir);
        let mut awaited: Option<String> = None;
        loop {
            if state.shutting_down {
                return Err(PoolError::ShuttingDown);
            }
            if state.wiping.contains(&cache_dir) {
                state = self.wait(state);
                continue;
            }
            // Isolated VMs are never shared.
            let index = state
                .entries
                .iter()
                .position(|entry| !key.isolated && entry.key == *key);
            let is_awaited =
                |entry: &VmEntry| awaited.as_ref().is_none_or(|vm_id| *vm_id == entry.vm_id);
            let Some(index) = index.filter(|&index| is_awaited(&state.entries[index])) else {
                if awaited.is_some() {
                    return Err(PoolError::Unavailable {
                        project: key.project.clone(),
                    });
                }
                return Ok((state, Lookup::Boot { replaced: None }));
            };

            let entry = &mut state.entries[index];
            let mismatch = entry.mismatch(config);
            match entry.state() {
                VmState::Booting => {
                    awaited = Some(entry.vm_id.clone());
                    state = self.wait(state);
                }
                VmState::Running if mismatch.is_none() => {
                    let outcome = share(entry);
                    return Ok((state, Lookup::Ready(outcome)));
                }
                VmState::Running if entry.active_sessions > 0 => {
                    return Err(PoolError::Conflict {
                        project: key.project.clone(),
                        reason: mismatch.unwrap_or_default(),
                    });
                }
                VmState::Running | VmState::Exited => {
                    let replaced = Some(Box::new(state.entries.swap_remove(index)));
                    return Ok((state, Lookup::Boot { replaced }));
                }
            }
        }
    }

    /// Everything that the VM connects to on the host is listening before the VM
    /// is launched.
    fn boot(
        &self,
        config: &VmConfig,
        ca_cert: Option<&str>,
        cid: u32,
        run_dir: &Path,
    ) -> Result<LiveVm, PoolError> {
        ensure_private_dir(run_dir)
            .map_err(io_context(format!("run directory {}", run_dir.display())))?;
        if config.isolated {
            let cache_dir = &config.cache_dir;
            ensure_private_dir(cache_dir)
                .map_err(io_context(format!("cache {}", cache_dir.display())))?;
        }
        let kind = self.launcher.bridge_kind();
        let bind = |port, name: &str| {
            PendingBridge::bind(kind, cid, port, run_dir.join(name))
                .map_err(io_context("cannot listen for the VM"))
        };

        let mut request = LaunchRequest {
            project: config.project.clone(),
            runtime_dir: config.runtime_dir.clone(),
            cache_dir: config.cache_dir.clone(),
            tools_dir: config.tools_dir.clone(),
            run_dir: run_dir.to_path_buf(),
            guest_workspace: config.guest_workspace.clone(),
            cpus: config.cpus,
            memory_mib: config.memory_mib,
            network: config.network,
            egress_port: None,
            egress_bridge_sock: None,
            extra_bridges: Vec::new(),
            cid: Some(cid),
            epoch: config.epoch,
        };
        let mut pending = Vec::new();
        let mut egress = None;
        if config.network == NetworkMode::Proxy {
            let bridge = bind(DEFAULT_EGRESS_VSOCK_PORT, EGRESS_SOCKET_NAME)?;
            let log = run_dir.join(AUDIT_LOG_NAME);
            let handle = EgressPolicyHandle::with_audit_log(config.egress_policy.clone(), &log)
                .map_err(io_context(format!("audit log {}", log.display())))?;
            let service = match &config.egress_proxy_sock {
                Some(sock) => {
                    EgressService::External(ExternalProxyRelay::new(sock, handle.clone()))
                }
                None => EgressService::proxy(handle.clone()),
            };
            request.egress_port = Some(bridge.port());
            request.egress_bridge_sock = bridge.socket_path();
            egress = Some(Egress {
                port: bridge.port(),
                handle,
                built_in: config.egress_proxy_sock.is_none(),
            });
            pending.push((bridge, service));
        }
        for (index, spec) in config.extra_bridges.iter().enumerate() {
            let bridge = bind(spec.host_vsock_port, &format!("bridge-{index}.sock"))?;
            request.extra_bridges.push(ExtraBridgeSpec {
                guest_port: spec.guest_port,
                host_vsock_port: bridge.port(),
                host_unix_sock: bridge
                    .socket_path()
                    .unwrap_or_else(|| spec.host_unix_sock.clone()),
            });
            // The policy is about the internet, and does not apply here.
            let handle = EgressPolicyHandle::new(EgressPolicy::default());
            let relay = ExternalProxyRelay::new(&spec.host_unix_sock, handle);
            pending.push((bridge, EgressService::External(relay)));
        }

        let handle = self.launcher.launch(&request).map_err(PoolError::Launch)?;
        let mut vm = LiveVm {
            handle,
            _bridges: Vec::new(),
            egress,
        };
        let guest = vm.access();
        if !pending.is_empty() {
            let token = AuthToken::try_from(guest.auth_token.as_bytes()).map_err(|_| {
                let message = "the VM has a malformed auth token".to_string();
                PoolError::Launch(LaunchError::Helper(message))
            })?;
            for (bridge, service) in pending {
                let bridge = bridge
                    .serve(token.clone(), service)
                    .map_err(io_context("cannot serve the VM"))?;
                vm._bridges.push(bridge);
            }
        }
        if let Some(pem) = ca_cert {
            self.launcher
                .install_ca_cert(&guest, pem, self.guest_timeout)
                .map_err(PoolError::CaCert)?;
        }
        Ok(vm)
    }

    /// Record the result of booting `vm_id` and wake everyone waiting for it.
    fn finish_boot(
        &self,
        vm_id: &str,
        booted: Result<LiveVm, PoolError>,
    ) -> Result<EnsureOutcome, PoolError> {
        let mut state = self.lock();
        let result = match booted {
            Ok(vm) => {
                let mut entry = state.remove_booting(vm_id);
                if entry.cancelled {
                    // Stop the VM before removing its entry for good, so that a
                    // `stop` waiting for that really finds the VM down.
                    state.entries.push(entry);
                    drop(state);
                    drop(vm);
                    state = self.lock();
                    let entry = state.remove_booting(vm_id);
                    let project = entry.key.project.clone();
                    entry.shut_down();
                    Err(PoolError::Unavailable { project })
                } else {
                    let outcome = outcome(&entry, &vm, true);
                    entry.last_used = Instant::now();
                    entry.vm = Some(vm);
                    state.entries.push(entry);
                    Ok(outcome)
                }
            }
            // The run directory stays: errors point at the logs inside it.
            Err(error) => {
                state.remove_booting(vm_id);
                Err(error)
            }
        };
        drop(state);
        self.changed.notify_all();
        result
    }

    /// Start another session on a running VM, until [`release`](Self::release).
    pub fn attach(&self, vm_id: &str) -> Result<GuestAccess, PoolError> {
        let mut state = self.lock();
        let entry = state.find_running(vm_id)?;
        entry.active_sessions += 1;
        entry.last_used = Instant::now();
        running(entry).map(LiveVm::access)
    }

    /// End a session. Does nothing if the VM is gone. An isolated VM is
    /// destroyed with its last session.
    pub fn release(&self, vm_id: &str) {
        let mut state = self.lock();
        let Ok(entry) = state.find(vm_id) else {
            return;
        };
        entry.active_sessions = entry.active_sessions.saturating_sub(1);
        entry.last_used = Instant::now();
        let finished = state.remove_where(|entry| {
            entry.vm_id == vm_id
                && entry.key.isolated
                && entry.active_sessions == 0
                && entry.vm.is_some()
        });
        drop(state);
        finished.into_iter().for_each(VmEntry::shut_down);
    }

    /// How to reach a running VM, without starting a session.
    pub fn get_vm_connection_info(&self, vm_id: &str) -> Result<GuestAccess, PoolError> {
        running(self.lock().find_running(vm_id)?).map(LiveVm::access)
    }

    /// Replace the egress policy of a running VM. It applies to all requests
    /// from now on; open connections are not interrupted. Refused if the policy
    /// permits more than the org and user policies do.
    pub fn sync_policy(&self, vm_id: &str, policy: EgressPolicy) -> Result<(), PoolError> {
        let ceilings = self.ceilings.load().map_err(PoolError::Policy)?;
        let mut state = self.lock();
        let entry = state.find_running(vm_id)?;
        let reason = match &running(entry)?.egress {
            Some(egress) if egress.built_in => {
                ceilings.check_egress(&policy).map_err(PoolError::Policy)?;
                egress.handle.update_policy(policy.clone());
                // Later requests are compared with what is in force now.
                entry.config.egress_policy = policy;
                return Ok(());
            }
            Some(_) => "its traffic goes to an external proxy",
            None => "it is not in network mode \"proxy\"",
        };
        Err(PoolError::NoPolicy {
            vm_id: vm_id.to_string(),
            reason,
        })
    }

    /// Usage of one VM, or of all.
    pub fn stats(&self, vm_id: Option<&str>) -> Result<Vec<VmStats>, PoolError> {
        let mut state = self.lock();
        if let Some(vm_id) = vm_id {
            return Ok(vec![state.find(vm_id)?.stats()]);
        }
        let mut stats: Vec<VmStats> = state.entries.iter_mut().map(VmEntry::stats).collect();
        stats.sort_by(|a, b| (&a.project, &a.vm_id).cmp(&(&b.project, &b.vm_id)));
        Ok(stats)
    }

    pub fn status(&self) -> Vec<VmStatus> {
        let mut state = self.lock();
        let mut vms: Vec<VmStatus> = state.entries.iter_mut().map(VmEntry::status).collect();
        vms.sort_by(|a, b| (&a.project, &a.vm_id).cmp(&(&b.project, &b.vm_id)));
        vms
    }

    /// Stop the VMs that match all given arguments, or every VM if there is
    /// none. Returns how many there were. They are down when this returns,
    /// including those that were still starting.
    pub fn stop(&self, vm_id: Option<&str>, project: Option<&Path>) -> usize {
        self.stop_matching(vm_id, project, false).len()
    }

    /// Like [`stop`](Self::stop). With `wipe_cache`, also empty the cache
    /// directories of these VMs, unless another VM uses them.
    pub fn destroy(
        &self,
        vm_id: Option<&str>,
        project: Option<&Path>,
        wipe_cache: bool,
    ) -> Result<usize, PoolError> {
        let destroyed = self.stop_matching(vm_id, project, wipe_cache);
        if !wipe_cache {
            return Ok(destroyed.len());
        }
        let mut result = Ok(destroyed.len());
        for config in &destroyed {
            let cache_dir = canonical_or_given(&config.cache_dir);
            if let Err(reason) = self.wipe_cache(config, &cache_dir) {
                result = result.and(Err(PoolError::CacheNotWiped {
                    path: cache_dir,
                    reason,
                }));
            }
        }
        let mut state = self.lock();
        for config in &destroyed {
            let cache_dir = canonical_or_given(&config.cache_dir);
            if let Some(index) = state.wiping.iter().position(|path| *path == cache_dir) {
                state.wiping.swap_remove(index);
            }
        }
        drop(state);
        self.changed.notify_all();
        result
    }

    /// Stop VMs and return their configurations. With `reserve_caches`, no VM
    /// can start on their caches until they are taken off `State::wiping`.
    fn stop_matching(
        &self,
        vm_id: Option<&str>,
        project: Option<&Path>,
        reserve_caches: bool,
    ) -> Vec<VmConfig> {
        let project = project.map(canonical_or_given);
        let is_selected = |entry: &VmEntry| {
            vm_id.is_none_or(|vm_id| entry.vm_id == vm_id)
                && project
                    .as_ref()
                    .is_none_or(|project| entry.key.project == *project)
        };

        let mut state = self.lock();
        let mut configs = Vec::new();
        let mut booting = Vec::new();
        for entry in state.entries.iter_mut().filter(|entry| is_selected(entry)) {
            configs.push(entry.config.clone());
            if entry.vm.is_none() {
                entry.cancelled = true;
                booting.push(entry.vm_id.clone());
            }
        }
        if reserve_caches {
            let caches = configs.iter().map(|c| canonical_or_given(&c.cache_dir));
            state.wiping.extend(caches);
        }
        let stopped = state.remove_where(|entry| entry.vm.is_some() && is_selected(entry));
        drop(state);

        // Outside the lock: this takes a while and must not block others.
        stopped.into_iter().for_each(VmEntry::shut_down);

        let mut state = self.lock();
        while state.entries.iter().any(|e| booting.contains(&e.vm_id)) {
            state = self.wait(state);
        }
        configs
    }

    /// Delete everything in a cache directory, but not the directory itself.
    fn wipe_cache(&self, config: &VmConfig, cache_dir: &Path) -> Result<(), String> {
        let home = env::var_os("HOME").map(PathBuf::from);
        let precious = [
            &config.project,
            &config.runtime_dir,
            &config.tools_dir,
            &self.state_dir,
        ];
        let contains_precious = precious
            .into_iter()
            .chain(&home)
            .any(|path| canonical_or_given(path).starts_with(cache_dir));
        if contains_precious || cache_dir.parent().is_none() {
            return Err("it contains more than a cache".to_string());
        }
        let is_used = self.lock().entries.iter().any(|entry| {
            let other = canonical_or_given(&entry.config.cache_dir);
            other.starts_with(cache_dir) || cache_dir.starts_with(&other)
        });
        if is_used {
            return Err("another VM uses it".to_string());
        }
        empty_dir(cache_dir).map_err(|error| error.to_string())
    }

    /// Stop VMs that have been without a session for longer than the idle TTL
    /// and clean up after VMs that exited. Returns how many were removed.
    pub fn reap_idle(&self) -> usize {
        let mut state = self.lock();
        let exited = state.remove_where(VmEntry::has_exited);
        let idle = state.remove_where(|entry| {
            entry.vm.is_some() && entry.active_sessions == 0 && entry.idle_time() > self.idle_ttl
        });
        drop(state);

        let count = exited.len() + idle.len();
        exited.into_iter().for_each(VmEntry::discard_exited);
        idle.into_iter().for_each(VmEntry::shut_down);
        count
    }

    /// Stop all VMs and refuse to start any more. Returns how many there were.
    pub fn shut_down(&self) -> usize {
        self.lock().shutting_down = true;
        self.changed.notify_all();
        self.stop(None, None)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed
            .wait(state)
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn running(entry: &VmEntry) -> Result<&LiveVm, PoolError> {
    entry
        .vm
        .as_ref()
        .ok_or_else(|| PoolError::NotRunning(entry.vm_id.clone()))
}

fn outcome(entry: &VmEntry, vm: &LiveVm, booted: bool) -> EnsureOutcome {
    EnsureOutcome {
        vm_id: entry.vm_id.clone(),
        run_dir: entry.run_dir.clone(),
        booted,
        guest: vm.access(),
        egress_port: vm.egress.as_ref().map(|egress| egress.port),
    }
}

/// Start another session on a VM that is known to run.
fn share(entry: &mut VmEntry) -> EnsureOutcome {
    entry.active_sessions += 1;
    entry.last_used = Instant::now();
    let vm = entry.vm.as_ref().expect("a running VM has a handle");
    outcome(entry, vm, false)
}

/// Unique and unguessable. Short, as it is part of socket paths, which are
/// limited to about 100 bytes.
fn new_vm_id() -> Result<String, PoolError> {
    let random = auth::generate_token().map_err(io_context("cannot generate a VM ID"))?;
    Ok(format!("vm-{}", &random[..12]))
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

/// What does not exist gets the path that it would have once created. So the
/// result stays the same when a VM creates or deletes a directory.
fn canonical_or_given(path: &Path) -> PathBuf {
    if let Ok(path) = fs::canonicalize(path) {
        return path;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => canonical_or_given(parent).join(name),
        _ => path.to_path_buf(),
    }
}

/// What the guest can reach through these bridges. The host's vsock ports only
/// connect the two ends.
fn bridge_targets(bridges: &[ExtraBridgeSpec]) -> BTreeSet<(u16, &Path)> {
    bridges
        .iter()
        .map(|bridge| (bridge.guest_port, bridge.host_unix_sock.as_path()))
        .collect()
}

/// Guests control the content, so symlinks in it are deleted, not followed.
fn empty_dir(dir: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        entries => entries?,
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::HostRule;
    use crate::transport::GuestTransport;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// Refuses to start VMs of this size.
    const UNBOOTABLE_CPUS: u16 = 99;

    struct FakeLauncher;

    impl VmLauncher for FakeLauncher {
        fn launch(
            &self,
            request: &LaunchRequest,
        ) -> Result<Box<dyn RunningVmHandle + Send>, LaunchError> {
            // The VM may connect at any time from now on.
            let bridges = request.extra_bridges.iter();
            let sockets = bridges.map(|bridge| &bridge.host_unix_sock);
            for socket in sockets.chain(&request.egress_bridge_sock) {
                UnixStream::connect(socket).unwrap();
            }
            if request.cpus == UNBOOTABLE_CPUS {
                return Err(LaunchError::Helper("no such VM".to_string()));
            }
            Ok(Box::new(FakeVm {
                socket_path: request.run_dir.join("vsock.sock"),
                token: "a".repeat(64),
            }))
        }

        fn bridge_kind(&self) -> BridgeKind {
            BridgeKind::Unix
        }
    }

    struct FakeVm {
        socket_path: PathBuf,
        token: String,
    }

    impl RunningVmHandle for FakeVm {
        fn auth_token(&self) -> &str {
            &self.token
        }

        fn transport(&self) -> GuestTransport {
            GuestTransport::UnixBridge {
                socket_path: self.socket_path.clone(),
            }
        }

        fn is_running(&mut self) -> bool {
            true
        }
    }

    struct Fixture {
        root: PathBuf,
        pool: VmPool,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            // Not temp_dir(): socket paths have to stay short.
            let root = PathBuf::from(format!("/tmp/fend-pool-{}-{id}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("project")).unwrap();
            let mut pool = VmPool::with_launcher(root.join("state"), Box::new(FakeLauncher));
            // Not the policies of whoever runs the tests.
            pool.set_ceilings(CeilingSource::Files {
                org: root.join("org.toml"),
                user: root.join("user.toml"),
            });
            Self { root, pool }
        }

        fn isolated(&self) -> VmConfig {
            VmConfig {
                isolated: true,
                ..self.config(&[])
            }
        }

        fn bridge(&self, guest_port: u16, name: &str) -> ExtraBridgeSpec {
            ExtraBridgeSpec {
                guest_port,
                host_vsock_port: 7000 + u32::from(guest_port),
                host_unix_sock: self.root.join(name),
            }
        }

        /// A request for a VM that may reach `hosts`.
        fn config(&self, hosts: &[&str]) -> VmConfig {
            VmConfig {
                project: self.root.join("project"),
                runtime_dir: self.root.join("runtime"),
                cache_dir: self.root.join("cache"),
                tools_dir: self.root.join("tools"),
                guest_workspace: "/workspace".to_string(),
                cpus: 1,
                memory_mib: 512,
                network: NetworkMode::Proxy,
                egress_policy: allowing(hosts),
                egress_proxy_sock: None,
                ca_cert_path: None,
                extra_bridges: Vec::new(),
                isolated: false,
                epoch: 0,
            }
        }

        fn ensure(&self, hosts: &[&str]) -> Result<EnsureOutcome, PoolError> {
            self.pool.ensure(self.config(hosts))
        }

        /// The policy that the proxy of a VM applies.
        fn applied_policy(&self, vm_id: &str) -> EgressPolicy {
            let mut state = self.pool.lock();
            let vm = running(state.find_running(vm_id).unwrap()).unwrap();
            vm.egress.as_ref().unwrap().handle.policy()
        }

        #[track_caller]
        fn assert_policy_conflict(&self, hosts: &[&str]) {
            match self.ensure(hosts) {
                Err(PoolError::Conflict { reason, .. }) => {
                    assert!(reason.contains("egress policy"), "{reason}");
                }
                other => panic!("expected a conflict, got {other:?}"),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.pool.shut_down();
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn allowing(hosts: &[&str]) -> EgressPolicy {
        EgressPolicy {
            allow_hosts: hosts
                .iter()
                .map(|host| HostRule::parse(host).unwrap())
                .collect(),
            ..EgressPolicy::default()
        }
    }

    #[test]
    fn active_vms_keep_their_egress_policy() {
        let fixture = Fixture::new();
        let vm = fixture.ensure(&["a.com"]).unwrap();
        // Neither a wider nor a narrower policy may replace it.
        fixture.assert_policy_conflict(&["a.com", "b.com"]);
        fixture.assert_policy_conflict(&[]);
        assert_eq!(fixture.applied_policy(&vm.vm_id), allowing(&["a.com"]));

        // Refused requests are no sessions, and the same policy is shared.
        assert_eq!(fixture.pool.status()[0].active_sessions, 1);
        let shared = fixture.ensure(&["a.com"]).unwrap();
        assert_eq!((shared.vm_id, shared.booted), (vm.vm_id, false));

        // An isolated VM has a policy of its own.
        let isolated = VmConfig {
            isolated: true,
            ..fixture.config(&["b.com"])
        };
        let isolated = fixture.pool.ensure(isolated).unwrap();
        assert_eq!(
            fixture.applied_policy(&isolated.vm_id),
            allowing(&["b.com"])
        );
    }

    #[test]
    fn idle_vms_are_replaced_for_another_egress_policy() {
        let fixture = Fixture::new();
        let old = fixture.ensure(&["a.com"]).unwrap();
        fixture.pool.release(&old.vm_id);

        let new = fixture.ensure(&["b.com"]).unwrap();
        assert!(new.booted);
        assert_ne!(new.vm_id, old.vm_id);
        assert!(!old.run_dir.exists());
        assert_eq!(fixture.pool.status().len(), 1);
        assert_eq!(fixture.applied_policy(&new.vm_id), allowing(&["b.com"]));
    }

    #[test]
    fn synced_policies_are_what_later_requests_are_compared_with() {
        let fixture = Fixture::new();
        let vm = fixture.ensure(&["a.com"]).unwrap();
        let synced = allowing(&["b.com"]);
        fixture.pool.sync_policy(&vm.vm_id, synced.clone()).unwrap();
        assert_eq!(fixture.applied_policy(&vm.vm_id), synced);

        // Must not bring the policy back that the VM was booted with.
        fixture.assert_policy_conflict(&["a.com"]);
        let shared = fixture.ensure(&["b.com"]).unwrap();
        assert_eq!(shared.vm_id, vm.vm_id);
        assert_eq!(fixture.applied_policy(&vm.vm_id), synced);
    }

    #[test]
    fn policies_that_nothing_applies_do_not_matter() {
        let fixture = Fixture::new();
        let external_proxy = fixture.root.join("proxy.sock");
        for (network, egress_proxy_sock) in [
            (NetworkMode::Off, None),
            (NetworkMode::Proxy, Some(external_proxy)),
        ] {
            let request = |hosts: &[&str]| VmConfig {
                network,
                egress_proxy_sock: egress_proxy_sock.clone(),
                ..fixture.config(hosts)
            };
            let first = fixture.pool.ensure(request(&["a.com"])).unwrap();
            let second = fixture.pool.ensure(request(&["b.com"])).unwrap();
            assert_eq!(first.vm_id, second.vm_id);
        }
    }

    #[test]
    fn vms_are_only_shared_if_everything_is_the_same() {
        type Change = fn(&Fixture, &mut VmConfig);
        let changes: [(&str, Change); 9] = [
            ("workspace", |_, c| c.guest_workspace = "/other".to_string()),
            ("runtime", |f, c| c.runtime_dir = f.root.join("runtime2")),
            ("cache", |f, c| c.cache_dir = f.root.join("cache2")),
            ("tools", |f, c| c.tools_dir = f.root.join("tools2")),
            ("1 CPU", |_, c| c.cpus = 2),
            ("512 MiB", |_, c| c.memory_mib = 256),
            ("bridges", |_, c| c.extra_bridges.clear()),
            ("bridges", |f, c| {
                c.extra_bridges.push(f.bridge(3, "c.sock"))
            }),
            ("bridges", |f, c| c.extra_bridges[0] = f.bridge(1, "c.sock")),
        ];
        for (expected, change) in changes {
            let fixture = Fixture::new();
            let config = VmConfig {
                extra_bridges: vec![fixture.bridge(1, "a.sock"), fixture.bridge(2, "b.sock")],
                ..fixture.config(&[])
            };
            let mut changed = config.clone();
            change(&fixture, &mut changed);

            let old = fixture.pool.ensure(config.clone()).unwrap();
            match fixture.pool.ensure(changed.clone()) {
                Err(PoolError::Conflict { reason, .. }) => {
                    assert!(reason.contains(expected), "{reason}");
                }
                other => panic!("{expected}: expected a conflict, got {other:?}"),
            }
            assert!(!fixture.pool.ensure(config).unwrap().booted);

            fixture.pool.release(&old.vm_id);
            fixture.pool.release(&old.vm_id);
            let new = fixture.pool.ensure(changed).unwrap();
            assert!(new.booted, "{expected}");
            assert!(!old.run_dir.exists());
            assert_eq!(fixture.pool.status().len(), 1);
        }
    }

    #[test]
    fn equivalent_requests_share_a_vm() {
        let fixture = Fixture::new();
        let link = fixture.root.join("link");
        std::os::unix::fs::symlink(&fixture.root, &link).unwrap();
        let bridges = [fixture.bridge(1, "a.sock"), fixture.bridge(2, "b.sock")];
        let config = VmConfig {
            // Does not exist yet.
            cache_dir: link.join("new/cache"),
            extra_bridges: bridges.to_vec(),
            ..fixture.config(&[])
        };
        let vm = fixture.pool.ensure(config.clone()).unwrap();

        fs::create_dir_all(fixture.root.join("new/cache")).unwrap();
        let [mut a, b] = bridges;
        a.host_vsock_port += 100;
        let same = VmConfig {
            runtime_dir: link.join("runtime"),
            tools_dir: link.join("tools"),
            extra_bridges: vec![b, a],
            ..config
        };
        assert_eq!(fixture.pool.ensure(same).unwrap().vm_id, vm.vm_id);
    }

    #[test]
    fn isolated_vms_have_a_disposable_cache() {
        let fixture = Fixture::new();
        let shared_cache = fixture.root.join("cache");
        let vm = fixture.pool.ensure(fixture.isolated()).unwrap();
        let cache = vm.run_dir.join("cache");
        let used = fixture.pool.lock().find(&vm.vm_id).unwrap().config.clone();
        assert_eq!(used.cache_dir, cache);
        let mode = fs::metadata(&cache).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(!shared_cache.exists());

        // Some package managers write-protect their caches.
        fs::create_dir(cache.join("module")).unwrap();
        fs::write(cache.join("module/file"), "").unwrap();
        fs::set_permissions(cache.join("module"), fs::Permissions::from_mode(0o500)).unwrap();
        fixture.pool.release(&vm.vm_id);
        assert!(!vm.run_dir.exists());

        // Others keep using the project's cache.
        let vm = fixture.ensure(&[]).unwrap();
        let used = fixture.pool.lock().find(&vm.vm_id).unwrap().config.clone();
        assert_eq!(
            used.cache_dir,
            fs::canonicalize(&fixture.root).unwrap().join("cache")
        );
        assert!(!vm.run_dir.join("cache").exists());
    }

    #[test]
    fn failed_boots_leave_no_sockets_or_caches_behind() {
        let fixture = Fixture::new();
        let config = VmConfig {
            cpus: UNBOOTABLE_CPUS,
            extra_bridges: vec![fixture.bridge(1, "a.sock")],
            ..fixture.isolated()
        };
        let result = fixture.pool.ensure(config);
        assert!(matches!(result, Err(PoolError::Launch(_))), "{result:?}");
        assert!(fixture.pool.status().is_empty());

        let run_dir = fs::read_dir(fixture.root.join("state/vms")).unwrap();
        let run_dir = run_dir.map(|entry| entry.unwrap().path()).next().unwrap();
        let files = fs::read_dir(run_dir).unwrap();
        let names: Vec<_> = files.map(|file| file.unwrap().file_name()).collect();
        assert_eq!(names, [AUDIT_LOG_NAME]);
    }

    #[test]
    fn ceilings_apply_to_new_and_running_vms() {
        let fixture = Fixture::new();
        let vm = fixture.ensure(&["a.com"]).unwrap();
        let assert_refused = |result: Result<(), PoolError>, expected: &str| {
            let error = result.unwrap_err();
            assert!(matches!(error, PoolError::Policy(_)), "{error}");
            assert!(error.to_string().contains(expected), "{error}");
        };
        let ensure = |config| fixture.pool.ensure(config).map(|_| ());

        // Changes take effect immediately, also for VMs that already run.
        let org = "[egress]\nallowed_hosts_ceiling = [\"b.com\"]\n[resources]\nmax_cpus = 1";
        fs::write(fixture.root.join("org.toml"), org).unwrap();
        assert_refused(ensure(fixture.config(&["a.com"])), "a.com");
        let sync = |hosts| fixture.pool.sync_policy(&vm.vm_id, allowing(hosts));
        assert_refused(sync(&["a.com", "b.com"]), "a.com");
        assert_eq!(fixture.applied_policy(&vm.vm_id), allowing(&["a.com"]));
        sync(&["b.com"]).unwrap();

        let base = fixture.config(&["b.com"]);
        let direct = VmConfig {
            network: NetworkMode::Direct,
            ..base.clone()
        };
        assert_refused(ensure(direct), "network mode direct");
        let external_proxy = VmConfig {
            egress_proxy_sock: Some(fixture.root.join("proxy.sock")),
            ..base.clone()
        };
        assert_refused(ensure(external_proxy), "external egress proxy");
        let large = VmConfig {
            cpus: 2,
            isolated: true,
            ..base.clone()
        };
        assert_refused(ensure(large), "2 CPUs");
        ensure(base.clone()).unwrap();

        // Limits that cannot be read are not ignored.
        fs::write(fixture.root.join("user.toml"), "[egres]").unwrap();
        assert_refused(ensure(base), "user.toml");
        assert_refused(sync(&[]), "user.toml");
    }
}
