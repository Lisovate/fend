//! What each subcommand does.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::mem::MaybeUninit;
use std::path::{self, Path, PathBuf};
use std::process::{self, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fend_audit::{
    parse_install_intent, AuditEngine, AuditError, AuditReport, OsvTransport, Severity,
};
use fend_core::client::{ClientError, DaemonClient, PortForward, StagedChanges, VmSession};
use fend_core::doctor::DoctorReport;
use fend_core::ipc::{VmConfig, VmState, VmStats, VmStatus};
use fend_core::policy::{
    inspect_policy, load_policy, ApprovalStore, CeilingSource, LayerKind, NetworkMode,
    PolicyCeilings, PolicyLayer, PolicyOverrides, PolicyPaths, PolicyReport, ProjectApproval,
    ProjectTrust, ResolvedPolicy, BUILTIN_PRESETS,
};
use fend_core::private_dir::ensure_private_dir;
use fend_core::runtime::{prepare_guest_command, PreparedGuestCommand, RuntimePins};
use fend_core::session::{run_attached, SessionConfig};
use fend_core::storage::staged::ChangeKind;
use fend_core::storage::{ExtraShare, StorageMode, DEFAULT_DISK_MIB};
use serde::Serialize;
use serde_json::json;

use crate::audit_flow::{confine_npm, AuditedInstall, InstallHost};
use crate::cli::{
    self, AuditMode, AuditOptions, Command, DaemonAction, ExecOptions, PolicyFlags, PolicyOptions,
    PortMapping, SetupOptions, StagedOptions, Target,
};
use crate::env_file;
use crate::output::{bytes, duration, plural, print, print_json, printable, table, tell};
use crate::paths::{self, HostPaths};
use crate::project;
use crate::setup;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const DEFAULT_CPUS: u32 = 2;
const DEFAULT_MEMORY_MIB: u64 = 2048;

/// Where VMs have the project.
const GUEST_WORKSPACE: &str = "/workspace";
const GUEST_SHELL: &str = "/bin/bash";

/// Tells the guest agent whether to cut a command off from the network.
const NETWORK_MODE_ENV: &str = "FEND_NETWORK_MODE";
const PROJECT_NAME_ENV: &str = "FEND_PROJECT";
const FORWARD_PORTS_ENV: &str = "FEND_FORWARD_PORTS";

/// Host variables that every command gets. Anything that may be a credential or
/// that changes where traffic goes is left out on purpose.
const PASSED_VARIABLES: [&str; 13] = [
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "COLORTERM",
    "NO_COLOR",
    "FORCE_COLOR",
    "EDITOR",
    "VISUAL",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
];

const CLAUDE: &str = "claude";
const CLAUDE_TOKEN_ENV: &str = "CLAUDE_CODE_OAUTH_TOKEN";
const CLAUDE_KEY_ENV: &str = "ANTHROPIC_API_KEY";

/// How long the daemon may take to stop its VMs.
const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(30);

/// Exit code of checks that found something.
const EXIT_FINDINGS: u8 = 1;

/// Returns the exit code.
pub fn run(command: Command) -> Result<u8> {
    match command {
        Command::Help(topic) => print(&cli::help(topic))?,
        Command::Version => print(&format!("fend {}\n", env!("CARGO_PKG_VERSION")))?,
        Command::Run { options, command } => return execute(options, command, false),
        Command::Shell(mut options) => {
            // It is not a package manager, so there is nothing to audit.
            options.audit = AuditMode::Off;
            return execute(options, vec![GUEST_SHELL.to_string()], false);
        }
        Command::Claude { mut options, args } => {
            options.policy.presets.push(CLAUDE.to_string());
            let command = [vec![CLAUDE.to_string()], args].concat();
            return execute(options, command, true);
        }
        Command::Audit(options) => return audit(&AuditEngine::default(), &options),
        Command::Setup(options) => set_up(&options)?,
        Command::Doctor { json } => return doctor(json),
        Command::Status { json } => status(&DaemonClient::from_env(), json)?,
        Command::Diff(options) => return staged(&DaemonClient::from_env(), &options, false),
        Command::Apply(options) => return staged(&DaemonClient::from_env(), &options, true),
        Command::Stop(target) => {
            let stopped = stop(&DaemonClient::from_env(), &target)?;
            print(&format!("stopped {}\n", plural(stopped, "VM")))?;
        }
        Command::Destroy(target) => {
            let paths = HostPaths::from_env()?;
            let (stopped, emptied) = destroy(&DaemonClient::from_env(), &paths, &target)?;
            print(&format!(
                "stopped {} and removed {}\n",
                plural(stopped, "VM"),
                plural(emptied, "package cache")
            ))?;
        }
        Command::Log { workspace, json } => {
            log(&DaemonClient::from_env(), workspace.as_deref(), json)?;
        }
        Command::Policy(options) => show_policy(&options)?,
        Command::ApprovePolicy { workspace } => {
            let workspace = paths::workspace(workspace.as_deref())?;
            let policy_paths = PolicyPaths::for_project(&workspace)?;
            let paths = HostPaths::from_env()?;
            paths.check_workspace(&workspace, &policy_paths.user)?;
            let message = approve_policy(&workspace, &policy_paths, &paths.approvals())?;
            print(&message)?;
        }
        Command::Daemon(action) => daemon(&DaemonClient::from_env(), action)?,
    }
    Ok(0)
}

// ── Running commands ────────────────────────────────────────────────

/// What to do once the VM is up.
enum Work {
    Command(PreparedGuestCommand),
    Install(AuditedInstall, Severity),
}

fn execute(options: ExecOptions, command: Vec<String>, is_claude: bool) -> Result<u8> {
    // Everything that can be wrong with the request comes before the slow parts.
    let workspace = paths::workspace(options.workspace.as_deref())?;
    let paths = HostPaths::from_env()?;
    let policy_paths = PolicyPaths::for_project(&workspace)?;
    paths.check_workspace(&workspace, &policy_paths.user)?;
    let policy = resolve_policy(&policy_paths, &options, &paths.approvals())?;
    let (cpus, memory_mib) = resources(&policy)?;
    let (storage_mode, disk_mib) = storage(&options.policy, &policy);
    ceilings(&policy_paths)?
        .check_storage(storage_mode, disk_mib)
        .map_err(|error| format!("{error}; choose one with --storage"))?;
    let rootfs_path = options.rootfs.as_deref().map(rootfs_image).transpose()?;
    let extra_shares = extra_shares(&options.ro_shares)?;
    let pins = project::load_runtime_pins(&workspace)?;
    let forward_ports = match options.forward_ports {
        Some(forward_ports) => forward_ports,
        None => parse_flag(FORWARD_PORTS_ENV, env::var_os(FORWARD_PORTS_ENV).as_deref())?,
    };
    let egress_proxy_sock = absolute(options.egress_proxy_sock.as_deref())?;
    let ca_cert_path = absolute(options.ca_cert.as_deref())?;

    let host_var = |name: &str| env::var(name).ok().filter(|value| !value.is_empty());
    let mut env = guest_env(host_var, env_file::load(&options.env_files)?);
    if is_claude {
        add_claude_credentials(&mut env, host_var, keychain_token);
    }
    let project_name = workspace.file_name().unwrap_or_default().to_string_lossy();
    env.insert(PROJECT_NAME_ENV.to_string(), project_name.into_owned());
    env.insert(
        NETWORK_MODE_ENV.to_string(),
        policy.network.as_str().to_string(),
    );

    let intent = parse_install_intent(&command);
    let install = match (&intent, options.audit) {
        (Some(intent), AuditMode::Enforce(threshold)) => {
            confine_npm(&mut env);
            Some((AuditedInstall::new(intent, storage_mode)?, threshold))
        }
        _ => None,
    };

    policy.notes.iter().for_each(|note| tell(note));
    let implicit_setup = SetupOptions {
        verbose: true,
        skip_claude: !is_claude,
        ..SetupOptions::default()
    };
    setup::ensure_runtime(&paths, &implicit_setup)?;
    let issues = setup::launch_issues(&paths, policy.network);
    if !issues.is_empty() {
        return Err(format!("this machine cannot run the VM:\n{}", issues.join("\n")).into());
    }
    fs::create_dir_all(&paths.tools_dir)
        .map_err(|error| format!("{}: {error}", paths.tools_dir.display()))?;
    let cache_dir = paths.project_cache(&workspace);
    ensure_private_dir(&cache_dir).map_err(|error| format!("{}: {error}", cache_dir.display()))?;

    let prepare =
        |command: &[String]| prepare_guest_command(command, &workspace, &paths.tools_dir, &pins);
    let work = match install {
        Some((install, threshold)) => {
            // Downloads npm if necessary. Its commands are prepared one by one.
            prepare(&command[..1])?;
            Work::Install(install, threshold)
        }
        None => Work::Command(prepare(&command)?),
    };

    let client = DaemonClient::from_env();
    client.ensure_running()?;
    let vm = client.ensure_vm(VmConfig {
        project: workspace.clone(),
        runtime_dir: paths.runtime_dir.clone(),
        cache_dir,
        tools_dir: paths.tools_dir.clone(),
        guest_workspace: GUEST_WORKSPACE.to_string(),
        cpus,
        memory_mib,
        network: policy.network,
        egress_policy: policy.egress.clone(),
        egress_proxy_sock: egress_proxy_sock.clone(),
        ca_cert_path,
        extra_bridges: Vec::new(),
        storage_mode,
        disk_mib,
        rootfs_path,
        extra_shares,
        isolated: options.isolated,
        epoch: unix_time(),
    })?;
    // The ports stay open until the command is done.
    let _forwards = options
        .port_mappings
        .iter()
        .map(|mapping| forward_port(&client, &vm.vm_id, *mapping))
        .collect::<Result<Vec<_>>>()?;
    let mut sandbox = Sandbox {
        vm,
        workspace: &workspace,
        tools_dir: &paths.tools_dir,
        pins: &pins,
        env,
        start_timeout: options.start_timeout,
        forward_ports,
    };
    let result = match &work {
        Work::Command(command) => sandbox.attach(command),
        Work::Install(install, threshold) => install
            .run(*threshold, &mut sandbox)
            .map_err(|error| error.into()),
    };
    // Also after a failure, as the command may have run until then.
    tell_about_planted_files(&client, Some(&workspace));
    let code = result?;

    if code != 0 && intent.is_some() && egress_proxy_sock.is_none() {
        hint_at_registry(&policy);
    }
    Ok(exit_code(code))
}

/// A VM that stays in use while this exists.
struct Sandbox<'a> {
    vm: VmSession,
    workspace: &'a Path,
    tools_dir: &'a Path,
    pins: &'a RuntimePins,
    env: BTreeMap<String, String>,
    start_timeout: Duration,
    forward_ports: bool,
}

impl Sandbox<'_> {
    fn attach(&self, prepared: &PreparedGuestCommand) -> Result<i32> {
        let mut env = self.env.clone();
        env.extend(prepared.env.clone());
        let config = SessionConfig {
            command: prepared.command.clone(),
            cwd: GUEST_WORKSPACE.to_string(),
            env,
            timeout: self.start_timeout,
        };
        Ok(run_attached(&self.vm.guest, &config, self.forward_ports)?.exit_code)
    }
}

impl InstallHost for Sandbox<'_> {
    fn run(&mut self, command: &[String]) -> Result<i32> {
        let prepared = prepare_guest_command(command, self.workspace, self.tools_dir, self.pins)?;
        self.attach(&prepared)
    }

    fn audit(&mut self) -> std::result::Result<AuditReport, AuditError> {
        AuditEngine::default().audit_installed(self.workspace)
    }

    fn tell(&mut self, message: &str) {
        tell(message);
    }
}

/// Codes that a process cannot have must not turn into success.
fn exit_code(code: i32) -> u8 {
    match code {
        0 => 0,
        code => u8::try_from(code).unwrap_or(1),
    }
}

fn hint_at_registry(policy: &ResolvedPolicy) {
    const REGISTRY: &str = "registry.npmjs.org";
    if policy.network == NetworkMode::Off {
        tell("the network is off, so packages cannot be downloaded");
    } else if policy.network == NetworkMode::Proxy
        && !policy.egress.evaluate(REGISTRY, 443, false).is_allowed()
    {
        tell(&format!(
            "{REGISTRY} is not an allowed host; `--preset npm` allows it"
        ));
    }
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or(0)
}

/// The daemon has a different working directory.
fn absolute(path: Option<&Path>) -> io::Result<Option<PathBuf>> {
    path.map(path::absolute).transpose()
}

fn rootfs_image(path: &Path) -> Result<PathBuf> {
    let failed = |error: io::Error| format!("--rootfs {}: {error}", path.display());
    let real = path.canonicalize().map_err(failed)?;
    if !real.is_file() {
        return Err(format!("--rootfs {} is not a file", path.display()).into());
    }
    Ok(real)
}

/// Shares with real paths, sorted by their tags.
fn extra_shares(shares: &[ExtraShare]) -> Result<Vec<ExtraShare>> {
    let shares = shares.iter().map(|share| {
        Ok(ExtraShare {
            tag: share.tag.clone(),
            host_path: path::absolute(&share.host_path)?,
        })
    });
    let shares = shares.collect::<io::Result<Vec<_>>>()?;
    Ok(ExtraShare::normalize(&shares).map_err(|error| format!("--ro-share: {error}"))?)
}

fn forward_port(client: &DaemonClient, vm_id: &str, mapping: PortMapping) -> Result<PortForward> {
    let PortMapping { guest, host } = mapping;
    let forward = client
        .forward_port(vm_id, guest, host)
        .map_err(|error| format!("cannot forward port {guest} of the VM: {error}"))?;
    tell(&format!(
        "port {guest} of the VM is available on 127.0.0.1:{}",
        forward.host_port
    ));
    Ok(forward)
}

fn parse_flag(name: &str, value: Option<&OsStr>) -> Result<bool> {
    match value.unwrap_or_default().to_str() {
        Some("" | "0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        _ => Err(format!("${name} must be 1, true, 0 or false").into()),
    }
}

// ── Environment of the command ──────────────────────────────────────

fn guest_env(
    host_var: impl Fn(&str) -> Option<String>,
    from_files: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let passed = PASSED_VARIABLES
        .into_iter()
        .filter_map(|name| Some((name.to_string(), host_var(name)?)));
    let mut env: BTreeMap<_, _> = passed.collect();
    env.extend(from_files);
    env
}

/// Credentials from an env file take precedence, as the user picked it for this
/// command.
fn add_claude_credentials(
    env: &mut BTreeMap<String, String>,
    host_var: impl Fn(&str) -> Option<String>,
    keychain_token: impl FnOnce() -> Option<String>,
) {
    let names = [CLAUDE_TOKEN_ENV, CLAUDE_KEY_ENV];
    if names.iter().any(|name| env.contains_key(*name)) {
        return;
    }
    let credential = names
        .into_iter()
        .find_map(|name| Some((name, host_var(name)?)))
        .or_else(|| Some((CLAUDE_TOKEN_ENV, keychain_token()?)));
    match credential {
        Some((name, value)) => {
            env.insert(name.to_string(), value);
        }
        None => tell(&format!(
            "no login for Claude Code found; set ${CLAUDE_TOKEN_ENV} or ${CLAUDE_KEY_ENV}"
        )),
    }
}

/// The login that Claude Code keeps on macOS.
fn keychain_token() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let output = process::Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", "Claude Code-credentials"])
        .arg("-w")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    parse_keychain_entry(&output.stdout).filter(|_| output.status.success())
}

fn parse_keychain_entry(entry: &[u8]) -> Option<String> {
    let entry: serde_json::Value = serde_json::from_slice(entry).ok()?;
    let token = entry["claudeAiOauth"]["accessToken"].as_str()?;
    Some(token.to_string()).filter(|token| !token.is_empty())
}

// ── Policy ──────────────────────────────────────────────────────────

fn overrides(flags: &PolicyFlags) -> PolicyOverrides {
    PolicyOverrides {
        cpus: flags.cpus.map(u32::from),
        memory_mib: flags.memory_mib.map(u64::from),
        disk_mib: flags.disk_mib,
        network: flags.network,
        presets: flags.presets.clone(),
        allow_hosts: flags.allow_hosts.clone(),
        deny_hosts: flags.deny_hosts.clone(),
        ..PolicyOverrides::default()
    }
}

fn project_trust<'a>(flags: &PolicyFlags, approvals: &'a ApprovalStore) -> ProjectTrust<'a> {
    if flags.trust_project_policy {
        ProjectTrust::Always
    } else {
        ProjectTrust::IfApproved(approvals)
    }
}

fn resolve_policy(
    paths: &PolicyPaths,
    options: &ExecOptions,
    approvals: &ApprovalStore,
) -> Result<ResolvedPolicy> {
    let mut overrides = overrides(&options.policy);
    let trust = project_trust(&options.policy, approvals);
    if options.egress_proxy_sock.is_none() {
        return Ok(load_policy(paths, &overrides, trust)?);
    }

    overrides.network = Some(NetworkMode::Proxy);
    let policy = load_policy(paths, &overrides, trust)?;
    if policy.network != NetworkMode::Proxy {
        let mode = policy.network.as_str();
        return Err(format!("--egress-proxy-sock is not possible in network mode {mode}").into());
    }
    // Another proxy does not know these limits, so they would silently be gone.
    for path in [&paths.org, &paths.user] {
        if limits_hosts(&PolicyLayer::load(path, LayerKind::Ceiling)?) {
            return Err(format!(
                "--egress-proxy-sock is not possible, because {} limits which hosts are allowed, \
                 and only the built-in proxy enforces that",
                path.display()
            )
            .into());
        }
    }
    Ok(policy)
}

/// Whether this layer has rules that apply whatever else is requested.
fn limits_hosts(ceiling: &PolicyLayer) -> bool {
    let flags = [
        ceiling.allow_raw_ips,
        ceiling.allow_private_ips,
        ceiling.allow_plain_http,
    ];
    !ceiling.deny_hosts.is_empty()
        || ceiling.allowed_presets.is_some()
        || ceiling.allowed_hosts_ceiling.is_some()
        || flags.contains(&Some(false))
}

/// CPUs, and memory in MiB.
fn resources(policy: &ResolvedPolicy) -> Result<(u16, u32)> {
    let cpus = policy.cpus_or(DEFAULT_CPUS);
    let memory = policy.memory_mib_or(DEFAULT_MEMORY_MIB);
    Ok((
        u16::try_from(cpus).map_err(|_| format!("a VM cannot have {cpus} CPUs"))?,
        u32::try_from(memory).map_err(|_| format!("a VM cannot have {memory} MiB of memory"))?,
    ))
}

/// The storage mode, and the size of the disk in MiB, which is 0 without one.
fn storage(flags: &PolicyFlags, policy: &ResolvedPolicy) -> (StorageMode, u64) {
    let mode = flags.storage.unwrap_or_default();
    let disk_mib = mode.effective_disk_mib(policy.disk_mib_or(DEFAULT_DISK_MIB));
    (mode, disk_mib)
}

fn describe_storage(mode: StorageMode, disk_mib: u64) -> String {
    let name = mode.as_str();
    if mode.uses_disk() {
        format!("{name} ({disk_mib} MiB)")
    } else {
        name.to_string()
    }
}

fn ceilings(paths: &PolicyPaths) -> Result<PolicyCeilings> {
    let source = CeilingSource::Files {
        org: paths.org.clone(),
        user: paths.user.clone(),
    };
    Ok(source.load()?)
}

/// What no VM can exceed, whatever is requested.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct Limits {
    max_cpus: Option<u32>,
    max_memory_mib: Option<u64>,
    max_disk_mib: Option<u64>,
    max_vms: Option<usize>,
    allowed_storage_modes: Vec<StorageMode>,
}

impl Limits {
    fn new(ceilings: &PolicyCeilings) -> Self {
        fn lowest<T: Ord>(limits: [Option<T>; 2]) -> Option<T> {
            limits.into_iter().flatten().min()
        }
        let (org, user) = (&ceilings.org, &ceilings.user);
        Self {
            max_cpus: lowest([org.max_cpus, user.max_cpus]),
            max_memory_mib: lowest([org.max_memory_mib, user.max_memory_mib]),
            max_disk_mib: lowest([org.max_disk_mib, user.max_disk_mib]),
            max_vms: ceilings.max_vms(),
            allowed_storage_modes: ceilings.allowed_storage_modes(),
        }
    }

    /// Only the limits that exist.
    fn rows(&self) -> Vec<[String; 2]> {
        let mut limits = Vec::new();
        limits.extend(self.max_cpus.map(|max| format!("{max} CPUs per VM")));
        let memory = self.max_memory_mib;
        limits.extend(memory.map(|max| format!("{max} MiB of memory per VM")));
        let disk = self.max_disk_mib;
        limits.extend(disk.map(|max| format!("{max} MiB of disk per VM")));
        limits.extend(self.max_vms.map(|max| format!("{max} VMs at a time")));
        let mut limits: Vec<_> = limits.iter().map(|l| format!("at most {l}")).collect();

        let modes = &self.allowed_storage_modes;
        if modes.is_empty() {
            limits.push("no storage mode is allowed".to_string());
        } else if modes.len() < StorageMode::ALL.len() {
            let names: Vec<_> = modes.iter().map(|mode| mode.as_str()).collect();
            limits.push(format!("only storage mode {}", names.join(" or ")));
        }
        let rows = limits.into_iter();
        rows.map(|limit| ["limit".to_string(), limit]).collect()
    }
}

fn show_policy(options: &PolicyOptions) -> Result<()> {
    if options.list_presets {
        return list_presets(options.json);
    }
    let workspace = paths::workspace(options.workspace.as_deref())?;
    let paths = PolicyPaths::for_project(&workspace)?;
    let approvals = HostPaths::from_env()?.approvals();
    let trust = project_trust(&options.policy, &approvals);
    let report = inspect_policy(&paths, &overrides(&options.policy), trust)?;
    let policy = &report.policy;
    let (cpus, memory_mib) = resources(policy)?;
    let (storage_mode, disk_mib) = storage(&options.policy, policy);
    let limits = Limits::new(&ceilings(&paths)?);
    let is_storage_allowed = limits.allowed_storage_modes.contains(&storage_mode);
    if options.json {
        return Ok(print_json(&json!({
            "workspace": workspace.to_string_lossy(),
            "network": policy.network,
            "egress": policy.egress,
            "cpus": cpus,
            "memory_mib": memory_mib,
            "storage_mode": storage_mode,
            "storage_allowed": is_storage_allowed,
            "disk_mib": disk_mib,
            "limits": limits,
            "project": {
                "approval": report.approval.as_str(),
                "presets": report.grants.presets,
                "allow_hosts": report.grants.allow_hosts,
                "sha256": report.project_sha256,
            },
            "notes": policy.notes,
        }))?);
    }
    let mut storage = describe_storage(storage_mode, disk_mib);
    if !is_storage_allowed {
        storage.push_str(", NOT ALLOWED, so commands will fail; choose another with --storage");
    }
    let mut rows = vec![
        ["workspace".to_string(), workspace.display().to_string()],
        ["network".to_string(), describe_network(policy.network)],
        ["cpus".to_string(), cpus.to_string()],
        ["memory".to_string(), format!("{memory_mib} MiB")],
        ["storage".to_string(), storage],
    ];
    rows.extend(limits.rows());
    rows.extend(approval_rows(&report));
    if policy.network == NetworkMode::Proxy {
        rows.extend(egress_rows(policy));
    }
    rows.extend(policy.notes.iter().map(|n| ["note".to_string(), n.clone()]));
    let rows: Vec<Vec<String>> = rows.into_iter().map(Vec::from).collect();
    Ok(print(&table(&rows))?)
}

/// What the project asks for, and whether it gets it.
fn approval_rows(report: &PolicyReport) -> Vec<[String; 2]> {
    let status = match report.approval {
        ProjectApproval::NotNeeded => "asks for no network access",
        ProjectApproval::Approved => "approved",
        ProjectApproval::Trusted => "trusted because of --trust-project-policy",
        ProjectApproval::NotApproved => {
            "NOT APPROVED, so commands will fail; see `fend policy approve`"
        }
    };
    let mut rows = vec![["project".to_string(), status.to_string()]];
    if report.approval == ProjectApproval::NotApproved {
        let grants = report.grants.to_string();
        rows.extend(
            grants
                .lines()
                .map(|grant| ["not approved".to_string(), grant.trim().to_string()]),
        );
    }
    rows
}

/// Returns what to tell the user.
fn approve_policy(
    workspace: &Path,
    paths: &PolicyPaths,
    approvals: &ApprovalStore,
) -> Result<String> {
    let report = inspect_policy(paths, &PolicyOverrides::default(), ProjectTrust::Always)?;
    let name = printable(&workspace.display().to_string());
    let sha256 = match &report.project_sha256 {
        Some(sha256) if !report.grants.is_empty() => sha256,
        _ => {
            return Ok(format!(
                "{name} asks for no network access, so there is nothing to approve\n"
            ));
        }
    };
    let failed = |error| format!("{}: {error}", approvals.dir().display());
    approvals.approve(workspace, sha256).map_err(failed)?;

    let mut message = format!("approved for {name}:\n");
    for grant in report.grants.to_string().lines() {
        message.push_str(&format!("{}\n", printable(grant)));
    }
    if report.policy.egress.allow_plain_http {
        message.push_str("  unencrypted HTTP to these hosts\n");
    }
    for note in &report.policy.notes {
        message.push_str(&format!("note: {}\n", printable(note)));
    }
    message.push_str("This is valid until its .fend.toml changes.\n");
    Ok(message)
}

fn describe_network(mode: NetworkMode) -> String {
    let meaning = match mode {
        NetworkMode::Off => "nothing can be reached",
        NetworkMode::Proxy => "only allowed hosts can be reached",
        NetworkMode::Direct => "everything can be reached",
    };
    format!("{} ({meaning})", mode.as_str())
}

fn egress_rows(policy: &ResolvedPolicy) -> Vec<[String; 2]> {
    let egress = &policy.egress;
    let mut rows = Vec::new();
    for (label, rules) in [("allow", &egress.allow_hosts), ("deny", &egress.deny_hosts)] {
        rows.extend(rules.iter().map(|r| [label.to_string(), r.to_string()]));
    }
    if egress.allow_hosts.is_empty() {
        rows.push(["allow".to_string(), "no hosts".to_string()]);
    }
    for (is_on, meaning) in [
        (egress.allow_raw_ips, "IP addresses instead of host names"),
        (egress.allow_private_ips, "hosts in private networks"),
        (egress.allow_plain_http, "unencrypted HTTP"),
    ] {
        if is_on {
            rows.push(["allow".to_string(), meaning.to_string()]);
        }
    }
    rows
}

fn list_presets(as_json: bool) -> Result<()> {
    if as_json {
        let presets: BTreeMap<_, _> = BUILTIN_PRESETS.iter().map(|p| (p.name, p.hosts)).collect();
        return Ok(print_json(&presets)?);
    }
    let mut rows = Vec::new();
    for preset in BUILTIN_PRESETS {
        let hosts = match preset.forced_mode() {
            Some(mode) => format!("(network mode {})", mode.as_str()),
            None => preset.hosts.join(", "),
        };
        rows.push(vec![preset.name.to_string(), hosts]);
    }
    Ok(print(&table(&rows))?)
}

// ── Audit, setup and doctor ─────────────────────────────────────────

fn audit<T: OsvTransport>(engine: &AuditEngine<T>, options: &AuditOptions) -> Result<u8> {
    let path = options.path.as_deref().unwrap_or(Path::new("."));
    let metadata = fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let report = if metadata.is_dir() {
        engine.audit_directory(path)
    } else {
        engine.audit_lockfile(path)
    };
    let report = report.map_err(|error| format!("the audit could not be completed: {error}"))?;
    let text = if options.json {
        report.to_json()
    } else {
        report.to_string()
    };
    print(&format!("{}\n", text.trim_end()))?;
    Ok(if report.passes_threshold(options.threshold) {
        0
    } else {
        EXIT_FINDINGS
    })
}

fn set_up(options: &SetupOptions) -> Result<()> {
    let paths = HostPaths::from_env()?;
    let state = if setup::ensure_runtime(&paths, options)? {
        "prepared"
    } else {
        "already there"
    };
    let dir = paths.runtime_dir.display().to_string();
    let message = format!("the VM's system files are {state} in {}\n", printable(&dir));
    Ok(print(&message)?)
}

fn doctor(as_json: bool) -> Result<u8> {
    let report = setup::doctor(&HostPaths::from_env()?);
    if as_json {
        let fields: BTreeMap<_, _> = report.fields.iter().cloned().collect();
        print_json(&json!({
            "ok": report.issues.is_empty(),
            "fields": fields,
            "issues": report.issues,
        }))?;
    } else {
        print(&render_doctor_report(&report))?;
    }
    Ok(if report.issues.is_empty() {
        0
    } else {
        EXIT_FINDINGS
    })
}

fn render_doctor_report(report: &DoctorReport) -> String {
    let fields = report.fields.iter();
    let rows: Vec<_> = fields
        .map(|(name, value)| vec![format!("  {name}"), value.clone()])
        .collect();
    let mut text = format!("{}\n{}\n", report.title, table(&rows));
    if report.issues.is_empty() {
        text.push_str(&format!("{}\n", report.ok_message));
    } else {
        text.push_str("issues\n");
        for issue in &report.issues {
            text.push_str(&format!("  - {}\n", printable(issue)));
        }
    }
    text
}

// ── VMs and the daemon ──────────────────────────────────────────────

/// Without a daemon there are no VMs, and no reason to start one.
fn if_running<T: Default>(result: std::result::Result<T, ClientError>) -> Result<T> {
    match result {
        Err(ClientError::NotRunning(_)) => Ok(T::default()),
        result => Ok(result?),
    }
}

/// The path under which the daemon and the cache know a project, which may have
/// been deleted since.
fn project_path(given: Option<&Path>) -> Result<PathBuf> {
    match given {
        Some(path) if fs::symlink_metadata(path).is_err() => Ok(path::absolute(path)?),
        given => Ok(paths::workspace(given)?),
    }
}

/// `None` stands for all projects.
fn target_project(target: &Target) -> Result<Option<PathBuf>> {
    match target {
        Target::CurrentDir => project_path(None).map(Some),
        Target::Workspace(path) => project_path(Some(path)).map(Some),
        Target::All => Ok(None),
    }
}

fn status(client: &DaemonClient, as_json: bool) -> Result<()> {
    let vms = if_running(client.status())?;
    if as_json {
        return Ok(print_json(&vms)?);
    }
    let mut text = render_status(&vms);
    // The VMs are worth knowing even if a policy cannot be read.
    match CeilingSource::System.load() {
        Ok(ceilings) => text.push_str(&render_limits(&Limits::new(&ceilings))),
        Err(error) => tell(&error.to_string()),
    }
    Ok(print(&text)?)
}

fn render_limits(limits: &Limits) -> String {
    let rows: Vec<Vec<String>> = limits.rows().into_iter().map(Vec::from).collect();
    if rows.is_empty() {
        return String::new();
    }
    format!("\n{}", table(&rows))
}

fn render_status(vms: &[VmStatus]) -> String {
    if vms.is_empty() {
        return "no VMs are running\n".to_string();
    }
    let header = [
        "VM", "STATE", "NETWORK", "CPUS", "MEMORY", "STORAGE", "UPTIME", "IN USE", "PROJECT",
    ];
    let mut rows = vec![header.map(str::to_string).to_vec()];
    for vm in vms {
        let state = match vm.state {
            VmState::Booting => "booting",
            VmState::Running => "running",
            VmState::Exited => "exited",
        };
        let usage = match vm.active_sessions {
            0 => format!("idle {}", duration(vm.idle_secs)),
            count => plural(count, "session"),
        };
        let isolated = if vm.isolated { " (isolated)" } else { "" };
        rows.push(vec![
            vm.vm_id.clone(),
            state.to_string(),
            vm.network.as_str().to_string(),
            vm.cpus.to_string(),
            format!("{} MiB", vm.memory_mib),
            describe_storage(vm.storage_mode, vm.disk_mib),
            duration(vm.uptime_secs),
            usage,
            format!("{}{isolated}", vm.project.display()),
        ]);
    }
    table(&rows)
}

/// Show the staged changes of a project's VM, or apply them. Returns the exit code.
fn staged(client: &DaemonClient, options: &StagedOptions, apply: bool) -> Result<u8> {
    let project = project_path(options.workspace.as_deref())?;
    let vm_id = options.vm_id.as_deref();
    let result = if apply {
        client.staged_apply(vm_id, Some(&project))
    } else {
        client.staged_diff(vm_id, Some(&project))
    };
    let staged = match result {
        Err(ClientError::NotRunning(_)) => {
            return Err("no VMs are running, so there are no staged changes".into());
        }
        result => result?,
    };
    if options.json {
        print_json(&json!({
            "vm_id": staged.vm_id,
            "project": staged.project.to_string_lossy(),
            "changes": staged.changes,
        }))?;
    } else {
        print(&render_staged(&staged, apply))?;
    }
    Ok(if apply && count_blocked(&staged) > 0 {
        EXIT_FINDINGS
    } else {
        0
    })
}

fn count_blocked(staged: &StagedChanges) -> usize {
    let kinds = staged.changes.iter().map(|change| change.kind);
    kinds.filter(|kind| *kind == ChangeKind::Blocked).count()
}

fn render_staged(staged: &StagedChanges, applied: bool) -> String {
    let project = printable(&staged.project.display().to_string());
    if staged.changes.is_empty() {
        return format!("{} has no staged changes for {project}\n", staged.vm_id);
    }
    let changes = staged.changes.iter();
    let rows: Vec<_> = changes
        .map(|change| {
            vec![
                change.kind.as_str().to_string(),
                change.path.clone(),
                change.detail.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let blocked = count_blocked(staged);
    let possible = staged.changes.len() - blocked;
    let mut text = format!("{}\n", table(&rows));
    text.push_str(&match (possible, applied) {
        (0, _) => format!("nothing can be applied to {project}\n"),
        (_, true) => format!("applied {} to {project}\n", plural(possible, "change")),
        (_, false) => format!(
            "{} for {project}, which `fend apply` makes there\n",
            plural(possible, "change")
        ),
    });
    if blocked > 0 {
        text.push_str(&format!("blocked {}\n", plural(blocked, "change")));
    }
    text
}

/// Sandboxes with direct access can create files in a project that act on this
/// host. Have the daemon move them away, and say what it found. `None` stands for
/// all projects.
fn tell_about_planted_files(client: &DaemonClient, project: Option<&Path>) {
    for warning in planted_files(client, project) {
        tell(&warning);
    }
}

fn planted_files(client: &DaemonClient, project: Option<&Path>) -> Vec<String> {
    match client.check_workspace(project) {
        Ok(warnings) => warnings,
        Err(ClientError::NotRunning(_)) => Vec::new(),
        // Must neither go unnoticed nor hide how the command ended.
        Err(error) => vec![format!(
            "cannot check whether the sandbox created a .git or .fend.toml in the project: {error}"
        )],
    }
}

fn stop(client: &DaemonClient, target: &Target) -> Result<usize> {
    let project = target_project(target)?;
    let stopped = client.stop(None, project.as_deref());
    tell_about_planted_files(client, project.as_deref());
    if_running(stopped)
}

/// Returns how many VMs were stopped and how many caches were removed.
fn destroy(client: &DaemonClient, paths: &HostPaths, target: &Target) -> Result<(usize, usize)> {
    let project = target_project(target)?;
    // Also makes sure that no other VM uses the caches of those that are up.
    let stopped = client.destroy(None, project.as_deref(), true);
    tell_about_planted_files(client, project.as_deref());
    let stopped = if_running(stopped)?;
    // The daemon knows nothing about caches of VMs that are gone.
    let caches = match &project {
        Some(project) => vec![paths.project_cache(project)],
        None => project_caches(&paths.cache_dir)?,
    };
    let mut removed = 0;
    for cache in caches {
        let result = remove_cache(&cache);
        removed += usize::from(result.map_err(|e| format!("{}: {e}", cache.display()))?);
    }
    Ok((stopped, removed))
}

/// Only what [`HostPaths::project_cache`] names: `$FEND_CACHE_DIR` may contain
/// other files.
fn project_caches(cache_dir: &Path) -> Result<Vec<PathBuf>> {
    let failed = |error: io::Error| format!("{}: {error}", cache_dir.display());
    let entries = match fs::read_dir(cache_dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries.map_err(failed)?,
    };
    let mut caches = Vec::new();
    for entry in entries {
        let path = entry.map_err(failed)?.path();
        if path.file_name().is_some_and(is_project_id) {
            caches.push(path);
        }
    }
    Ok(caches)
}

fn is_project_id(name: &OsStr) -> bool {
    let name = name.as_encoded_bytes();
    let is_digit = |byte: &u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    name.len() == 32 && name.iter().all(is_digit)
}

/// False if there is none. VMs control the content, so symlinks are not
/// followed.
fn remove_cache(dir: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Ok(metadata) if !metadata.is_dir() => {
            return Err(io::Error::other("not a directory"));
        }
        metadata => metadata?,
    };
    fs::remove_dir_all(dir)?;
    Ok(true)
}

fn log(client: &DaemonClient, workspace: Option<&Path>, as_json: bool) -> Result<()> {
    let mut vms = if_running(client.stats(None))?;
    if workspace.is_some() {
        let project = project_path(workspace)?;
        vms.retain(|vm| vm.project == project);
    }
    if as_json {
        return Ok(print_json(&vms)?);
    }
    Ok(print(&render_log(&vms))?)
}

fn render_log(vms: &[VmStats]) -> String {
    if vms.is_empty() {
        return "no VMs are running\n".to_string();
    }
    let sections: Vec<String> = vms.iter().map(render_vm_log).collect();
    sections.join("\n")
}

fn render_vm_log(vm: &VmStats) -> String {
    let project = printable(&vm.project.display().to_string());
    let mut text = format!("{} {project}\n", vm.vm_id);
    let Some(stats) = &vm.egress_stats else {
        let mode = vm.network.as_str();
        text.push_str(&format!("  nothing is recorded in network mode {mode}\n"));
        return text;
    };
    text.push_str(&format!(
        "  {}: {} allowed, {} denied, {} failed; {} received, {} sent\n",
        plural(
            usize::try_from(stats.total_connections).unwrap_or(usize::MAX),
            "connection"
        ),
        stats.allowed,
        stats.denied,
        stats.errors,
        bytes(stats.bytes_in),
        bytes(stats.bytes_out),
    ));
    let events = vm.recent_egress_events.iter();
    let rows: Vec<_> = events
        .map(|event| {
            let host = match event.host.as_str() {
                "" => "-".to_string(),
                host => format!("{host}:{}", event.port),
            };
            vec![
                format!("  {}", local_time(event.timestamp_ms)),
                event.decision.as_str().to_string(),
                event.method.clone(),
                host,
                event.reason.clone(),
            ]
        })
        .collect();
    text.push_str(&table(&rows));
    text
}

fn local_time(timestamp_ms: u64) -> String {
    let Ok(seconds) = libc::time_t::try_from(timestamp_ms / 1000) else {
        return "-".to_string();
    };
    let mut time = MaybeUninit::<libc::tm>::uninit();
    // SAFETY: both pointers are valid for the duration of the call.
    if unsafe { libc::localtime_r(&seconds, time.as_mut_ptr()) }.is_null() {
        return "-".to_string();
    }
    // SAFETY: localtime_r() succeeded, so it has filled in `time`.
    let time = unsafe { time.assume_init() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        i64::from(time.tm_year) + 1900,
        time.tm_mon + 1,
        time.tm_mday,
        time.tm_hour,
        time.tm_min,
        time.tm_sec
    )
}

fn daemon(client: &DaemonClient, action: DaemonAction) -> Result<()> {
    let socket = printable(&client.socket_path().display().to_string());
    let message = match action {
        DaemonAction::Start => {
            client.ensure_running()?;
            format!("fend-daemon is running on {socket}")
        }
        DaemonAction::Stop => {
            // First the VMs, as the daemon forgets its warnings when it stops. If
            // this fails, shutting down stops them.
            if client.stop(None, None).is_ok() {
                tell_about_planted_files(client, None);
            }
            match client.shutdown() {
                Err(ClientError::NotRunning(_)) => "fend-daemon is not running".to_string(),
                result => {
                    result?;
                    wait_for_removal(client.socket_path(), DAEMON_STOP_TIMEOUT)?;
                    "fend-daemon has stopped".to_string()
                }
            }
        }
        DaemonAction::Status => match client.status() {
            Err(ClientError::NotRunning(_)) => "fend-daemon is not running".to_string(),
            vms => {
                let vms = plural(vms?.len(), "VM");
                format!("fend-daemon is running on {socket} with {vms}")
            }
        },
    };
    Ok(print(&format!("{message}\n"))?)
}

/// The daemon removes its socket after it has stopped all VMs.
fn wait_for_removal(socket: &Path, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    while fs::symlink_metadata(socket).is_ok() {
        if start.elapsed() >= timeout {
            let seconds = timeout.as_secs();
            return Err(format!("fend-daemon is still stopping its VMs after {seconds}s").into());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{osv_engine, TempDir, LOCKFILE};
    use fend_core::egress::{AuditDecision, EgressAuditEvent, EgressStats};
    use fend_core::ipc::{self, Request, Response};
    use fend_core::storage::staged::StagedChange;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    fn strings(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        let pairs = pairs.iter();
        pairs.map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn lookup<'a>(vars: &'a [(&str, &str)]) -> impl Fn(&str) -> Option<String> + 'a {
        |name| strings(vars).remove(name)
    }

    fn host_paths(dir: &TempDir) -> HostPaths {
        HostPaths {
            home: dir.path().to_path_buf(),
            runtime_dir: dir.path().join("runtime"),
            tools_dir: dir.path().join("tools"),
            cache_dir: dir.path().join("cache"),
        }
    }

    /// Nothing listens on its socket.
    fn no_daemon(dir: &TempDir) -> DaemonClient {
        DaemonClient::new(dir.path().join("daemon.sock"), dir.path())
    }

    fn policy_paths(dir: &TempDir) -> PolicyPaths {
        PolicyPaths {
            org: dir.path().join("org.toml"),
            user: dir.path().join("user.toml"),
            project: dir.path().join("project.toml"),
        }
    }

    #[test]
    fn exit_codes_never_turn_a_failure_into_success() {
        let codes = [0, 1, 255, 256, -1, i32::MIN].map(exit_code);
        assert_eq!(codes, [0, 1, 255, 1, 1, 1]);
    }

    #[test]
    fn flags_from_the_environment() {
        let parse = |value: &str| parse_flag("X", Some(OsStr::new(value)));
        assert!(!parse_flag("X", None).unwrap());
        assert!(!parse("").unwrap() && !parse("0").unwrap() && !parse("false").unwrap());
        assert!(parse("1").unwrap() && parse("true").unwrap());
        assert!(parse("yes").unwrap_err().to_string().contains("$X"));
    }

    #[test]
    fn only_harmless_host_variables_are_passed_on() {
        let host = [("TERM", "xterm"), ("LANG", "C"), ("NPM_TOKEN", "hunter2")];
        let env = guest_env(lookup(&host), strings(&[("LANG", "de"), ("A", "b")]));
        assert_eq!(
            env,
            strings(&[("TERM", "xterm"), ("LANG", "de"), ("A", "b")])
        );
    }

    #[test]
    fn claude_gets_a_single_credential() {
        let host = [(CLAUDE_TOKEN_ENV, "token"), (CLAUDE_KEY_ENV, "key")];
        let add = |mut env, host: &[(&str, &str)], keychain: Option<&str>| {
            add_claude_credentials(&mut env, lookup(host), || keychain.map(str::to_string));
            env
        };
        let from_file = strings(&[(CLAUDE_KEY_ENV, "file")]);
        assert_eq!(add(from_file.clone(), &host, Some("chain")), from_file);
        assert_eq!(
            add(BTreeMap::new(), &host, Some("chain")),
            strings(&[(CLAUDE_TOKEN_ENV, "token")])
        );
        assert_eq!(
            add(BTreeMap::new(), &host[1..], Some("chain")),
            strings(&[(CLAUDE_KEY_ENV, "key")])
        );
        assert_eq!(
            add(BTreeMap::new(), &[], Some("chain")),
            strings(&[(CLAUDE_TOKEN_ENV, "chain")])
        );
        assert_eq!(add(BTreeMap::new(), &[], None), BTreeMap::new());
    }

    #[test]
    fn keychain_entries() {
        let parse = |entry: &str| parse_keychain_entry(entry.as_bytes());
        let entry = "{\"claudeAiOauth\": {\"accessToken\": \"abc\"}}\n";
        assert_eq!(parse(entry).as_deref(), Some("abc"));
        for entry in ["", "x", "{}", r#"{"claudeAiOauth": {"accessToken": ""}}"#] {
            assert_eq!(parse(entry), None, "{entry}");
        }
    }

    #[test]
    fn command_line_takes_part_in_the_policy() {
        let dir = TempDir::new();
        dir.write("user.toml", "[resources]\nmax_cpus = 1\n");
        let mut options = ExecOptions::default();
        options.policy.presets = vec!["npm".to_string()];
        options.policy.memory_mib = Some(512);
        let approvals = ApprovalStore::new(dir.path());
        let policy = resolve_policy(&policy_paths(&dir), &options, &approvals).unwrap();
        assert_eq!(policy.network, NetworkMode::Proxy);
        assert!(policy
            .egress
            .evaluate("registry.npmjs.org", 443, false)
            .is_allowed());
        // The maximum also applies to the default.
        assert_eq!(resources(&policy).unwrap(), (1, 512));
    }

    #[test]
    fn own_proxy_cannot_get_around_the_limits() {
        let dir = TempDir::new();
        let paths = policy_paths(&dir);
        let options = ExecOptions {
            egress_proxy_sock: Some("/p.sock".into()),
            ..ExecOptions::default()
        };
        let approvals = ApprovalStore::new(dir.path());
        let resolve =
            || resolve_policy(&paths, &options, &approvals).map_err(|error| error.to_string());

        // What the project asks for does not matter.
        dir.write("project.toml", "[network]\nmode = \"off\"\n");
        dir.write("user.toml", "[egress]\npresets = [\"npm\"]\n");
        assert_eq!(resolve().unwrap().network, NetworkMode::Proxy);

        for file in ["org.toml", "user.toml"] {
            for limit in [
                "deny_hosts = [\"a.b\"]",
                "allowed_presets = [\"npm\"]",
                "allowed_hosts_ceiling = [\"a.b\"]",
                "allow_raw_ips = false",
            ] {
                dir.write(file, &format!("[egress]\n{limit}\n"));
                let error = resolve().unwrap_err();
                assert!(error.contains(file), "{limit}: {error}");
            }
            dir.write(file, "");
        }

        dir.write("org.toml", "[network]\nmode = \"off\"\n");
        assert!(resolve().unwrap_err().contains("network mode off"));
    }

    #[test]
    fn projects_get_network_access_once_approved() {
        let dir = TempDir::new();
        let paths = policy_paths(&dir);
        let approvals = ApprovalStore::new(&dir.path().join("home"));
        let resolve = |trust_project_policy, egress_proxy_sock: Option<&str>| {
            let mut options = ExecOptions {
                egress_proxy_sock: egress_proxy_sock.map(PathBuf::from),
                ..ExecOptions::default()
            };
            options.policy.trust_project_policy = trust_project_policy;
            resolve_policy(&paths, &options, &approvals).map_err(|error| error.to_string())
        };
        let approve = || approve_policy(dir.path(), &paths, &approvals).unwrap();
        let rows = || {
            let trust = ProjectTrust::IfApproved(&approvals);
            let report = inspect_policy(&paths, &PolicyOverrides::default(), trust).unwrap();
            approval_rows(&report).concat().join("\n")
        };

        assert!(approve().contains("nothing to approve"));
        assert!(!approvals.dir().exists());
        assert!(rows().contains("no network access"));

        let grants = "[egress]\npresets = [\"npm\"]\nallow_hosts = [\"a.com\"]\n";
        dir.write("project.toml", grants);
        for proxy in [None, Some("/p.sock")] {
            let error = resolve(false, proxy).unwrap_err();
            for expected in ["preset npm", "host a.com", "fend policy approve"] {
                assert!(error.contains(expected), "{error}");
            }
            resolve(true, proxy).unwrap();
        }
        // Trusting it once is no approval.
        assert!(resolve(false, None).is_err());
        assert!(rows().contains("NOT APPROVED"), "{}", rows());
        assert!(rows().contains("not approved\nhost a.com"), "{}", rows());

        let message = approve();
        assert!(
            message.contains("  preset npm\n  host a.com\n"),
            "{message}"
        );
        let policy = resolve(false, None).unwrap();
        assert!(policy.egress.evaluate("a.com", 443, false).is_allowed());
        assert_eq!(rows(), "project\napproved");

        dir.write("project.toml", &grants.replace("a.com", "b.com"));
        assert!(resolve(false, None).unwrap_err().contains("host b.com"));
    }

    #[test]
    fn impossible_resources_are_refused() {
        let dir = TempDir::new();
        dir.write("project.toml", "[resources]\ncpus = 70000\n");
        let paths = policy_paths(&dir);
        let policy = load_policy(&paths, &PolicyOverrides::default(), ProjectTrust::Always);
        let policy = policy.unwrap();
        let error = resources(&policy).unwrap_err().to_string();
        assert!(error.contains("70000 CPUs"), "{error}");
    }

    #[test]
    fn audit_exit_code_depends_on_the_threshold() {
        let dir = TempDir::new();
        dir.write("package-lock.json", LOCKFILE);
        let audit = |path: &str, threshold| {
            let options = AuditOptions {
                path: Some(dir.path().join(path)),
                threshold,
                json: false,
            };
            audit(&osv_engine(Some("MODERATE")), &options)
        };
        for path in ["", "package-lock.json"] {
            assert_eq!(audit(path, Severity::High).unwrap(), 0);
            assert_eq!(audit(path, Severity::Moderate).unwrap(), 1);
        }
        assert!(audit("missing", Severity::High).is_err());

        fs::remove_file(dir.path().join("package-lock.json")).unwrap();
        let error = audit("", Severity::High).unwrap_err().to_string();
        assert!(error.contains("could not be completed"), "{error}");
    }

    #[test]
    fn without_a_daemon_nothing_is_running() {
        let dir = TempDir::new();
        let client = no_daemon(&dir);
        assert_eq!(stop(&client, &Target::All).unwrap(), 0);
        assert_eq!(stop(&client, &Target::CurrentDir).unwrap(), 0);
        status(&client, false).unwrap();
        log(&client, None, true).unwrap();
        daemon(&client, DaemonAction::Status).unwrap();
        daemon(&client, DaemonAction::Stop).unwrap();
        // None of these started one.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    /// Answers one request after the other, each on a connection of its own.
    /// Returns the requests once there were as many as `answers`.
    fn fake_daemon(
        dir: &TempDir,
        answers: Vec<Response>,
    ) -> (DaemonClient, thread::JoinHandle<Vec<Request>>) {
        let client = no_daemon(dir);
        let listener = UnixListener::bind(client.socket_path()).unwrap();
        let daemon = thread::spawn(move || {
            let answers = answers.into_iter();
            let requests = answers.map(|answer| {
                let (mut stream, _) = listener.accept().unwrap();
                let request = ipc::read_message(&mut stream).unwrap();
                ipc::write_message(&mut stream, &answer).unwrap();
                request
            });
            requests.collect()
        });
        (client, daemon)
    }

    fn change(kind: ChangeKind, path: &str, detail: Option<&str>) -> StagedChange {
        StagedChange {
            path: path.to_string(),
            kind,
            detail: detail.map(str::to_string),
        }
    }

    #[test]
    fn only_blocked_changes_make_apply_fail() {
        let dir = TempDir::new();
        dir.write("project/x", "");
        let project = dir.path().join("project");
        let answer = |changes: &[StagedChange]| Response::StagedChanges {
            vm_id: "vm-1".to_string(),
            project: project.clone(),
            changes: changes.to_vec(),
            more: false,
        };
        let fine = [change(ChangeKind::Added, "a", None)];
        let blocked = [
            fine[0].clone(),
            change(ChangeKind::Blocked, ".git", Some("no")),
        ];
        let refusal = Response::Error {
            message: "several VMs have staged changes".to_string(),
        };
        let answers = vec![
            answer(&fine),
            answer(&blocked),
            answer(&fine),
            answer(&blocked),
            refusal,
        ];
        let (client, daemon) = fake_daemon(&dir, answers);
        let mut options = StagedOptions {
            workspace: Some(project.clone()),
            ..StagedOptions::default()
        };
        assert_eq!(staged(&client, &options, false).unwrap(), 0);
        assert_eq!(staged(&client, &options, false).unwrap(), 0);
        assert_eq!(staged(&client, &options, true).unwrap(), 0);
        options.json = true;
        options.vm_id = Some("vm-1".to_string());
        assert_eq!(staged(&client, &options, true).unwrap(), EXIT_FINDINGS);
        let error = staged(&client, &options, true).unwrap_err().to_string();
        assert!(error.contains("several VMs"), "{error}");

        let requests = daemon.join().unwrap();
        let version = ipc::PROTOCOL_VERSION;
        assert_eq!(
            requests[0],
            Request::StagedDiff {
                version,
                vm_id: None,
                project: Some(project.clone()),
            }
        );
        assert_eq!(
            requests[3],
            Request::StagedApply {
                version,
                vm_id: Some("vm-1".to_string()),
                project: Some(project),
            }
        );
    }

    #[test]
    fn staged_changes_need_a_daemon() {
        let client = no_daemon(&TempDir::new());
        for apply in [false, true] {
            let result = staged(&client, &StagedOptions::default(), apply);
            let error = result.unwrap_err().to_string();
            assert!(error.contains("no staged changes"), "{error}");
        }
    }

    #[test]
    fn staged_changes_are_listed_without_control_sequences() {
        let mut staged = StagedChanges {
            vm_id: "vm-1".to_string(),
            project: "/p".into(),
            changes: vec![
                change(ChangeKind::Added, "src/a\u{1b}[2J", None),
                change(ChangeKind::Symlink, "link", Some("-> a")),
                change(ChangeKind::Blocked, ".git", Some("never")),
            ],
        };
        let list = "added    src/a\\u{1b}[2J\nsymlink  link            -> a\n\
                    blocked  .git            never\n\n";
        assert_eq!(
            render_staged(&staged, false),
            format!("{list}2 changes for /p, which `fend apply` makes there\nblocked 1 change\n")
        );
        assert_eq!(
            render_staged(&staged, true),
            format!("{list}applied 2 changes to /p\nblocked 1 change\n")
        );
        staged.changes.drain(..2);
        for applied in [false, true] {
            let text = render_staged(&staged, applied);
            assert!(text.contains("\nnothing can be applied to /p\nblocked 1"));
        }
        staged.changes.clear();
        assert_eq!(
            render_staged(&staged, false),
            "vm-1 has no staged changes for /p\n"
        );
    }

    #[test]
    fn stopping_vms_asks_for_planted_files() {
        let dir = TempDir::new();
        dir.write("project/x", "");
        let project = dir.path().join("project");
        let checked = |warnings: &[&str]| Response::WorkspaceChecked {
            warnings: warnings.iter().map(ToString::to_string).collect(),
        };
        let answers = vec![
            Response::Stopped { count: 1 },
            checked(&["planted"]),
            Response::Destroyed { count: 1 },
            checked(&[]),
            checked(&["planted"]),
            Response::Error {
                message: "unknown variant".to_string(),
            },
        ];
        let (client, daemon) = fake_daemon(&dir, answers);
        let target = Target::Workspace(project.clone());
        assert_eq!(stop(&client, &target).unwrap(), 1);
        assert_eq!(destroy(&client, &host_paths(&dir), &target).unwrap().0, 1);
        assert_eq!(planted_files(&client, None), ["planted"]);
        // An older daemon does not know how to check.
        let warnings = planted_files(&client, None);
        assert!(warnings[0].contains("cannot check"), "{warnings:?}");

        let requests = daemon.join().unwrap();
        let expected = |project| Request::CheckWorkspace {
            version: ipc::PROTOCOL_VERSION,
            project,
        };
        assert_eq!(requests[1], expected(Some(project.clone())));
        assert_eq!(requests[3], expected(Some(project)));
        assert_eq!(requests[4], expected(None));
        let nobody = no_daemon(&TempDir::new());
        assert_eq!(planted_files(&nobody, None), Vec::<String>::new());
    }

    #[test]
    fn destroy_removes_caches_of_stopped_vms() {
        let dir = TempDir::new();
        let paths = host_paths(&dir);
        let client = no_daemon(&dir);
        dir.write("a/x", "");
        dir.write("precious", "");
        let project = |name: &str| dir.path().join(name);
        let add_cache = |name: &str| {
            let cache = paths.project_cache(&project(name));
            fs::create_dir_all(&cache).unwrap();
            symlink(dir.path(), cache.join("link")).unwrap();
            cache
        };
        // `b` has been deleted.
        let (a, b) = (add_cache("a"), add_cache("b"));
        dir.write("cache/notes", "");

        let target = |name| Target::Workspace(project(name));
        assert_eq!(destroy(&client, &paths, &target("b")).unwrap(), (0, 1));
        assert!(a.exists() && !b.exists());
        assert_eq!(destroy(&client, &paths, &target("b")).unwrap(), (0, 0));

        add_cache("b");
        assert_eq!(destroy(&client, &paths, &Target::All).unwrap(), (0, 2));
        assert!(!a.exists() && !b.exists());
        assert!(project("precious").exists() && project("cache/notes").exists());
    }

    #[test]
    fn a_cache_that_is_a_symlink_is_left_alone() {
        let dir = TempDir::new();
        dir.write("precious/x", "");
        let link = dir.path().join("link");
        symlink(dir.path().join("precious"), &link).unwrap();
        assert!(remove_cache(&link).is_err());
        assert!(dir.path().join("precious/x").exists());
    }

    #[test]
    fn waits_until_the_daemon_is_gone() {
        let dir = TempDir::new();
        let socket = dir.path().join("daemon.sock");
        wait_for_removal(&socket, Duration::ZERO).unwrap();
        dir.write("daemon.sock", "");
        assert!(wait_for_removal(&socket, Duration::ZERO).is_err());
    }

    #[test]
    fn status_lists_vms() {
        assert_eq!(render_status(&[]), "no VMs are running\n");
        let vm = VmStatus {
            vm_id: "vm-1".to_string(),
            project: "/p\u{1b}".into(),
            network: NetworkMode::Proxy,
            isolated: true,
            state: VmState::Running,
            active_sessions: 1,
            uptime_secs: 65,
            idle_secs: 0,
            cpus: 2,
            memory_mib: 2048,
            disk_mib: 1024,
            storage_mode: StorageMode::Staged,
            run_dir: "/r".into(),
        };
        let idle = VmStatus {
            disk_mib: 0,
            storage_mode: StorageMode::DirectRw,
            active_sessions: 0,
            idle_secs: 5,
            isolated: false,
            ..vm.clone()
        };
        let text = render_status(&[vm, idle]);
        assert!(text.contains("1 session  /p\\u{1b} (isolated)\n"), "{text}");
        assert!(text.contains("idle 5s    /p\\u{1b}\n"), "{text}");
        assert!(text.contains("1m05s"), "{text}");
        assert!(text.contains("2048 MiB  staged (1024 MiB)  "), "{text}");
        assert!(text.contains("2048 MiB  direct-rw          "), "{text}");
    }

    #[test]
    fn limits_are_the_lowest_of_both_policies() {
        let dir = TempDir::new();
        let limits = || Limits::new(&ceilings(&policy_paths(&dir)).unwrap());
        assert_eq!(limits().rows(), Vec::<[String; 2]>::new());
        assert_eq!(render_limits(&limits()), "");
        assert_eq!(limits().allowed_storage_modes, StorageMode::ALL);

        dir.write(
            "org.toml",
            "[resources]\nmax_cpus = 4\nmax_disk_mib = 100\nmax_vms = 3\n",
        );
        dir.write(
            "user.toml",
            "[resources]\nmax_cpus = 8\nmax_memory_mib = 512\nmax_vms = 2\n\
             allowed_storage_modes = [\"staged\", \"persistent-disk\"]\n",
        );
        assert_eq!(
            render_limits(&limits()),
            "\nlimit  at most 4 CPUs per VM\n\
             limit  at most 512 MiB of memory per VM\n\
             limit  at most 100 MiB of disk per VM\n\
             limit  at most 2 VMs at a time\n\
             limit  only storage mode persistent-disk or staged\n"
        );
        assert_eq!(
            serde_json::to_value(limits()).unwrap(),
            json!({
                "max_cpus": 4,
                "max_memory_mib": 512,
                "max_disk_mib": 100,
                "max_vms": 2,
                "allowed_storage_modes": ["persistent-disk", "staged"],
            })
        );
        dir.write("org.toml", "[resources]\nallowed_storage_modes = []\n");
        assert!(render_limits(&limits()).contains("no storage mode is allowed"));
    }

    #[test]
    fn disks_are_limited_and_only_exist_in_modes_that_use_them() {
        let dir = TempDir::new();
        let paths = policy_paths(&dir);
        let storage_of = |storage_mode, disk_mib| {
            let flags = PolicyFlags {
                storage: storage_mode,
                disk_mib,
                ..PolicyFlags::default()
            };
            let policy = load_policy(&paths, &overrides(&flags), ProjectTrust::Always).unwrap();
            (storage(&flags, &policy), policy.notes.len())
        };
        let staged = StorageMode::Staged;
        assert_eq!(storage_of(None, None), ((StorageMode::DirectRw, 0), 0));
        assert_eq!(
            storage_of(Some(staged), None),
            ((staged, DEFAULT_DISK_MIB), 0)
        );
        assert_eq!(storage_of(Some(staged), Some(9000)), ((staged, 9000), 0));

        dir.write("org.toml", "[resources]\nmax_disk_mib = 100\n");
        // The maximum also applies to the default. Only a reduced request is noted.
        assert_eq!(storage_of(Some(staged), None), ((staged, 100), 0));
        assert_eq!(storage_of(Some(staged), Some(9000)), ((staged, 100), 1));
    }

    #[test]
    fn root_filesystems_and_shares_have_real_paths() {
        let dir = TempDir::new();
        dir.write("images/root.img", "");
        symlink("images", dir.path().join("link")).unwrap();
        let image = rootfs_image(&dir.path().join("link/root.img")).unwrap();
        assert_eq!(image, dir.path().join("images/root.img"));
        for (path, expected) in [("images", "is not a file"), ("missing", "--rootfs")] {
            let error = rootfs_image(&dir.path().join(path)).unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }

        let share = |tag: &str, host_path: PathBuf| ExtraShare {
            tag: tag.to_string(),
            host_path,
        };
        let given = [
            share("b", dir.path().join("link")),
            share("a", PathBuf::from(".")),
        ];
        let expected = [
            share("a", PathBuf::from(".").canonicalize().unwrap()),
            share("b", dir.path().join("images")),
        ];
        assert_eq!(extra_shares(&given).unwrap(), expected);
        for path in ["images/root.img", "missing"] {
            let error = extra_shares(&[share("a", dir.path().join(path))]).unwrap_err();
            assert!(error.to_string().contains("--ro-share"), "{error}");
        }
    }

    #[test]
    fn ports_cannot_be_forwarded_without_a_daemon() {
        let mapping = PortMapping {
            guest: 80,
            host: None,
        };
        let error = forward_port(&no_daemon(&TempDir::new()), "vm-1", mapping).unwrap_err();
        assert!(error.to_string().contains("port 80"), "{error}");
    }

    #[test]
    fn log_shows_what_guests_tried_without_their_control_sequences() {
        let mut vm = VmStats {
            vm_id: "vm-1".to_string(),
            project: "/p".into(),
            network: NetworkMode::Proxy,
            isolated: false,
            state: VmState::Running,
            active_sessions: 0,
            uptime_secs: 1,
            idle_secs: 1,
            cpus: 2,
            memory_mib: 2048,
            disk_mib: 0,
            storage_mode: StorageMode::DirectRw,
            egress_stats: Some(EgressStats {
                total_connections: 1,
                denied: 1,
                bytes_in: 2048,
                ..EgressStats::default()
            }),
            recent_egress_events: vec![EgressAuditEvent {
                timestamp_ms: 1_700_000_000_000,
                method: "CONNECT".to_string(),
                host: "evil\u{1b}[2J".to_string(),
                port: 443,
                decision: AuditDecision::Deny,
                reason: "not allowed".to_string(),
                bytes_in: 0,
                bytes_out: 0,
            }],
        };
        let text = render_log(std::slice::from_ref(&vm));
        assert!(text.contains("1 connection: 0 allowed, 1 denied, 0 failed"));
        assert!(text.contains("2.0 KiB received"), "{text}");
        assert!(text.contains("  2023-11-1"), "{text}");
        assert!(text.contains("deny  CONNECT  evil\\u{1b}[2J:443  not allowed\n"));

        vm.egress_stats = None;
        vm.network = NetworkMode::Off;
        assert!(render_log(&[vm]).contains("nothing is recorded in network mode off"));
        assert_eq!(render_log(&[]), "no VMs are running\n");
    }

    #[test]
    fn doctor_report_lists_issues() {
        let mut report = DoctorReport {
            title: "title",
            ok_message: "all good",
            fields: vec![("host".to_string(), "x".to_string())],
            issues: Vec::new(),
        };
        let text = render_doctor_report(&report);
        assert_eq!(text, "title\n  host  x\n\nall good\n");
        report.issues.push("broken".to_string());
        assert!(render_doctor_report(&report).ends_with("issues\n  - broken\n"));
    }
}
