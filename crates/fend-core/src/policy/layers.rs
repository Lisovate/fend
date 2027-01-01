//! Layered policy files and how they combine.
//!
//! The org file and the user file are *ceilings*: each one limits everything a
//! sandbox may be given. `.fend.toml` belongs to the repository being sandboxed
//! and is therefore only a request, as are command-line overrides. A request
//! beyond a ceiling is reduced to it and reported in [`ResolvedPolicy::notes`].
//!
//! ```toml
//! [resources]
//! max_cpus = 4                 # ceiling files only
//! max_memory_mib = 8192        # ceiling files only
//! max_disk_mib = 16384         # ceiling files only
//! max_vms = 4                  # ceiling files only; VMs running at a time
//! allowed_storage_modes = ["staged"]   # ceiling files only; direct-rw |
//!                              # persistent-disk | staged
//! cpus = 2
//! memory_mib = 4096
//!
//! [network]
//! mode = "proxy"               # off | proxy | direct; the cap in ceiling files,
//!                              # and never "direct" in `.fend.toml`
//!
//! [egress]
//! presets = ["npm"]
//! allow_hosts = ["api.example.com", "*.example.org", "example.net:8443"]
//! deny_hosts = ["telemetry.example.com"]
//! allow_plain_http = false     # `false` in a ceiling file is binding
//! allow_raw_ips = false        # never `true` in `.fend.toml`
//! allow_private_ips = false    # never `true` in `.fend.toml`
//! allowed_presets = ["npm", "corp-npm"]        # ceiling files only
//! allowed_hosts_ceiling = ["*.example.org"]    # ceiling files only
//!
//! [presets.corp-npm]           # ceiling files only
//! hosts = ["npm.corp.example"]
//! ```
//!
//! `allowed_presets` limits which presets can be selected. If it is the only
//! list set, the hosts of those presets are also the ceiling for individual
//! hosts. `allowed_hosts_ceiling` always applies to everything, presets included.
//!
//! What `.fend.toml` adds to the reachable hosts, with `allow_hosts` or with any
//! preset but "offline", has to be approved by the user (see
//! [`ApprovalStore`](super::ApprovalStore)).
//!
//! Every problem in any file is an error: a typo must not quietly drop a limit.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::{
    EgressGrants, EgressPolicy, EgressPreset, HostRule, NetworkMode, ProjectApproval, ProjectTrust,
    BUILTIN_PRESETS, OFFLINE_PRESET,
};
use crate::sha256::sha256_hex;
use crate::storage::StorageMode;
use crate::toml::{self, Entry, Table, Value};

const ORG_POLICY_PATH: &str = "/etc/fend/policy.toml";
const POLICY_FILE_NAME: &str = "policy.toml";
const PROJECT_FILE_NAME: &str = ".fend.toml";
const MAX_FILE_LEN: u64 = 1024 * 1024;

/// Sections read by other parts of fend, which share these files.
const FOREIGN_CEILING_SECTIONS: &[&str] = &["audit"];
const FOREIGN_PROJECT_SECTIONS: &[&str] = &["audit", "hook", "pnpm", "runtime", "watch"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub path: Option<PathBuf>,
    pub line: Option<usize>,
    pub message: String,
}

impl PolicyError {
    pub(super) fn new(message: impl Into<String>) -> Self {
        Self {
            path: None,
            line: None,
            message: message.into(),
        }
    }

    fn at(line: usize, message: impl Into<String>) -> Self {
        Self {
            line: Some(line),
            ..Self::new(message)
        }
    }

    fn in_file(self, path: &Path) -> Self {
        Self {
            path: Some(path.to_path_buf()),
            ..self
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(path) = &self.path {
            write!(f, "{}:", path.display())?;
        }
        if let Some(line) = self.line {
            write!(f, "{line}:")?;
        }
        if self.path.is_some() || self.line.is_some() {
            f.write_str(" ")?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for PolicyError {}

pub(super) type Result<T> = std::result::Result<T, PolicyError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerKind {
    /// Org or user policy: may set limits and define presets.
    Ceiling,
    /// `.fend.toml`: may only make requests.
    Project,
}

/// The content of one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyLayer {
    pub cpus: Option<u32>,
    pub memory_mib: Option<u64>,
    pub max_cpus: Option<u32>,
    pub max_memory_mib: Option<u64>,
    /// The size of a VM's data disk.
    pub max_disk_mib: Option<u64>,
    /// How many VMs can be running at a time.
    pub max_vms: Option<usize>,
    pub allowed_storage_modes: Option<Vec<StorageMode>>,
    /// The highest permitted mode in a ceiling, the requested one in a project.
    pub network: Option<NetworkMode>,
    pub presets: Vec<String>,
    pub allow_hosts: Vec<HostRule>,
    pub deny_hosts: Vec<HostRule>,
    pub allow_raw_ips: Option<bool>,
    pub allow_private_ips: Option<bool>,
    pub allow_plain_http: Option<bool>,
    pub allowed_presets: Option<Vec<String>>,
    pub allowed_hosts_ceiling: Option<Vec<HostRule>>,
    pub custom_presets: BTreeMap<String, Vec<HostRule>>,
}

/// Command-line overrides. They replace the project's scalar settings and add
/// to its lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyOverrides {
    pub cpus: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_mib: Option<u64>,
    pub network: Option<NetworkMode>,
    pub presets: Vec<String>,
    pub allow_hosts: Vec<HostRule>,
    pub deny_hosts: Vec<HostRule>,
    pub allow_raw_ips: Option<bool>,
    pub allow_private_ips: Option<bool>,
    pub allow_plain_http: Option<bool>,
}

/// What a sandbox actually gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPolicy {
    pub network: NetworkMode,
    pub egress: EgressPolicy,
    /// Requested resources, already within the maximum. Use [`Self::cpus_or`],
    /// [`Self::memory_mib_or`] and [`Self::disk_mib_or`] so that defaults are
    /// limited as well.
    pub cpus: Option<u32>,
    pub memory_mib: Option<u64>,
    pub disk_mib: Option<u64>,
    pub max_cpus: Option<u32>,
    pub max_memory_mib: Option<u64>,
    pub max_disk_mib: Option<u64>,
    /// Human-readable list of the requests that were reduced or ignored.
    pub notes: Vec<String>,
}

impl ResolvedPolicy {
    pub fn cpus_or(&self, default: u32) -> u32 {
        let cpus = self.cpus.unwrap_or(default);
        self.max_cpus.map_or(cpus, |max| cpus.min(max))
    }

    pub fn memory_mib_or(&self, default: u64) -> u64 {
        let memory = self.memory_mib.unwrap_or(default);
        self.max_memory_mib.map_or(memory, |max| memory.min(max))
    }

    pub fn disk_mib_or(&self, default: u64) -> u64 {
        let disk = self.disk_mib.unwrap_or(default);
        self.max_disk_mib.map_or(disk, |max| disk.min(max))
    }
}

// ── Parsing ─────────────────────────────────────────────────────────

impl PolicyLayer {
    pub fn parse(content: &str, kind: LayerKind) -> Result<Self> {
        let root = toml::parse(content).map_err(|e| PolicyError::at(e.line, e.message))?;
        let foreign = match kind {
            LayerKind::Ceiling => FOREIGN_CEILING_SECTIONS,
            LayerKind::Project => FOREIGN_PROJECT_SECTIONS,
        };
        let mut layer = Self::default();
        let mut vm = None;

        for (name, entry) in root.entries {
            if foreign.contains(&name.as_str()) {
                continue;
            }
            let mut section = Section::new(&name, entry)?;
            match name.as_str() {
                "resources" => {
                    layer.cpus = section.positive("cpus")?;
                    layer.memory_mib = section.positive("memory_mib")?;
                    section.ceiling_only(
                        kind,
                        &[
                            "max_cpus",
                            "max_memory_mib",
                            "max_disk_mib",
                            "max_vms",
                            "allowed_storage_modes",
                        ],
                    )?;
                    layer.max_cpus = section.positive("max_cpus")?;
                    layer.max_memory_mib = section.positive("max_memory_mib")?;
                    layer.max_disk_mib = section.positive("max_disk_mib")?;
                    layer.max_vms = section.positive("max_vms")?;
                    layer.allowed_storage_modes = section.storage_modes("allowed_storage_modes")?;
                }
                "network" => layer.network = section.network_mode("mode", kind)?,
                "egress" => {
                    layer.presets = section.strings("presets")?.unwrap_or_default();
                    layer.allow_hosts = section
                        .rules("allow_hosts", HostRule::parse)?
                        .unwrap_or_default();
                    layer.deny_hosts = section
                        .rules("deny_hosts", HostRule::parse_allowing_any)?
                        .unwrap_or_default();
                    layer.allow_raw_ips = section.ceiling_flag("allow_raw_ips", kind)?;
                    layer.allow_private_ips = section.ceiling_flag("allow_private_ips", kind)?;
                    layer.allow_plain_http = section.bool("allow_plain_http")?;
                    section.ceiling_only(kind, &["allowed_presets", "allowed_hosts_ceiling"])?;
                    layer.allowed_presets = section.strings("allowed_presets")?;
                    layer.allowed_hosts_ceiling =
                        section.rules("allowed_hosts_ceiling", HostRule::parse)?;
                }
                "presets" if kind == LayerKind::Ceiling => {
                    layer.custom_presets = section.presets()?;
                }
                "presets" => {
                    return Err(PolicyError::at(
                        section.line,
                        "presets can only be defined in the org or user policy",
                    ));
                }
                // Older spelling of [resources], still used by `.fend.toml`.
                "vm" if kind == LayerKind::Project => {
                    vm = Some((section.line, section.positive("cpus")?, section.memory()?));
                    continue;
                }
                _ => {
                    return Err(PolicyError::at(
                        section.line,
                        format!("unknown section [{name}]"),
                    ));
                }
            }
            section.finish()?;
        }

        if let Some((line, cpus, memory_mib)) = vm {
            if (cpus.is_some() && layer.cpus.is_some())
                || (memory_mib.is_some() && layer.memory_mib.is_some())
            {
                return Err(PolicyError::at(
                    line,
                    "[vm] and [resources] set the same limit; use [resources]",
                ));
            }
            layer.cpus = layer.cpus.or(cpus);
            layer.memory_mib = layer.memory_mib.or(memory_mib);
        }
        Ok(layer)
    }

    /// Load a file. A missing one is an empty layer; one that exists but cannot
    /// be read or understood is an error.
    pub fn load(path: &Path, kind: LayerKind) -> Result<Self> {
        read_file(path)
            .and_then(|content| content.map_or(Ok(Self::default()), |c| Self::parse(&c, kind)))
            .map_err(|error| error.in_file(path))
    }

    /// Whether this ceiling contains anything only the egress proxy can enforce.
    pub(super) fn restricts_egress(&self) -> bool {
        !self.deny_hosts.is_empty()
            || self.allowed_presets.is_some()
            || self.allowed_hosts_ceiling.is_some()
            || [
                self.allow_raw_ips,
                self.allow_private_ips,
                self.allow_plain_http,
            ]
            .contains(&Some(false))
    }

    /// The highest mode that this ceiling permits.
    pub(super) fn max_network(&self) -> NetworkMode {
        let cap = self.network.unwrap_or(NetworkMode::Direct);
        // Direct mode would bypass every host restriction of this layer.
        if self.restricts_egress() {
            cap.min(NetworkMode::Proxy)
        } else {
            cap
        }
    }
}

fn read_file(path: &Path) -> Result<Option<String>> {
    let failed = |error: io::Error| PolicyError::new(format!("cannot read file: {error}"));
    // O_NONBLOCK keeps a FIFO planted in a project from blocking the open.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // A dangling symlink is a broken policy, not an absent one.
            return match path.symlink_metadata() {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                _ => Err(failed(error)),
            };
        }
        Err(error) => return Err(failed(error)),
    };
    if !file.metadata().map_err(failed)?.is_file() {
        return Err(PolicyError::new("not a regular file"));
    }
    let mut content = Vec::new();
    file.take(MAX_FILE_LEN + 1)
        .read_to_end(&mut content)
        .map_err(failed)?;
    if content.len() as u64 > MAX_FILE_LEN {
        return Err(PolicyError::new("file is too large"));
    }
    String::from_utf8(content)
        .map(Some)
        .map_err(|_| PolicyError::new("file is not valid UTF-8"))
}

/// A table whose keys are consumed one by one, so leftovers can be reported.
struct Section {
    name: String,
    line: usize,
    table: Table,
}

impl Section {
    fn new(name: &str, entry: Entry) -> Result<Self> {
        match entry.value {
            Value::Table(table) => Ok(Self {
                name: name.to_string(),
                line: entry.line,
                table,
            }),
            _ => Err(PolicyError::at(
                entry.line,
                format!("{name:?} must be a [{name}] section"),
            )),
        }
    }

    fn take(&mut self, key: &str) -> Option<Entry> {
        self.table.entries.remove(key)
    }

    fn wrong_type(&self, key: &str, line: usize, expected: &str, value: &Value) -> PolicyError {
        PolicyError::at(
            line,
            format!(
                "{}.{key} must be {expected}, not {}",
                self.name,
                value.type_name()
            ),
        )
    }

    fn bool(&mut self, key: &str) -> Result<Option<bool>> {
        match self.take(key) {
            None => Ok(None),
            Some(Entry {
                value: Value::Bool(value),
                ..
            }) => Ok(Some(value)),
            Some(Entry { line, value }) => Err(self.wrong_type(key, line, "true or false", &value)),
        }
    }

    /// A flag that an untrusted project can turn off, but not on.
    fn ceiling_flag(&mut self, key: &str, kind: LayerKind) -> Result<Option<bool>> {
        let line = self.table.entries.get(key).map(|entry| entry.line);
        let value = self.bool(key)?;
        match line {
            Some(line) if value == Some(true) && kind == LayerKind::Project => {
                Err(PolicyError::at(
                    line,
                    format!(
                        "{}.{key} can only be turned on in the org or user policy",
                        self.name
                    ),
                ))
            }
            _ => Ok(value),
        }
    }

    fn positive<T: TryFrom<i64>>(&mut self, key: &str) -> Result<Option<T>> {
        let Some(Entry { line, value }) = self.take(key) else {
            return Ok(None);
        };
        let Value::Integer(number) = value else {
            return Err(self.wrong_type(key, line, "a positive integer", &value));
        };
        Some(number)
            .filter(|number| *number > 0)
            .and_then(|number| T::try_from(number).ok())
            .map(Some)
            .ok_or_else(|| PolicyError::at(line, format!("{}.{key} is out of range", self.name)))
    }

    /// `vm.memory`: mebibytes, or a string such as "2GB" or "512MB".
    fn memory(&mut self) -> Result<Option<u64>> {
        let Some(Entry { line, value }) = self.table.entries.get("memory") else {
            return Ok(None);
        };
        let Value::String(text) = value else {
            return self.positive("memory");
        };
        let upper = text.trim().to_ascii_uppercase();
        let (digits, factor) = match (upper.strip_suffix("GB"), upper.strip_suffix("MB")) {
            (Some(digits), _) => (digits, 1024),
            (_, Some(digits)) => (digits, 1),
            _ => (upper.as_str(), 1),
        };
        digits
            .trim()
            .parse::<u64>()
            .ok()
            .and_then(|number| number.checked_mul(factor))
            .filter(|memory| *memory > 0)
            .map(Some)
            .ok_or_else(|| PolicyError::at(*line, format!("invalid vm.memory {text:?}")))
    }

    fn string_entries(&mut self, key: &str) -> Result<Option<(usize, Vec<String>)>> {
        let Some(Entry { line, value }) = self.take(key) else {
            return Ok(None);
        };
        let Value::Array(items) = value else {
            return Err(self.wrong_type(key, line, "an array of strings", &value));
        };
        items
            .into_iter()
            .map(|item| match item {
                Value::String(text) => Ok(text),
                other => Err(self.wrong_type(key, line, "an array of strings", &other)),
            })
            .collect::<Result<Vec<_>>>()
            .map(|texts| Some((line, texts)))
    }

    fn strings(&mut self, key: &str) -> Result<Option<Vec<String>>> {
        Ok(self.string_entries(key)?.map(|(_, texts)| texts))
    }

    fn rules(
        &mut self,
        key: &str,
        parse: fn(&str) -> std::result::Result<HostRule, String>,
    ) -> Result<Option<Vec<HostRule>>> {
        let Some((line, texts)) = self.string_entries(key)? else {
            return Ok(None);
        };
        texts
            .iter()
            .map(|text| {
                parse(text).map_err(|e| PolicyError::at(line, format!("{}.{key}: {e}", self.name)))
            })
            .collect::<Result<_>>()
            .map(Some)
    }

    fn storage_modes(&mut self, key: &str) -> Result<Option<Vec<StorageMode>>> {
        let Some((line, texts)) = self.string_entries(key)? else {
            return Ok(None);
        };
        texts
            .iter()
            .map(|text| {
                StorageMode::parse(text).ok_or_else(|| {
                    PolicyError::at(
                        line,
                        format!(
                            "{}.{key}: invalid mode {text:?}; use direct-rw, persistent-disk or \
                             staged",
                            self.name
                        ),
                    )
                })
            })
            .collect::<Result<_>>()
            .map(Some)
    }

    /// Direct mode turns off all egress rules, so an untrusted project cannot
    /// even ask for it.
    fn network_mode(&mut self, key: &str, kind: LayerKind) -> Result<Option<NetworkMode>> {
        let Some(Entry { line, value }) = self.take(key) else {
            return Ok(None);
        };
        let Value::String(text) = value else {
            return Err(self.wrong_type(key, line, "a string", &value));
        };
        let mode = NetworkMode::parse(&text).ok_or_else(|| {
            PolicyError::at(
                line,
                format!("invalid network.mode {text:?}; use off, proxy or direct"),
            )
        })?;
        if mode == NetworkMode::Direct && kind == LayerKind::Project {
            return Err(PolicyError::at(
                line,
                "network.mode \"direct\" can only be set in the org or user policy, or with \
                 `--network direct` on the command line",
            ));
        }
        Ok(Some(mode))
    }

    fn presets(&mut self) -> Result<BTreeMap<String, Vec<HostRule>>> {
        let mut presets = BTreeMap::new();
        for (name, entry) in std::mem::take(&mut self.table.entries) {
            let line = entry.line;
            let mut section = Section::new(&format!("presets.{name}"), entry)?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
            {
                return Err(PolicyError::at(
                    line,
                    format!("invalid preset name {name:?}; use a-z, 0-9, '-' and '_'"),
                ));
            }
            if EgressPreset::find(&name).is_some() {
                return Err(PolicyError::at(
                    line,
                    format!("preset {name:?} is built in and cannot be redefined"),
                ));
            }
            let hosts = section.rules("hosts", HostRule::parse)?.ok_or_else(|| {
                PolicyError::at(line, format!("preset {name:?} has no `hosts` list"))
            })?;
            section.finish()?;
            presets.insert(name, hosts);
        }
        Ok(presets)
    }

    fn ceiling_only(&self, kind: LayerKind, keys: &[&str]) -> Result<()> {
        if kind == LayerKind::Ceiling {
            return Ok(());
        }
        for key in keys {
            if let Some(entry) = self.table.entries.get(*key) {
                return Err(PolicyError::at(
                    entry.line,
                    format!(
                        "{}.{key} can only be set in the org or user policy",
                        self.name
                    ),
                ));
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        match self.table.entries.into_iter().next() {
            None => Ok(()),
            Some((key, entry)) => Err(PolicyError::at(
                entry.line,
                format!("unknown key {}.{key}", self.name),
            )),
        }
    }
}

// ── Loading ─────────────────────────────────────────────────────────

/// Where each layer is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPaths {
    pub org: PathBuf,
    pub user: PathBuf,
    pub project: PathBuf,
}

impl PolicyPaths {
    /// Standard locations. `$FEND_CONFIG_DIR` replaces `~/.config/fend`.
    pub fn for_project(project_dir: &Path) -> Result<Self> {
        Self::from_env(
            project_dir,
            std::env::var_os("FEND_CONFIG_DIR"),
            std::env::var_os("HOME"),
        )
    }

    fn from_env(
        project_dir: &Path,
        config_dir: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<Self> {
        let non_empty = |value: Option<OsString>| value.filter(|value| !value.is_empty());
        let config_dir = non_empty(config_dir)
            .map(PathBuf::from)
            .or_else(|| non_empty(home).map(|home| Path::new(&home).join(".config/fend")))
            .ok_or_else(|| PolicyError::new("cannot locate the user policy: HOME is not set"))?;
        // A relative path would be looked up inside the untrusted project.
        if !config_dir.is_absolute() {
            return Err(PolicyError::new(format!(
                "the user policy directory {} must be an absolute path",
                config_dir.display()
            )));
        }
        Ok(Self {
            org: PathBuf::from(ORG_POLICY_PATH),
            user: config_dir.join(POLICY_FILE_NAME),
            project: project_dir.join(PROJECT_FILE_NAME),
        })
    }
}

/// The combined policy, and what the project has to do with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReport {
    /// Without [`grants`](Self::grants) if they are not approved.
    pub policy: ResolvedPolicy,
    /// What the project asks for.
    pub grants: EgressGrants,
    pub approval: ProjectApproval,
    /// Of the `.fend.toml` that this is about, if there is one.
    pub project_sha256: Option<String>,
}

/// Read all layers and combine them. Fails if the project asks for egress that
/// is not approved.
pub fn load_policy(
    paths: &PolicyPaths,
    overrides: &PolicyOverrides,
    trust: ProjectTrust<'_>,
) -> Result<ResolvedPolicy> {
    let report = inspect_policy(paths, overrides, trust)?;
    if report.approval == ProjectApproval::NotApproved {
        let message = format!(
            "this project asks for network access that you have not approved:\n{}\nRun `fend \
             policy approve` for this project to approve it until the file changes, or pass \
             `--trust-project-policy` to allow it once",
            report.grants
        );
        return Err(PolicyError::new(message).in_file(&paths.project));
    }
    Ok(report.policy)
}

/// Like [`load_policy`], but leave out what is not approved instead of failing.
pub fn inspect_policy(
    paths: &PolicyPaths,
    overrides: &PolicyOverrides,
    trust: ProjectTrust<'_>,
) -> Result<PolicyReport> {
    let org = PolicyLayer::load(&paths.org, LayerKind::Ceiling)?;
    let user = PolicyLayer::load(&paths.user, LayerKind::Ceiling)?;
    // Read only once: what is hashed has to be what is applied.
    let in_project = |error: PolicyError| error.in_file(&paths.project);
    let content = read_file(&paths.project).map_err(in_project)?;
    let mut project = PolicyLayer::parse(content.as_deref().unwrap_or(""), LayerKind::Project)
        .map_err(in_project)?;
    let project_sha256 = content.map(|content| sha256_hex(content.as_bytes()));

    let grants = EgressGrants::requested_by(&project);
    let approval = match (&project_sha256, trust) {
        _ if grants.is_empty() => ProjectApproval::NotNeeded,
        (_, ProjectTrust::Always) => ProjectApproval::Trusted,
        (Some(sha256), ProjectTrust::IfApproved(store)) => {
            let workspace = paths.project.parent().unwrap_or(Path::new("/"));
            let is_approved = store.is_approved(workspace, sha256).map_err(|error| {
                PolicyError::new(format!("cannot read approvals: {error}")).in_file(store.dir())
            })?;
            if is_approved {
                ProjectApproval::Approved
            } else {
                ProjectApproval::NotApproved
            }
        }
        (None, ProjectTrust::IfApproved(_)) => ProjectApproval::NotApproved,
    };
    // Also done if it is not used, so that mistakes are reported first.
    let mut policy = resolve_policy(&org, &user, &project, overrides)?;
    if approval == ProjectApproval::NotApproved {
        project.allow_hosts.clear();
        project.presets.retain(|name| name == OFFLINE_PRESET);
        policy = resolve_policy(&org, &user, &project, overrides)?;
    }
    Ok(PolicyReport {
        policy,
        grants,
        approval,
        project_sha256,
    })
}

// ── Resolution ──────────────────────────────────────────────────────

/// Host limits of one ceiling layer.
pub(super) struct HostCeiling<'a> {
    pub(super) source: &'static str,
    presets: Option<&'a [String]>,
    hosts: Option<Vec<HostRule>>,
}

impl HostCeiling<'_> {
    /// Whether this ceiling would leave `rule` as it is.
    pub(super) fn contains(&self, rule: &HostRule, allow_plain_http: bool) -> bool {
        self.hosts.as_ref().is_none_or(|limits| {
            limits
                .iter()
                .any(|limit| rule.intersect(limit, allow_plain_http).as_ref() == Some(rule))
        })
    }
}

type Presets = BTreeMap<String, Vec<HostRule>>;

/// All presets, and the host limits of each ceiling.
pub(super) fn resolve_ceilings<'a>(
    ceilings: [(&'static str, &'a PolicyLayer); 2],
) -> Result<(Presets, Vec<HostCeiling<'a>>)> {
    // Each ceiling's own presets are resolved without looking at less trusted
    // layers, so a user cannot supply the meaning of a name the org allowed.
    let mut presets: Presets = BUILTIN_PRESETS
        .iter()
        .map(|preset| (preset.name.to_string(), preset.rules()))
        .collect();
    let mut host_ceilings = Vec::new();
    for (source, layer) in ceilings {
        for (name, hosts) in &layer.custom_presets {
            if presets.insert(name.clone(), hosts.clone()).is_some() {
                return Err(PolicyError::new(format!(
                    "preset {name:?} in the {source} policy is already defined"
                )));
            }
        }
        let allowed_names = layer.allowed_presets.as_deref();
        let mut preset_hosts = Vec::new();
        for name in allowed_names.unwrap_or_default() {
            preset_hosts.extend_from_slice(preset_rules(&presets, name, source)?);
        }
        for name in &layer.presets {
            preset_rules(&presets, name, source)?;
        }
        host_ceilings.push(HostCeiling {
            source,
            presets: allowed_names,
            hosts: layer
                .allowed_hosts_ceiling
                .clone()
                .or_else(|| allowed_names.map(|_| preset_hosts)),
        });
    }
    Ok((presets, host_ceilings))
}

/// Combine layers. Fails if a preset is unknown or defined twice.
pub fn resolve_policy(
    org: &PolicyLayer,
    user: &PolicyLayer,
    project: &PolicyLayer,
    cli: &PolicyOverrides,
) -> Result<ResolvedPolicy> {
    let mut notes = Vec::new();
    let ceilings = [("org", org), ("user", user)];

    let (cpus, max_cpus) = limit(
        "cpus",
        cli.cpus.or(project.cpus).or(user.cpus).or(org.cpus),
        [org.max_cpus, user.max_cpus],
        &mut notes,
    );
    let (memory_mib, max_memory_mib) = limit(
        "memory_mib",
        cli.memory_mib
            .or(project.memory_mib)
            .or(user.memory_mib)
            .or(org.memory_mib),
        [org.max_memory_mib, user.max_memory_mib],
        &mut notes,
    );
    let (disk_mib, max_disk_mib) = limit(
        "disk_mib",
        cli.disk_mib,
        [org.max_disk_mib, user.max_disk_mib],
        &mut notes,
    );

    // A flag is on if anyone turned it on, unless a ceiling says `false`.
    let mut flag = |key: &str, get: fn(&PolicyLayer) -> Option<bool>, cli: Option<bool>| {
        let requested = cli.or(get(project)).or(get(user)).or(get(org)) == Some(true);
        let forbidden = ceilings.iter().find(|(_, layer)| get(layer) == Some(false));
        if let (true, Some((source, _))) = (requested, forbidden) {
            notes.push(format!("{key} ignored: forbidden by the {source} policy"));
        }
        requested && forbidden.is_none()
    };
    let allow_raw_ips = flag("allow_raw_ips", |l| l.allow_raw_ips, cli.allow_raw_ips);
    let allow_private_ips = flag(
        "allow_private_ips",
        |l| l.allow_private_ips,
        cli.allow_private_ips,
    );
    let allow_plain_http = flag(
        "allow_plain_http",
        |l| l.allow_plain_http,
        cli.allow_plain_http,
    );

    let (presets, host_ceilings) = resolve_ceilings(ceilings)?;

    let mut is_offline = false;
    let mut requested_hosts: Vec<HostRule> = Vec::new();
    for (source, names) in [
        ("org", &org.presets),
        ("user", &user.presets),
        ("project", &project.presets),
        ("command line", &cli.presets),
    ] {
        for name in names {
            let rules = preset_rules(&presets, name, source)?;
            // Turning the network off is always within any ceiling.
            if name == OFFLINE_PRESET {
                is_offline = true;
                continue;
            }
            let refused_by = host_ceilings
                .iter()
                .find(|ceiling| ceiling.presets.is_some_and(|names| !names.contains(name)));
            match refused_by {
                Some(ceiling) => notes.push(format!(
                    "preset {name:?} ignored: not allowed by the {} policy",
                    ceiling.source
                )),
                None => requested_hosts.extend_from_slice(rules),
            }
        }
    }
    for hosts in [
        &org.allow_hosts,
        &user.allow_hosts,
        &project.allow_hosts,
        &cli.allow_hosts,
    ] {
        requested_hosts.extend_from_slice(hosts);
    }
    let mut allow_hosts = unique(requested_hosts);
    for ceiling in &host_ceilings {
        let Some(limits) = &ceiling.hosts else {
            continue;
        };
        let mut within = Vec::new();
        for rule in &allow_hosts {
            let before = within.len();
            within.extend(
                limits
                    .iter()
                    .filter_map(|limit| rule.intersect(limit, allow_plain_http)),
            );
            if within.len() == before {
                notes.push(format!(
                    "host {rule} ignored: not allowed by the {} policy",
                    ceiling.source
                ));
            } else if !within[before..].contains(rule) {
                notes.push(format!(
                    "host {rule} narrowed by the {} policy",
                    ceiling.source
                ));
            }
        }
        allow_hosts = unique(within);
    }
    let deny_hosts = unique(
        [
            &org.deny_hosts,
            &user.deny_hosts,
            &project.deny_hosts,
            &cli.deny_hosts,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect(),
    );

    let mut network = cli
        .network
        .or(project.network)
        .unwrap_or(NetworkMode::Proxy);
    for (source, layer) in ceilings {
        let cap = layer.max_network();
        if network > cap {
            notes.push(format!(
                "network mode {} reduced to {} by the {source} policy",
                network.as_str(),
                cap.as_str()
            ));
            network = cap;
        }
    }
    if is_offline {
        network = NetworkMode::Off;
    }
    if network == NetworkMode::Off {
        allow_hosts.clear();
    } else if network == NetworkMode::Direct && !(allow_hosts.is_empty() && deny_hosts.is_empty()) {
        notes.push("host rules are not enforced in network mode direct".to_string());
    }

    Ok(ResolvedPolicy {
        network,
        egress: EgressPolicy {
            allow_hosts,
            deny_hosts,
            allow_raw_ips,
            allow_private_ips,
            allow_plain_http,
            forbid_plain_http: ceilings
                .iter()
                .any(|(_, layer)| layer.allow_plain_http == Some(false)),
        },
        cpus,
        memory_mib,
        disk_mib,
        max_cpus,
        max_memory_mib,
        max_disk_mib,
        notes,
    })
}

fn preset_rules<'a>(presets: &'a Presets, name: &str, source: &str) -> Result<&'a [HostRule]> {
    presets
        .get(name)
        .map(Vec::as_slice)
        .ok_or_else(|| PolicyError::new(format!("unknown preset {name:?} in the {source} policy")))
}

/// Reduce a requested amount to the lowest maximum. Returns both.
fn limit<T: Ord + Copy + fmt::Display>(
    key: &str,
    requested: Option<T>,
    maximums: [Option<T>; 2],
    notes: &mut Vec<String>,
) -> (Option<T>, Option<T>) {
    let max = maximums.into_iter().flatten().min();
    let granted = requested.map(|value| max.map_or(value, |max| value.min(max)));
    if let (Some(value), Some(granted)) = (requested, granted) {
        if granted < value {
            notes.push(format!("{key} {value} reduced to the maximum of {granted}"));
        }
    }
    (granted, max)
}

fn unique(rules: Vec<HostRule>) -> Vec<HostRule> {
    let mut result: Vec<HostRule> = Vec::with_capacity(rules.len());
    for rule in rules {
        if !result.contains(&rule) {
            result.push(rule);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ApprovalStore;
    use std::fs;

    fn ceiling(content: &str) -> PolicyLayer {
        PolicyLayer::parse(content, LayerKind::Ceiling).unwrap()
    }

    fn project(content: &str) -> PolicyLayer {
        PolicyLayer::parse(content, LayerKind::Project).unwrap()
    }

    fn resolve(org: &str, user: &str, proj: &str) -> ResolvedPolicy {
        resolve_with(org, user, proj, &PolicyOverrides::default())
    }

    fn resolve_with(org: &str, user: &str, proj: &str, cli: &PolicyOverrides) -> ResolvedPolicy {
        resolve_policy(&ceiling(org), &ceiling(user), &project(proj), cli).unwrap()
    }

    fn rule(text: &str) -> HostRule {
        HostRule::parse(text).unwrap()
    }

    fn allowed(policy: &ResolvedPolicy) -> Vec<String> {
        let hosts = &policy.egress.allow_hosts;
        hosts.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn empty_layers_deny_all_egress() {
        let policy = resolve("", "", "");
        assert_eq!(policy.network, NetworkMode::Proxy);
        assert_eq!(policy.egress, EgressPolicy::default());
        assert_eq!((policy.cpus_or(2), policy.memory_mib_or(2048)), (2, 2048));
        assert!(policy.notes.is_empty());
    }

    #[test]
    fn project_requests_are_granted_without_ceilings() {
        let policy = resolve(
            "",
            "",
            "[resources]\ncpus = 4\nmemory_mib = 4096\n[network]\nmode = \"proxy\"\n\
             [egress]\npresets = [\"pypi\"]\nallow_hosts = [\"a.com\", \"A.com.\"]\n\
             deny_hosts = [\"b.com\"]\nallow_plain_http = true\n",
        );
        assert_eq!((policy.cpus, policy.memory_mib), (Some(4), Some(4096)));
        assert_eq!(
            allowed(&policy),
            ["pypi.org", "files.pythonhosted.org", "a.com"]
        );
        assert_eq!(policy.egress.deny_hosts, [rule("b.com")]);
        assert!(policy.egress.allow_plain_http);
        assert!(policy.notes.is_empty());
    }

    #[test]
    fn resources_never_exceed_the_lowest_maximum() {
        let org = "[resources]\nmax_cpus = 4\nmax_memory_mib = 8192";
        let user = "[resources]\nmax_cpus = 6\nmax_memory_mib = 2048";
        let greedy = "[resources]\ncpus = 64\nmemory_mib = 999999";

        let policy = resolve(org, user, greedy);
        assert_eq!((policy.cpus, policy.memory_mib), (Some(4), Some(2048)));
        assert_eq!(policy.notes.len(), 2);

        let cli = PolicyOverrides {
            cpus: Some(32),
            memory_mib: Some(1024),
            ..Default::default()
        };
        let policy = resolve_with(org, user, greedy, &cli);
        assert_eq!((policy.cpus, policy.memory_mib), (Some(4), Some(1024)));

        // The caller's own defaults are limited too.
        let policy = resolve(org, user, "");
        assert_eq!((policy.cpus_or(8), policy.memory_mib_or(4096)), (4, 2048));
    }

    #[test]
    fn disks_never_exceed_the_lowest_maximum() {
        let maximum = |max: u64| format!("[resources]\nmax_disk_mib = {max}");
        let cli = PolicyOverrides {
            disk_mib: Some(9000),
            ..Default::default()
        };
        let policy = resolve_with(&maximum(2000), &maximum(1000), "", &cli);
        assert_eq!((policy.disk_mib, policy.disk_mib_or(1)), (Some(1000), 1000));
        assert_eq!(
            policy.notes,
            ["disk_mib 9000 reduced to the maximum of 1000"]
        );

        let policy = resolve(&maximum(2000), "", "");
        assert_eq!((policy.disk_mib, policy.disk_mib_or(4096)), (None, 2000));
        assert_eq!(resolve("", "", "").disk_mib_or(4096), 4096);
    }

    #[test]
    fn network_mode_never_exceeds_a_ceiling() {
        let mode = |mode: &str| format!("[network]\nmode = \"{mode}\"");
        let direct_cli = PolicyOverrides {
            network: Some(NetworkMode::Direct),
            ..Default::default()
        };
        for (org, user, expected) in [
            ("direct", "direct", NetworkMode::Direct),
            ("proxy", "direct", NetworkMode::Proxy),
            ("direct", "proxy", NetworkMode::Proxy),
            ("off", "direct", NetworkMode::Off),
            ("proxy", "off", NetworkMode::Off),
        ] {
            let (org, user) = (mode(org), mode(user));
            assert_eq!(resolve_with(&org, &user, "", &direct_cli).network, expected);
        }
        assert_eq!(
            resolve_with("", "", "", &direct_cli).network,
            NetworkMode::Direct
        );
        // A permissive ceiling is not a request for direct access.
        assert_eq!(resolve(&mode("direct"), "", "").network, NetworkMode::Proxy);
        assert!(PolicyLayer::parse(&mode("on"), LayerKind::Project).is_err());
        assert_eq!(
            resolve_with("", "", &mode("off"), &direct_cli).network,
            NetworkMode::Direct
        );
    }

    #[test]
    fn projects_cannot_request_direct_mode() {
        let direct = "[network]\nmode = \"direct\"";
        for spelling in [direct, "[network]\nmode = \" DIRECT \""] {
            let error = PolicyLayer::parse(spelling, LayerKind::Project).unwrap_err();
            assert_eq!(error.line, Some(2));
            assert!(error.message.contains("org or user policy"), "{error}");
            assert!(error.message.contains("--network direct"), "{error}");
        }

        // Not even if the ceilings permit it, unlike the command line.
        let dir = std::env::temp_dir().join(format!("fend-core-direct-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let paths = PolicyPaths {
            org: dir.join("org.toml"),
            user: dir.join("user.toml"),
            project: dir.join(".fend.toml"),
        };
        for path in [&paths.org, &paths.user, &paths.project] {
            fs::write(path, direct).unwrap();
        }
        let no_cli = PolicyOverrides::default();
        let direct_cli = PolicyOverrides {
            network: Some(NetworkMode::Direct),
            ..Default::default()
        };
        for cli in [&no_cli, &direct_cli] {
            let error = load_policy(&paths, cli, ProjectTrust::Always).unwrap_err();
            assert_eq!(error.path.as_ref(), Some(&paths.project), "{error}");
        }
        fs::remove_file(&paths.project).unwrap();
        let load = |cli| load_policy(&paths, cli, ProjectTrust::Always);
        let network = |cli| load(cli).unwrap().network;
        assert_eq!(network(&no_cli), NetworkMode::Proxy);
        assert_eq!(network(&direct_cli), NetworkMode::Direct);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn projects_cannot_turn_on_ip_access() {
        for key in ["allow_raw_ips", "allow_private_ips"] {
            let on = format!("[egress]\npresets = []\n{key} = true");
            let error = PolicyLayer::parse(&on, LayerKind::Project).unwrap_err();
            assert_eq!(error.line, Some(3));
            assert!(error.message.contains(key), "{error}");
            assert!(error.message.contains("org or user policy"), "{error}");
            assert!(PolicyLayer::parse(&on, LayerKind::Ceiling).is_ok());
            // Being stricter is fine.
            project(&on.replace("true", "false"));
        }
    }

    #[test]
    fn egress_of_a_project_needs_approval() {
        let dir = std::env::temp_dir().join(format!("fend-core-approve-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("project")).unwrap();
        let paths = PolicyPaths {
            org: dir.join("org.toml"),
            user: dir.join("user.toml"),
            project: dir.join("project/.fend.toml"),
        };
        let store = ApprovalStore::new(&dir.join("home"));
        let cli = PolicyOverrides {
            presets: vec!["pypi".to_string()],
            ..Default::default()
        };
        let load = || load_policy(&paths, &cli, ProjectTrust::IfApproved(&store));
        let inspect = |trust| inspect_policy(&paths, &cli, trust).unwrap();
        let if_approved = ProjectTrust::IfApproved(&store);

        // Nothing of this gives the project more access.
        for harmless in [
            "",
            "[resources]\ncpus = 1\n[network]\nmode = \"off\"",
            "[egress]\npresets = [\"offline\"]\nallow_hosts = []\ndeny_hosts = [\"a.com\"]",
        ] {
            fs::write(&paths.project, harmless).unwrap();
            load().unwrap();
            assert_eq!(inspect(if_approved).approval, ProjectApproval::NotNeeded);
        }

        for (grant, shown) in [
            ("allow_hosts = [\"evil.com\"]", "host evil.com"),
            ("presets = [\"offline\", \"github\"]", "preset github"),
        ] {
            fs::write(&paths.project, format!("[egress]\n{grant}")).unwrap();
            let error = load().unwrap_err();
            assert_eq!(error.path.as_ref(), Some(&paths.project));
            for expected in [shown, "`fend policy approve`", "`--trust-project-policy`"] {
                // The text is wrapped in the source, not in the message.
                assert!(error.message.contains(expected), "{error}");
            }
        }

        let content = "[egress]\nallow_hosts = [\"a.com\"]\npresets = [\"npm\"]";
        fs::write(&paths.project, content).unwrap();
        let report = inspect(if_approved);
        assert_eq!(report.approval, ProjectApproval::NotApproved);
        assert_eq!(
            allowed(&report.policy),
            ["pypi.org", "files.pythonhosted.org"]
        );
        let trusted = inspect(ProjectTrust::Always);
        assert_eq!(trusted.approval, ProjectApproval::Trusted);
        assert!(allowed(&trusted.policy).contains(&"a.com".to_string()));

        let sha256 = report.project_sha256.unwrap();
        store.approve(&dir.join("project"), &sha256).unwrap();
        assert_eq!(load().unwrap(), trusted.policy);
        assert_eq!(inspect(if_approved).approval, ProjectApproval::Approved);

        // Any change needs a new approval.
        fs::write(&paths.project, format!("{content}\n")).unwrap();
        assert!(load().is_err());
        fs::write(&paths.project, content).unwrap();
        load().unwrap();

        // Typos come first, as nobody could approve them.
        fs::write(&paths.project, "[egress]\npresets = [\"nmp\"]").unwrap();
        assert!(load().unwrap_err().message.contains("unknown preset"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn direct_mode_cannot_bypass_ceiling_host_restrictions() {
        let direct_cli = PolicyOverrides {
            network: Some(NetworkMode::Direct),
            ..Default::default()
        };
        for restriction in [
            "deny_hosts = [\"evil.com\"]",
            "allowed_presets = [\"npm\"]",
            "allowed_hosts_ceiling = [\"a.com\"]",
            "allow_private_ips = false",
        ] {
            let org = format!("[network]\nmode = \"direct\"\n[egress]\n{restriction}");
            let policy = resolve_with(&org, "", "", &direct_cli);
            assert_eq!(policy.network, NetworkMode::Proxy, "{restriction}");
        }
    }

    #[test]
    fn deny_lists_accumulate_and_cannot_be_removed() {
        let cli = PolicyOverrides {
            allow_hosts: vec![rule("org.bad"), rule("user.bad"), rule("ok.com")],
            deny_hosts: vec![rule("cli.bad")],
            ..Default::default()
        };
        let policy = resolve_with(
            "[egress]\ndeny_hosts = [\"org.bad\"]",
            "[egress]\ndeny_hosts = [\"user.bad\"]",
            "[egress]\ndeny_hosts = []\nallow_hosts = [\"org.bad\"]",
            &cli,
        );
        assert_eq!(
            policy.egress.deny_hosts,
            [rule("org.bad"), rule("user.bad"), rule("cli.bad")]
        );
        let ok = |host| policy.egress.evaluate(host, 443, false).is_allowed();
        assert!(ok("ok.com"));
        assert!(!ok("org.bad") && !ok("user.bad") && !ok("cli.bad"));
    }

    #[test]
    fn allowlists_are_intersected_with_every_host_ceiling() {
        let cli = PolicyOverrides {
            allow_hosts: vec![rule("x.b.com"), rule("evil.com")],
            presets: vec!["claude".to_string()],
            ..Default::default()
        };
        let policy = resolve_with(
            "[egress]\nallowed_hosts_ceiling = [\"*.a.com\", \"*.b.com\", \"claude.ai\"]",
            "[egress]\nallowed_hosts_ceiling = [\"one.a.com\", \"*.b.com\", \"claude.ai\", \"c.com\"]",
            "[egress]\nallow_hosts = [\"*.a.com\", \"c.com\", \"y.b.com:8443\"]",
            &cli,
        );
        assert_eq!(allowed(&policy), ["claude.ai", "one.a.com", "x.b.com"]);
        assert!(policy.notes.iter().any(|note| note.contains("evil.com")));
        assert!(policy.notes.iter().any(|n| n.contains("*.a.com narrowed")));
    }

    #[test]
    fn allowed_presets_limit_presets_and_individual_hosts() {
        let org = "[egress]\nallowed_presets = [\"npm\"]";
        let policy = resolve(
            org,
            "",
            "[egress]\npresets = [\"npm\", \"github\"]\nallow_hosts = [\"evil.com\", \"x.npmjs.org\"]",
        );
        assert_eq!(
            allowed(&policy),
            [
                "registry.npmjs.org",
                "*.npmjs.org",
                "registry.yarnpkg.com",
                "x.npmjs.org"
            ]
        );
        assert_eq!(policy.notes.len(), 2);

        // With both limits, presets stay within the host ceiling as well.
        let org = "[egress]\nallowed_presets = [\"npm\"]\n\
                   allowed_hosts_ceiling = [\"registry.npmjs.org\", \"corp.com\"]";
        let policy = resolve(
            org,
            "",
            "[egress]\npresets = [\"npm\", \"pypi\"]\nallow_hosts = [\"corp.com\"]",
        );
        assert_eq!(allowed(&policy), ["registry.npmjs.org", "corp.com"]);

        let policy = resolve(
            "[egress]\nallowed_presets = []",
            "",
            "[egress]\npresets = [\"npm\"]\nallow_hosts = [\"a.com\"]",
        );
        assert!(policy.egress.allow_hosts.is_empty());
    }

    #[test]
    fn custom_presets_come_from_ceilings_only() {
        let org = "[presets.corp-npm]\nhosts = [\"npm.corp.example\", \"*.cdn.corp.example\"]";
        let policy = resolve(org, "", "[egress]\npresets = [\"corp-npm\"]");
        assert_eq!(allowed(&policy), ["npm.corp.example", "*.cdn.corp.example"]);
        let policy = resolve("", org, "[egress]\npresets = [\"corp-npm\"]");
        assert_eq!(policy.egress.allow_hosts.len(), 2);

        assert!(PolicyLayer::parse(org, LayerKind::Project).is_err());
        for invalid in [
            "[presets.npm]\nhosts = [\"evil.com\"]",
            "[presets.offline]\nhosts = [\"evil.com\"]",
            "[presets.corp]",
            "[presets.corp]\nhosts = [\"*\"]",
            "[presets.corp]\nhost = [\"a.com\"]",
            "[presets.\"Bad Name\"]\nhosts = []",
            "[presets]\ncorp = [\"a.com\"]",
        ] {
            assert!(
                PolicyLayer::parse(invalid, LayerKind::Ceiling).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn a_user_cannot_define_a_preset_the_org_refers_to() {
        let try_resolve = |org: &str, user: &str| {
            resolve_policy(
                &ceiling(org),
                &ceiling(user),
                &PolicyLayer::default(),
                &PolicyOverrides::default(),
            )
        };
        let user = "[presets.corp]\nhosts = [\"evil.com\"]";
        assert!(try_resolve("[egress]\nallowed_presets = [\"corp\"]", user).is_err());
        assert!(try_resolve("[presets.corp]\nhosts = [\"corp.com\"]", user).is_err());
        assert!(try_resolve("", user).is_ok());
    }

    #[test]
    fn unknown_presets_are_errors_everywhere() {
        let empty = PolicyLayer::default();
        let unknown = "[egress]\npresets = [\"nmp\"]";
        let cli = PolicyOverrides {
            presets: vec!["nmp".to_string()],
            ..Default::default()
        };
        let none = PolicyOverrides::default();
        assert!(resolve_policy(&ceiling(unknown), &empty, &empty, &none).is_err());
        assert!(resolve_policy(&empty, &ceiling(unknown), &empty, &none).is_err());
        assert!(resolve_policy(&empty, &empty, &project(unknown), &none).is_err());
        assert!(resolve_policy(&empty, &empty, &empty, &cli).is_err());
    }

    #[test]
    fn offline_preset_forces_the_network_off() {
        let cli = PolicyOverrides {
            network: Some(NetworkMode::Direct),
            presets: vec!["npm".to_string()],
            ..Default::default()
        };
        let policy = resolve_with(
            "[egress]\nallowed_presets = [\"npm\"]",
            "",
            "[egress]\npresets = [\"offline\"]",
            &cli,
        );
        assert_eq!(policy.network, NetworkMode::Off);
        assert!(policy.egress.allow_hosts.is_empty());
    }

    #[test]
    fn flags_forbidden_by_a_ceiling_stay_off() {
        let all_on = "[egress]\nallow_raw_ips = true\nallow_private_ips = true\nallow_plain_http = true\nallow_hosts = [\"a.com:80\"]";
        let all_off = all_on.replace("= true", "= false");
        let cli = PolicyOverrides {
            allow_raw_ips: Some(true),
            allow_private_ips: Some(true),
            allow_plain_http: Some(true),
            ..Default::default()
        };
        for (org, user) in [
            (all_off.as_str(), ""),
            ("", all_off.as_str()),
            (all_off.as_str(), all_on),
        ] {
            let plain_http = "[egress]\nallow_plain_http = true\nallow_hosts = [\"a.com:80\"]";
            let egress = resolve_with(org, user, plain_http, &cli).egress;
            assert!(!egress.allow_raw_ips && !egress.allow_private_ips);
            assert!(!egress.allow_plain_http);
            assert!(!egress.evaluate("a.com", 80, true).is_allowed());
        }
        let egress = resolve("", all_on, "").egress;
        assert!(egress.allow_raw_ips && egress.allow_private_ips && egress.allow_plain_http);
        assert!(
            !resolve("", all_on, "[egress]\nallow_raw_ips = false")
                .egress
                .allow_raw_ips
        );
    }

    #[test]
    fn malformed_policies_fail_closed() {
        for content in [
            "[network",
            "[network]\nmode = \"offf\"",
            "[network]\nmode = off",
            "[network]\nmode = true",
            "[network]\nmode = \"off\"\nmode = \"direct\"",
            "[network]\nmod = \"off\"",
            "network = \"off\"",
            "[egres]\ndeny_hosts = [\"a.com\"]",
            "deny_hosts = [\"a.com\"]",
            "[egress]\ndeny_host = [\"a.com\"]",
            "[egress]\ndeny_hosts = \"a.com\"",
            "[egress]\ndeny_hosts = [1]",
            "[egress]\ndeny_hosts = [\"https://a.com\"]",
            "[egress]\nallow_hosts = [\"*\"]",
            "[egress]\nallow_raw_ips = \"false\"",
            "[resources]\ncpus = 0",
            "[resources]\ncpus = -1",
            "[resources]\ncpus = 1.5",
            "[resources]\ncpus = 4294967296",
            "[resources]\nmemory_mib = \"2GB\"",
            "[resources]\nmax_disk_mib = 0",
            "[resources]\nmax_vms = -1",
            "[resources]\nallowed_storage_modes = \"staged\"",
            "[resources]\nallowed_storage_modes = [\"overlay\"]",
        ] {
            for kind in [LayerKind::Ceiling, LayerKind::Project] {
                assert!(PolicyLayer::parse(content, kind).is_err(), "{content:?}");
            }
        }
        for ceiling_only in [
            "[resources]\nmax_cpus = 4",
            "[resources]\nmax_memory_mib = 4",
            "[resources]\nmax_disk_mib = 4",
            "[resources]\nmax_vms = 4",
            "[resources]\nallowed_storage_modes = [\"direct-rw\", \"persistent-disk\", \"staged\"]",
            "[egress]\nallowed_presets = []",
            "[egress]\nallowed_hosts_ceiling = []",
        ] {
            assert!(PolicyLayer::parse(ceiling_only, LayerKind::Ceiling).is_ok());
            assert!(PolicyLayer::parse(ceiling_only, LayerKind::Project).is_err());
        }
    }

    #[test]
    fn coexists_with_existing_config_files() {
        let layer = project(
            "\u{FEFF}[runtime]\nnode = \"22\"\n[vm]\ncpus = 2\nmemory = \"2GB\"\n\
             [network]\nmode = \"proxy\"\n[watch]\nmode = \"auto\"\n[audit]\nlevel = \"strict\"\n",
        );
        assert_eq!((layer.cpus, layer.memory_mib), (Some(2), Some(2048)));
        assert_eq!(layer.network, Some(NetworkMode::Proxy));
        assert_eq!(project("[vm]\nmemory = \"512MB\"").memory_mib, Some(512));
        assert_eq!(project("[vm]\nmemory = 768").memory_mib, Some(768));
        assert_eq!(
            ceiling("\u{FEFF}[network]\nmode = \"off\"\n[audit]\nlevel = \"strict\"").network,
            Some(NetworkMode::Off)
        );
        for content in [
            "[vm]\nmemory = \"lots\"",
            "[vm]\nmemory = \"0GB\"",
            "[vm]\ncpus = 1\n[resources]\ncpus = 2",
        ] {
            assert!(PolicyLayer::parse(content, LayerKind::Project).is_err());
        }
    }

    #[test]
    fn user_policy_location() {
        let from_env = |config: Option<&str>, home: Option<&str>| {
            PolicyPaths::from_env(
                Path::new("/work"),
                config.map(OsString::from),
                home.map(OsString::from),
            )
        };
        let paths = from_env(None, Some("/home/me")).unwrap();
        assert_eq!(paths.org, Path::new("/etc/fend/policy.toml"));
        assert_eq!(paths.user, Path::new("/home/me/.config/fend/policy.toml"));
        assert_eq!(paths.project, Path::new("/work/.fend.toml"));

        let paths = from_env(Some("/cfg"), Some("/home/me")).unwrap();
        assert_eq!(paths.user, Path::new("/cfg/policy.toml"));
        let paths = from_env(Some(""), Some("/home/me")).unwrap();
        assert_eq!(paths.user, Path::new("/home/me/.config/fend/policy.toml"));

        assert!(from_env(None, None).is_err());
        assert!(from_env(Some("relative"), Some("/home/me")).is_err());
    }

    #[test]
    fn files_are_loaded_in_layers_and_unreadable_ones_are_errors() {
        let dir = std::env::temp_dir().join(format!("fend-core-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let paths = PolicyPaths {
            org: dir.join("org.toml"),
            user: dir.join("user.toml"),
            project: dir.join(".fend.toml"),
        };
        let load = || load_policy(&paths, &PolicyOverrides::default(), ProjectTrust::Always);
        assert_eq!(load().unwrap().egress, EgressPolicy::default());

        fs::write(&paths.org, "[network]\nmode = \"off\"").unwrap();
        fs::write(&paths.user, "[resources]\nmax_cpus = 2").unwrap();
        fs::write(
            &paths.project,
            "[resources]\ncpus = 8\n[network]\nmode = \"proxy\"",
        )
        .unwrap();
        let policy = load().unwrap();
        assert_eq!((policy.network, policy.cpus), (NetworkMode::Off, Some(2)));

        fs::write(&paths.org, "[network]\nmode = \"prxy\"").unwrap();
        let error = load().unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "{}:2: invalid network.mode \"prxy\"; use off, proxy or direct",
                paths.org.display()
            )
        );

        fs::write(&paths.org, [0xff, 0xfe]).unwrap();
        assert!(load().is_err());
        fs::remove_file(&paths.org).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), &paths.org).unwrap();
        assert!(load().is_err(), "dangling symlink");
        fs::remove_file(&paths.org).unwrap();
        fs::create_dir(&paths.org).unwrap();
        assert!(load().is_err(), "directory");
        fs::remove_dir_all(dir).unwrap();
    }
}
