//! Command-line syntax. Nothing here touches the system.
//!
//! Options belong to fend up to the first word that is not one, or up to `--`.
//! Everything after that belongs to the sandboxed command and is not looked at.
//! Options that take a value accept `--name value` and `--name=value`.

use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use fend_audit::Severity;
use fend_core::policy::{HostRule, NetworkMode};
use fend_core::storage::{ExtraShare, StorageMode, MAX_DISK_MIB};

use crate::env_file::redact_args;

/// Severity from which on an install is blocked, and `fend audit` fails.
pub const DEFAULT_AUDIT_THRESHOLD: Severity = Severity::High;

const DEFAULT_START_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_START_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(HelpTopic),
    Version,
    Run {
        options: ExecOptions,
        command: Vec<String>,
    },
    Shell(ExecOptions),
    Claude {
        options: ExecOptions,
        args: Vec<String>,
    },
    Audit(AuditOptions),
    Setup(SetupOptions),
    Doctor {
        json: bool,
    },
    Status {
        json: bool,
    },
    Diff(StagedOptions),
    Apply(StagedOptions),
    Stop(Target),
    Destroy(Target),
    Log {
        workspace: Option<PathBuf>,
        json: bool,
    },
    Policy(PolicyOptions),
    ApprovePolicy {
        workspace: Option<PathBuf>,
    },
    Daemon(DaemonAction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpTopic {
    General,
    Run,
    Shell,
    Claude,
    Audit,
    Setup,
    Doctor,
    Status,
    Diff,
    Apply,
    Stop,
    Destroy,
    Log,
    Policy,
    Daemon,
}

/// Requests that take part in the layered policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyFlags {
    pub network: Option<NetworkMode>,
    pub presets: Vec<String>,
    pub allow_hosts: Vec<HostRule>,
    pub deny_hosts: Vec<HostRule>,
    pub cpus: Option<u16>,
    pub memory_mib: Option<u32>,
    pub storage: Option<StorageMode>,
    /// Only together with a storage mode that has a disk.
    pub disk_mib: Option<u64>,
    /// Grant what the project asks for even if it is not approved.
    pub trust_project_policy: bool,
}

/// A guest port to make available on the host's loopback interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortMapping {
    pub guest: u16,
    /// `None` takes any free port.
    pub host: Option<u16>,
}

/// How to treat commands that install packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditMode {
    /// Block installs with findings of at least this severity.
    Enforce(Severity),
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOptions {
    pub policy: PolicyFlags,
    pub egress_proxy_sock: Option<PathBuf>,
    pub ca_cert: Option<PathBuf>,
    pub isolated: bool,
    /// Image of a root filesystem to use instead of fend's own.
    pub rootfs: Option<PathBuf>,
    /// Their paths may still be relative.
    pub ro_shares: Vec<ExtraShare>,
    /// Whether to forward every port that the command opens. `None` leaves it to
    /// `$FEND_FORWARD_PORTS`.
    pub forward_ports: Option<bool>,
    /// Ports to forward in any case.
    pub port_mappings: Vec<PortMapping>,
    pub env_files: Vec<PathBuf>,
    pub audit: AuditMode,
    pub workspace: Option<PathBuf>,
    /// How long the VM may take to boot and to start the command.
    pub start_timeout: Duration,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            policy: PolicyFlags::default(),
            egress_proxy_sock: None,
            ca_cert: None,
            isolated: false,
            rootfs: None,
            ro_shares: Vec::new(),
            forward_ports: None,
            port_mappings: Vec::new(),
            env_files: Vec::new(),
            audit: AuditMode::Enforce(DEFAULT_AUDIT_THRESHOLD),
            workspace: None,
            start_timeout: DEFAULT_START_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditOptions {
    /// A lockfile, or a directory with lockfiles.
    pub path: Option<PathBuf>,
    pub threshold: Severity,
    pub json: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupOptions {
    pub rebuild_rootfs: bool,
    pub force_downloads: bool,
    pub skip_claude: bool,
    pub verbose: bool,
}

/// Whose staged changes to look at or apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StagedOptions {
    pub workspace: Option<PathBuf>,
    /// Needed if the project has several VMs with staged changes.
    pub vm_id: Option<String>,
    pub json: bool,
}

/// Whose VMs to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    CurrentDir,
    Workspace(PathBuf),
    All,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyOptions {
    pub workspace: Option<PathBuf>,
    pub policy: PolicyFlags,
    pub list_presets: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonAction {
    Start,
    Stop,
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// The argument may be a secret, so it is redacted when displayed.
    UnknownOption(String),
    UnexpectedArgument(String),
    MissingValue(String),
    UnexpectedValue(String),
    InvalidValue {
        option: String,
        reason: String,
    },
    Conflict(&'static str, &'static str),
    MissingCommand,
    MissingDaemonAction,
    /// A subcommand after options, where it would run as a program.
    MisplacedSubcommand(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |argument: &String| redact_args(std::slice::from_ref(argument)).join(" ");
        match self {
            Self::UnknownOption(option) => write!(f, "unknown option {:?}", redacted(option)),
            Self::UnexpectedArgument(argument) => {
                write!(f, "unexpected argument {:?}", redacted(argument))
            }
            Self::MissingValue(option) => write!(f, "{option} needs a value"),
            Self::UnexpectedValue(option) => write!(f, "{option} does not take a value"),
            Self::InvalidValue { option, reason } => write!(f, "invalid {option}: {reason}"),
            Self::Conflict(a, b) => write!(f, "{a} cannot be combined with {b}"),
            Self::MissingCommand => write!(f, "no command given"),
            Self::MissingDaemonAction => write!(f, "expected start, stop or status"),
            Self::MisplacedSubcommand(name) => write!(
                f,
                "put {name:?} before its options (`fend {name} ...`), or use `--` to run a \
                 program of that name"
            ),
        }
    }
}

impl std::error::Error for CliError {}

type Result<T> = std::result::Result<T, CliError>;

fn invalid(option: &str, reason: impl fmt::Display) -> CliError {
    CliError::InvalidValue {
        option: option.to_string(),
        reason: reason.to_string(),
    }
}

// ── Reading arguments ───────────────────────────────────────────────

enum Arg {
    /// Without its inline value, which [`Args::value`] returns.
    Option(String),
    Separator,
    Word(String),
}

struct Args {
    rest: VecDeque<String>,
    /// The option read last, and what followed its `=`.
    inline: Option<(String, String)>,
}

impl Args {
    fn new(args: impl IntoIterator<Item = String>) -> Self {
        Self {
            rest: args.into_iter().collect(),
            inline: None,
        }
    }

    fn next(&mut self) -> Result<Option<Arg>> {
        self.finish_option()?;
        let Some(arg) = self.rest.pop_front() else {
            return Ok(None);
        };
        Ok(Some(if arg == "--" {
            Arg::Separator
        } else if arg.starts_with("--") {
            match arg.split_once('=') {
                Some((name, value)) => {
                    self.inline = Some((name.to_string(), value.to_string()));
                    Arg::Option(name.to_string())
                }
                None => Arg::Option(arg),
            }
        } else if arg.starts_with('-') && arg != "-" {
            Arg::Option(arg)
        } else {
            Arg::Word(arg)
        }))
    }

    /// Fail if the last option was given a value that it did not use.
    fn finish_option(&mut self) -> Result<()> {
        match self.inline.take() {
            Some((option, _)) => Err(CliError::UnexpectedValue(option)),
            None => Ok(()),
        }
    }

    /// The value of the option that was just read. One that starts with a dash
    /// must be given inline, so that a forgotten value never swallows an option.
    fn value(&mut self, option: &str) -> Result<String> {
        let value = match self.inline.take() {
            Some((_, value)) => Some(value),
            None if self.rest.front().is_some_and(|next| next.starts_with('-')) => None,
            None => self.rest.pop_front(),
        };
        value
            .filter(|value| !value.is_empty())
            .ok_or_else(|| CliError::MissingValue(option.to_string()))
    }

    fn path(&mut self, option: &str) -> Result<PathBuf> {
        self.value(option).map(PathBuf::from)
    }

    fn positive<T: FromStr + PartialEq + Default>(&mut self, option: &str) -> Result<T> {
        let text = self.value(option)?;
        text.parse()
            .ok()
            .filter(|number| *number != T::default())
            .ok_or_else(|| invalid(option, format!("{text:?} is not a usable positive number")))
    }

    fn severity(&mut self, option: &str) -> Result<Severity> {
        let text = self.value(option)?;
        text.parse()
            .ok()
            .filter(|severity| *severity != Severity::Unknown)
            .ok_or_else(|| {
                invalid(
                    option,
                    format!("{text:?} is not low, medium, high or critical"),
                )
            })
    }

    /// `<tag>=<host_path>`
    fn share(&mut self, option: &str) -> Result<ExtraShare> {
        let text = self.value(option)?;
        let (tag, path) = text
            .split_once('=')
            .filter(|(_, path)| !path.is_empty())
            .ok_or_else(|| invalid(option, format!("{text:?} is not <tag>=<host_path>")))?;
        ExtraShare::check_tag(tag).map_err(|error| invalid(option, error))?;
        Ok(ExtraShare {
            tag: tag.to_string(),
            host_path: path.into(),
        })
    }

    /// `<guest>[:<host>]`
    fn port_mapping(&mut self, option: &str) -> Result<PortMapping> {
        let text = self.value(option)?;
        let port = |port: &str| {
            let port = port.parse().ok().filter(|port| *port != 0);
            port.ok_or_else(|| {
                let reason = format!("{text:?} is not <guest>[:<host>] with ports from 1 to 65535");
                invalid(option, reason)
            })
        };
        Ok(match text.split_once(':') {
            Some((guest, host)) => PortMapping {
                guest: port(guest)?,
                host: Some(port(host)?),
            },
            None => PortMapping {
                guest: port(&text)?,
                host: None,
            },
        })
    }

    fn unknown_option(&mut self, option: String) -> CliError {
        match self.inline.take() {
            Some((option, value)) => CliError::UnknownOption(format!("{option}={value}")),
            None => CliError::UnknownOption(option),
        }
    }

    fn into_rest(mut self) -> Result<Vec<String>> {
        self.finish_option()?;
        Ok(self.rest.into())
    }
}

// ── Parsing ─────────────────────────────────────────────────────────

/// Parse the arguments after the program's name.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command> {
    let mut args: VecDeque<String> = args.into_iter().collect();
    let Some(first) = args.front() else {
        return Ok(Command::Help(HelpTopic::General));
    };
    match first.as_str() {
        "-h" | "--help" => return Ok(Command::Help(HelpTopic::General)),
        "-V" | "--version" => return Ok(Command::Version),
        _ => {}
    }
    let Some(topic) = subcommand(first) else {
        return parse_exec(HelpTopic::General, Args::new(args));
    };
    args.pop_front();
    let args = Args::new(args);
    match topic {
        HelpTopic::General => parse_help(args),
        HelpTopic::Run | HelpTopic::Shell | HelpTopic::Claude => parse_exec(topic, args),
        HelpTopic::Audit => parse_audit(args),
        HelpTopic::Setup => parse_setup(args),
        HelpTopic::Doctor => parse_json(topic, args, |json| Command::Doctor { json }),
        HelpTopic::Status => parse_json(topic, args, |json| Command::Status { json }),
        HelpTopic::Diff => parse_staged(topic, args, Command::Diff),
        HelpTopic::Apply => parse_staged(topic, args, Command::Apply),
        HelpTopic::Stop => parse_target(topic, args, Command::Stop),
        HelpTopic::Destroy => parse_target(topic, args, Command::Destroy),
        HelpTopic::Log => parse_log(args),
        HelpTopic::Policy => parse_policy(args),
        HelpTopic::Daemon => parse_daemon(args),
    }
}

fn subcommand(name: &str) -> Option<HelpTopic> {
    Some(match name {
        "help" => HelpTopic::General,
        "run" => HelpTopic::Run,
        "shell" => HelpTopic::Shell,
        "claude" => HelpTopic::Claude,
        "audit" => HelpTopic::Audit,
        "setup" => HelpTopic::Setup,
        "doctor" => HelpTopic::Doctor,
        "status" => HelpTopic::Status,
        "diff" => HelpTopic::Diff,
        "apply" => HelpTopic::Apply,
        "stop" => HelpTopic::Stop,
        "destroy" => HelpTopic::Destroy,
        "log" => HelpTopic::Log,
        "policy" => HelpTopic::Policy,
        "daemon" => HelpTopic::Daemon,
        _ => return None,
    })
}

fn is_help(option: &str) -> bool {
    matches!(option, "-h" | "--help")
}

fn parse_help(mut args: Args) -> Result<Command> {
    let topic = match args.next()? {
        None => HelpTopic::General,
        Some(Arg::Word(name)) => subcommand(&name).ok_or(CliError::UnexpectedArgument(name))?,
        Some(Arg::Option(option)) if is_help(&option) => HelpTopic::General,
        Some(Arg::Option(option)) => return Err(args.unknown_option(option)),
        Some(Arg::Separator) => return Err(CliError::UnexpectedArgument("--".to_string())),
    };
    Ok(Command::Help(topic))
}

/// Handle an option of the policy layers. False if it is not one.
fn parse_policy_flag(flags: &mut PolicyFlags, option: &str, args: &mut Args) -> Result<bool> {
    match option {
        "--network" => {
            let text = args.value(option)?;
            // `NetworkMode::parse` also takes the looser words of old files.
            let mode = [NetworkMode::Off, NetworkMode::Proxy, NetworkMode::Direct]
                .into_iter()
                .find(|mode| mode.as_str() == text)
                .ok_or_else(|| invalid(option, format!("{text:?} is not off, proxy or direct")))?;
            flags.network = Some(mode);
        }
        "--preset" => flags.presets.push(args.value(option)?),
        "--allow-host" => {
            let rule = HostRule::parse(&args.value(option)?);
            flags
                .allow_hosts
                .push(rule.map_err(|e| invalid(option, e))?);
        }
        "--deny-host" => {
            let rule = HostRule::parse_allowing_any(&args.value(option)?);
            flags.deny_hosts.push(rule.map_err(|e| invalid(option, e))?);
        }
        "--storage" => {
            let text = args.value(option)?;
            // `StorageMode::parse` ignores case, unlike the other options here.
            let mode = StorageMode::ALL
                .into_iter()
                .find(|mode| mode.as_str() == text)
                .ok_or_else(|| {
                    let reason = format!("{text:?} is not direct-rw, persistent-disk or staged");
                    invalid(option, reason)
                })?;
            flags.storage = Some(mode);
        }
        "--disk-mb" => {
            let size = args.positive(option)?;
            if size > MAX_DISK_MIB {
                return Err(invalid(
                    option,
                    format!("at most {MAX_DISK_MIB} is possible"),
                ));
            }
            flags.disk_mib = Some(size);
        }
        "--trust-project-policy" => flags.trust_project_policy = true,
        _ => return Ok(false),
    }
    Ok(true)
}

/// A disk size must not be ignored silently.
fn check_storage_flags(flags: &PolicyFlags) -> Result<()> {
    if flags.disk_mib.is_some() && !flags.storage.is_some_and(StorageMode::uses_disk) {
        let reason = "only --storage persistent-disk and --storage staged use a disk";
        return Err(invalid("--disk-mb", reason));
    }
    Ok(())
}

/// `fend run`, `fend shell`, `fend claude`, and a command without subcommand,
/// for which `topic` is `General`.
fn parse_exec(topic: HelpTopic, mut args: Args) -> Result<Command> {
    let mut options = ExecOptions::default();
    let mut no_audit = false;
    let mut threshold = None;
    let mut command = Vec::new();

    while let Some(arg) = args.next()? {
        let option = match arg {
            Arg::Option(option) => option,
            Arg::Separator => {
                command = args.into_rest()?;
                break;
            }
            Arg::Word(word) => {
                if topic == HelpTopic::General && subcommand(&word).is_some() {
                    return Err(CliError::MisplacedSubcommand(word));
                }
                command.push(word);
                command.extend(args.into_rest()?);
                break;
            }
        };
        if parse_policy_flag(&mut options.policy, &option, &mut args)? {
            continue;
        }
        match option.as_str() {
            help if is_help(help) => return Ok(Command::Help(topic)),
            "--cpus" => options.policy.cpus = Some(args.positive(&option)?),
            "--memory" => options.policy.memory_mib = Some(args.positive(&option)?),
            "--egress-proxy-sock" => options.egress_proxy_sock = Some(args.path(&option)?),
            "--ca-cert" => options.ca_cert = Some(args.path(&option)?),
            "--isolated" => options.isolated = true,
            "--rootfs" => options.rootfs = Some(args.path(&option)?),
            "--ro-share" => {
                let share = args.share(&option)?;
                if options.ro_shares.iter().any(|other| other.tag == share.tag) {
                    let reason = format!("the tag {:?} is used twice", share.tag);
                    return Err(invalid(&option, reason));
                }
                options.ro_shares.push(share);
            }
            "--forward-ports" => options.forward_ports = Some(true),
            "--no-forward-ports" => options.forward_ports = Some(false),
            "--forward-port" => {
                let mapping = args.port_mapping(&option)?;
                let is_taken = |other: &PortMapping| other.host == mapping.host;
                if let (Some(host), true) =
                    (mapping.host, options.port_mappings.iter().any(is_taken))
                {
                    return Err(invalid(&option, format!("host port {host} is used twice")));
                }
                options.port_mappings.push(mapping);
            }
            "--env-file" => options.env_files.push(args.path(&option)?),
            "--no-audit" => no_audit = true,
            "--audit-threshold" => threshold = Some(args.severity(&option)?),
            "--workspace" => options.workspace = Some(args.path(&option)?),
            "--timeout" => {
                let seconds: u64 = args.positive(&option)?;
                if seconds > MAX_START_TIMEOUT_SECS {
                    let reason = format!("at most {MAX_START_TIMEOUT_SECS} seconds are possible");
                    return Err(invalid(&option, reason));
                }
                options.start_timeout = Duration::from_secs(seconds);
            }
            _ => return Err(args.unknown_option(option)),
        }
    }

    check_storage_flags(&options.policy)?;
    options.audit = match (no_audit, threshold) {
        (true, Some(_)) => return Err(CliError::Conflict("--no-audit", "--audit-threshold")),
        (true, None) => AuditMode::Off,
        (false, threshold) => AuditMode::Enforce(threshold.unwrap_or(DEFAULT_AUDIT_THRESHOLD)),
    };
    if options.egress_proxy_sock.is_some() {
        match options.policy.network {
            Some(NetworkMode::Off) => {
                return Err(CliError::Conflict("--egress-proxy-sock", "--network off"));
            }
            Some(NetworkMode::Direct) => {
                return Err(CliError::Conflict(
                    "--egress-proxy-sock",
                    "--network direct",
                ));
            }
            Some(NetworkMode::Proxy) | None => {}
        }
    }
    match topic {
        HelpTopic::Shell => match command.into_iter().next() {
            Some(word) => Err(CliError::UnexpectedArgument(word)),
            None => Ok(Command::Shell(options)),
        },
        HelpTopic::Claude => {
            options.isolated = true;
            Ok(Command::Claude {
                options,
                args: command,
            })
        }
        _ if command.first().is_none_or(String::is_empty) => Err(CliError::MissingCommand),
        _ => Ok(Command::Run { options, command }),
    }
}

fn parse_audit(mut args: Args) -> Result<Command> {
    let mut options = AuditOptions {
        path: None,
        threshold: DEFAULT_AUDIT_THRESHOLD,
        json: false,
    };
    let mut only_words = false;
    while let Some(arg) = args.next()? {
        match arg {
            Arg::Separator if !only_words => only_words = true,
            Arg::Word(path) if options.path.is_none() && !path.is_empty() => {
                options.path = Some(path.into());
            }
            Arg::Word(word) => return Err(CliError::UnexpectedArgument(word)),
            Arg::Separator => return Err(CliError::UnexpectedArgument("--".to_string())),
            Arg::Option(option) if only_words => return Err(args.unknown_option(option)),
            Arg::Option(option) => match option.as_str() {
                help if is_help(help) => return Ok(Command::Help(HelpTopic::Audit)),
                "--threshold" => options.threshold = args.severity(&option)?,
                "--json" => options.json = true,
                _ => return Err(args.unknown_option(option)),
            },
        }
    }
    Ok(Command::Audit(options))
}

/// Read arguments of a subcommand that only has options. `handle` returns false
/// for those it does not know. False if help was asked for.
fn parse_options(
    mut args: Args,
    mut handle: impl FnMut(&str, &mut Args) -> Result<bool>,
) -> Result<bool> {
    while let Some(arg) = args.next()? {
        match arg {
            Arg::Option(option) if is_help(&option) => return Ok(false),
            Arg::Option(option) => {
                if !handle(&option, &mut args)? {
                    return Err(args.unknown_option(option));
                }
            }
            Arg::Word(word) => return Err(CliError::UnexpectedArgument(word)),
            Arg::Separator => return Err(CliError::UnexpectedArgument("--".to_string())),
        }
    }
    Ok(true)
}

fn parse_setup(args: Args) -> Result<Command> {
    let mut options = SetupOptions::default();
    let complete = parse_options(args, |option, _| {
        match option {
            "--rebuild-rootfs" => options.rebuild_rootfs = true,
            "--force-downloads" => options.force_downloads = true,
            "--skip-claude" => options.skip_claude = true,
            "--verbose" => options.verbose = true,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(if complete {
        Command::Setup(options)
    } else {
        Command::Help(HelpTopic::Setup)
    })
}

fn parse_json(topic: HelpTopic, args: Args, build: fn(bool) -> Command) -> Result<Command> {
    let mut json = false;
    let complete = parse_options(args, |option, _| {
        json |= option == "--json";
        Ok(option == "--json")
    })?;
    Ok(if complete {
        build(json)
    } else {
        Command::Help(topic)
    })
}

fn parse_staged(
    topic: HelpTopic,
    args: Args,
    build: fn(StagedOptions) -> Command,
) -> Result<Command> {
    let mut options = StagedOptions::default();
    let complete = parse_options(args, |option, args| {
        match option {
            "--workspace" => options.workspace = Some(args.path(option)?),
            "--vm" => options.vm_id = Some(args.value(option)?),
            "--json" => options.json = true,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(if complete {
        build(options)
    } else {
        Command::Help(topic)
    })
}

fn parse_target(topic: HelpTopic, args: Args, build: fn(Target) -> Command) -> Result<Command> {
    let mut workspace = None;
    let mut all = false;
    let complete = parse_options(args, |option, args| {
        match option {
            "--workspace" => workspace = Some(args.path(option)?),
            "--all" => all = true,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    if !complete {
        return Ok(Command::Help(topic));
    }
    Ok(build(match (workspace, all) {
        (Some(_), true) => return Err(CliError::Conflict("--workspace", "--all")),
        (Some(workspace), false) => Target::Workspace(workspace),
        (None, true) => Target::All,
        (None, false) => Target::CurrentDir,
    }))
}

fn parse_log(args: Args) -> Result<Command> {
    let mut workspace = None;
    let mut json = false;
    let complete = parse_options(args, |option, args| {
        match option {
            "--workspace" => workspace = Some(args.path(option)?),
            "--json" => json = true,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    Ok(if complete {
        Command::Log { workspace, json }
    } else {
        Command::Help(HelpTopic::Log)
    })
}

fn parse_policy(mut args: Args) -> Result<Command> {
    if args.rest.front().is_some_and(|first| first == "approve") {
        args.rest.pop_front();
        return parse_policy_approve(args);
    }
    let mut options = PolicyOptions::default();
    let complete = parse_options(args, |option, args| {
        if parse_policy_flag(&mut options.policy, option, args)? {
            return Ok(true);
        }
        match option {
            "--workspace" => options.workspace = Some(args.path(option)?),
            "--list-presets" => options.list_presets = true,
            "--json" => options.json = true,
            _ => return Ok(false),
        }
        Ok(true)
    })?;
    if !complete {
        return Ok(Command::Help(HelpTopic::Policy));
    }
    check_storage_flags(&options.policy)?;
    Ok(Command::Policy(options))
}

fn parse_policy_approve(args: Args) -> Result<Command> {
    let mut workspace = None;
    let complete = parse_options(args, |option, args| {
        if option == "--workspace" {
            workspace = Some(args.path(option)?);
        }
        Ok(option == "--workspace")
    })?;
    Ok(if complete {
        Command::ApprovePolicy { workspace }
    } else {
        Command::Help(HelpTopic::Policy)
    })
}

fn parse_daemon(mut args: Args) -> Result<Command> {
    let action = match args.next()? {
        None => return Err(CliError::MissingDaemonAction),
        Some(Arg::Option(option)) if is_help(&option) => {
            return Ok(Command::Help(HelpTopic::Daemon));
        }
        Some(Arg::Option(option)) => return Err(args.unknown_option(option)),
        Some(Arg::Separator) => return Err(CliError::MissingDaemonAction),
        Some(Arg::Word(word)) => match word.as_str() {
            "start" => DaemonAction::Start,
            "stop" => DaemonAction::Stop,
            "status" => DaemonAction::Status,
            _ => return Err(CliError::UnexpectedArgument(word)),
        },
    };
    let complete = parse_options(args, |_, _| Ok(false))?;
    Ok(if complete {
        Command::Daemon(action)
    } else {
        Command::Help(HelpTopic::Daemon)
    })
}

// ── Help ────────────────────────────────────────────────────────────

const EXEC_OPTIONS: &str = "\
network:
  --network <mode>            off, proxy (filtered, the default) or direct
  --preset <name>             Allow the hosts of a preset; see
                              `fend policy --list-presets`. Repeatable.
  --allow-host <host[:port]>  Allow a host, or *.domain. Repeatable.
  --deny-host <host>          Deny a host even if it is allowed. Repeatable.
  --trust-project-policy      Allow what the project's .fend.toml asks for, this
                              time only. See also `fend policy approve`.
  --egress-proxy-sock <path>  Send traffic to your own proxy on a Unix socket
                              instead of the built-in one and its host rules.
  --ca-cert <path>            Make the VM trust the CA certificates in a PEM file.

sandbox:
  --workspace <dir>           Project to work on. Default: current directory.
  --isolated                  Use a new VM with an empty package cache, which are
                              both destroyed afterwards.
  --cpus <n>                  Virtual CPUs of a new VM. Default: 2.
  --memory <mb>               Memory of a new VM. Default: 2048.
  --rootfs <path>             Boot from this raw root filesystem image instead of
                              fend's own. It is never modified.
  --ro-share <tag>=<path>     Share another host directory with the VM, which finds
                              it by its tag and cannot change it. Repeatable.
  --forward-port <guest>[:<host>]
                              Make a port of the VM available on localhost, by
                              default on any free port. Repeatable.
  --forward-ports             Make all ports that the command opens available on
                              localhost. Default: $FEND_FORWARD_PORTS, or off.
  --no-forward-ports          Do not, whatever $FEND_FORWARD_PORTS says.
  --env-file <path>           Set variables from a KEY=VALUE file. Repeatable.
  --timeout <secs>            How long the VM may take to start the command.
                              Default: 60.

storage:
  --storage <mode>            Where changes to the project go:
                              direct-rw        to the project itself (default)
                              persistent-disk  to a disk that fend keeps for the
                                               project, whose own directory the
                                               VM does not see
                              staged           to a disk of the VM, on top of the
                                               read-only project, until you use
                                               `fend apply`. What is not applied
                                               is lost when the VM stops.
                              With --isolated, the disk is always deleted at the
                              end.
  --disk-mb <n>               Size of that disk. Default: 4096. The size of a
                              persistent disk cannot be changed later.
";

const AUDIT_FLAGS: &str = "
package installs:
  --audit-threshold <sev>     Block installs with findings of at least this
                              severity: low, medium, high (default) or critical.
                              Audits need --storage direct-rw.
  --no-audit                  Install without an audit.
";

const EXIT_CODES: &str = "
The exit code is that of the command. fend's own failures are 125, and wrong
usage is 2.
";

pub fn help(topic: HelpTopic) -> String {
    match topic {
        HelpTopic::General => "\
Run commands of untrusted projects in a microVM.

usage: fend [options] [--] <command> [args...]
       fend <subcommand> [options]

subcommands:
  run      Run a command. The default; see `fend run --help` for its options.
  shell    Open a shell.
  claude   Run Claude Code in a VM of its own.
  audit    Check the project's lockfiles for known vulnerabilities.
  policy   Show what the sandbox may access.
  status   List running VMs.
  diff     Show what a VM with --storage staged has changed.
  apply    Make these changes in the project.
  log      Show the network activity of running VMs.
  stop     Stop a project's VM.
  destroy  Stop a project's VM and empty its package cache.
  setup    Prepare the VM's system files.
  doctor   Check whether this machine can run VMs.
  daemon   Start or stop the background process that owns the VMs.

options:
  -h, --help     Show help, also for each subcommand.
  -V, --version  Show the version.
"
        .to_string(),
        HelpTopic::Run => format!(
            "usage: fend run [options] [--] <command> [args...]\n\n\
             Run a command in the project's VM.\n\n{EXEC_OPTIONS}{AUDIT_FLAGS}{EXIT_CODES}"
        ),
        HelpTopic::Shell => format!(
            "usage: fend shell [options]\n\n\
             Open a shell in the project's VM. Installs in it are not audited.\n\n\
             {EXEC_OPTIONS}{EXIT_CODES}"
        ),
        HelpTopic::Claude => format!(
            "usage: fend claude [options] [--] [args...]\n\n\
             Run Claude Code in a VM of its own, with the \"claude\" preset. Put options of\n\
             Claude Code after `--`. It is given $CLAUDE_CODE_OAUTH_TOKEN or\n\
             $ANTHROPIC_API_KEY, or else the login from the macOS keychain.\n\n\
             {EXEC_OPTIONS}{EXIT_CODES}"
        ),
        HelpTopic::Audit => "\
usage: fend audit [path] [options]

Look up the packages of a lockfile, or of all lockfiles in a directory, on
OSV.dev. Default: current directory.

options:
  --threshold <sev>  Fail from this severity on: low, medium, high (default) or
                     critical.
  --json             Print the report as JSON.

The exit code is 1 if the threshold is reached, and 125 if the audit could not
be completed.
"
        .to_string(),
        HelpTopic::Setup => "\
usage: fend setup [options]

Prepare the VM's system files. This also happens before the first command.

options:
  --rebuild-rootfs   Build the root filesystem again.
  --force-downloads  Download everything again.
  --skip-claude      Leave out Claude Code.
  --verbose          Show each step.
"
        .to_string(),
        HelpTopic::Doctor => "\
usage: fend doctor [--json]

Check whether this machine can run VMs. The exit code is 1 if it cannot.
"
        .to_string(),
        HelpTopic::Status => "\
usage: fend status [--json]

List running VMs with their resources and storage, and the limits that the
policies of the organization and the user set. JSON only has the VMs.
"
        .to_string(),
        HelpTopic::Diff => "\
usage: fend diff [--workspace <path>] [--vm <id>] [--json]

Show which files the project's VM with --storage staged has added, modified or
deleted. The project does not have these changes until you use `fend apply`.

options:
  --workspace <path>  Project to look at. Default: current directory.
  --vm <id>           Which VM, if the project has several; see `fend status`.
  --json              Print JSON.

Changes that could run commands on this host, such as those to .git and
.fend.toml, or symlinks out of the project, are listed as blocked. `fend apply`
leaves them out.
"
        .to_string(),
        HelpTopic::Apply => "\
usage: fend apply [--workspace <path>] [--vm <id>] [--json]

Make the changes in the project that its VM with --storage staged has kept to
itself. See `fend diff` for what they are. Files that you have changed meanwhile
are replaced if the VM has changed them too.

options:
  --workspace <path>  Project to change. Default: current directory.
  --vm <id>           Which VM, if the project has several; see `fend status`.
  --json              Print JSON.

Changes that could run commands on this host, such as those to .git and
.fend.toml, or symlinks out of the project, are blocked. The exit code is then 1,
although all others were applied.
"
        .to_string(),
        HelpTopic::Stop => "\
usage: fend stop [--workspace <path> | --all]

Stop the VMs of a project, by default of the current directory. Staged changes
that were not applied are lost.
"
        .to_string(),
        HelpTopic::Destroy => "\
usage: fend destroy [--workspace <path> | --all]

Stop the VMs of a project, by default of the current directory, and empty their
package caches. Staged changes that were not applied are lost. The disk of
--storage persistent-disk is kept.
"
        .to_string(),
        HelpTopic::Log => "\
usage: fend log [--workspace <path>] [--json]

Show the network activity of all running VMs, or of those of one project.
"
        .to_string(),
        HelpTopic::Policy => "\
usage: fend policy [options]
       fend policy approve [--workspace <dir>]

Show what a command with these options may access and use, after combining the
policies of the organization, the user, the project and the command line.

Hosts and presets in a project's .fend.toml need your approval. `approve` shows
them and approves the file until it changes.

options:
  --workspace <path>          Default: current directory.
  --network <mode>            off, proxy or direct
  --preset <name>             Repeatable.
  --allow-host <host[:port]>  Repeatable.
  --deny-host <host>          Repeatable.
  --storage <mode>            direct-rw, persistent-disk or staged
  --disk-mb <n>               Size of the disk of the latter two.
  --trust-project-policy      Include what the project asks for without approval.
  --list-presets              List the built-in presets instead.
  --json                      Print JSON.
"
        .to_string(),
        HelpTopic::Daemon => "\
usage: fend daemon <start|stop|status>

Manage fend-daemon, which owns the VMs. It is started when needed. Stopping it
stops all VMs.
"
        .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(args: &[&str]) -> Result<Command> {
        parse(args.iter().map(ToString::to_string))
    }

    #[track_caller]
    fn run(args: &[&str]) -> (ExecOptions, Vec<String>) {
        match parse_words(args) {
            Ok(Command::Run { options, command }) => (options, command),
            other => panic!("{args:?}: {other:?}"),
        }
    }

    #[track_caller]
    fn error(args: &[&str]) -> String {
        match parse_words(args) {
            Err(error) => error.to_string(),
            Ok(command) => panic!("{args:?}: {command:?}"),
        }
    }

    #[test]
    fn help_and_version() {
        use HelpTopic as Topic;
        for (args, topic) in [
            (&[][..], Topic::General),
            (&["--help"], Topic::General),
            (&["-h"], Topic::General),
            (&["help"], Topic::General),
            (&["--isolated", "--help"], Topic::General),
            (&["help", "policy"], Topic::Policy),
            (&["run", "--help"], Topic::Run),
            (&["shell", "-h"], Topic::Shell),
            (&["claude", "-h"], Topic::Claude),
            (&["audit", "-h"], Topic::Audit),
            (&["setup", "-h"], Topic::Setup),
            (&["doctor", "-h"], Topic::Doctor),
            (&["status", "-h"], Topic::Status),
            (&["diff", "-h"], Topic::Diff),
            (&["apply", "--json", "-h"], Topic::Apply),
            (&["help", "apply"], Topic::Apply),
            (&["stop", "-h"], Topic::Stop),
            (&["destroy", "-h"], Topic::Destroy),
            (&["log", "-h"], Topic::Log),
            (&["policy", "-h"], Topic::Policy),
            (&["policy", "approve", "-h"], Topic::Policy),
            (&["daemon", "-h"], Topic::Daemon),
            (&["daemon", "stop", "-h"], Topic::Daemon),
        ] {
            assert_eq!(parse_words(args), Ok(Command::Help(topic)), "{args:?}");
            assert!(help(topic).contains("usage: fend"));
            assert!(help(topic).ends_with('\n'));
        }
        for flag in ["--version", "-V"] {
            assert_eq!(parse_words(&[flag]), Ok(Command::Version));
        }
    }

    #[test]
    fn run_is_the_default_subcommand() {
        let expected = run(&["run", "--isolated", "npm", "test"]);
        assert_eq!(expected.1, ["npm", "test"]);
        assert!(expected.0.isolated);
        assert_eq!(run(&["--isolated", "npm", "test"]), expected);
        assert_eq!(run(&["--isolated", "--", "npm", "test"]), expected);
        assert_eq!(run(&["ls"]), (ExecOptions::default(), vec!["ls".into()]));
    }

    #[test]
    fn everything_after_the_command_belongs_to_it() {
        let (options, command) = run(&["npm", "run", "x", "--isolated", "--", "--help", "-V"]);
        assert_eq!(options, ExecOptions::default());
        assert_eq!(
            command,
            ["npm", "run", "x", "--isolated", "--", "--help", "-V"]
        );
        // Only the first separator is fend's.
        assert_eq!(run(&["run", "--", "--", "a"]).1, ["--", "a"]);
        assert_eq!(run(&["--", "--weird"]).1, ["--weird"]);
        assert_eq!(run(&["--", "status"]).1, ["status"]);
        assert_eq!(run(&["run", "status"]).1, ["status"]);
    }

    #[test]
    fn all_execution_options() {
        let (options, command) = run(&[
            "run",
            "--network",
            "proxy",
            "--preset",
            "npm",
            "--preset=github",
            "--allow-host",
            "api.example.com:8443",
            "--allow-host=*.example.org",
            "--deny-host",
            "*",
            "--egress-proxy-sock",
            "/run/p.sock",
            "--ca-cert",
            "ca.pem",
            "--isolated",
            "--trust-project-policy",
            "--forward-ports",
            "--cpus",
            "4",
            "--memory=4096",
            "--storage",
            "staged",
            "--disk-mb=8192",
            "--rootfs",
            "root.img",
            "--ro-share",
            "docs=../docs",
            "--ro-share=data=/a=b",
            "--forward-port",
            "3000",
            "--forward-port=80:8080",
            "--env-file",
            ".env",
            "--env-file",
            ".env.local",
            "--audit-threshold",
            "medium",
            "--workspace",
            "/p",
            "--timeout",
            "9",
            "make",
        ]);
        assert_eq!(command, ["make"]);
        assert_eq!(
            options,
            ExecOptions {
                policy: PolicyFlags {
                    network: Some(NetworkMode::Proxy),
                    presets: vec!["npm".into(), "github".into()],
                    allow_hosts: vec![
                        HostRule::parse("api.example.com:8443").unwrap(),
                        HostRule::parse("*.example.org").unwrap(),
                    ],
                    deny_hosts: vec![HostRule::parse_allowing_any("*").unwrap()],
                    cpus: Some(4),
                    memory_mib: Some(4096),
                    storage: Some(StorageMode::Staged),
                    disk_mib: Some(8192),
                    trust_project_policy: true,
                },
                egress_proxy_sock: Some("/run/p.sock".into()),
                ca_cert: Some("ca.pem".into()),
                isolated: true,
                rootfs: Some("root.img".into()),
                ro_shares: vec![
                    ExtraShare {
                        tag: "docs".into(),
                        host_path: "../docs".into(),
                    },
                    ExtraShare {
                        tag: "data".into(),
                        host_path: "/a=b".into(),
                    },
                ],
                forward_ports: Some(true),
                port_mappings: vec![
                    PortMapping {
                        guest: 3000,
                        host: None,
                    },
                    PortMapping {
                        guest: 80,
                        host: Some(8080),
                    },
                ],
                env_files: vec![".env".into(), ".env.local".into()],
                audit: AuditMode::Enforce(Severity::Moderate),
                workspace: Some("/p".into()),
                start_timeout: Duration::from_secs(9),
            }
        );
    }

    #[test]
    fn option_order_does_not_matter_and_the_last_value_counts() {
        assert_eq!(
            run(&["--cpus", "2", "--network", "off", "a"]),
            run(&["--network=off", "--cpus=2", "a"])
        );
        let (options, _) = run(&["--forward-ports", "--no-forward-ports", "a"]);
        assert_eq!(options.forward_ports, Some(false));
        let (options, _) = run(&["--network", "direct", "--network", "off", "a"]);
        assert_eq!(options.policy.network, Some(NetworkMode::Off));
        assert_eq!(run(&["--no-audit", "a"]).0.audit, AuditMode::Off);
    }

    #[test]
    fn invalid_execution_options_are_refused() {
        for (args, expected) in [
            (&["run"][..], "no command given"),
            (&["--isolated"], "no command given"),
            (&["run", "--"], "no command given"),
            (&["run", ""], "no command given"),
            (&["--isolatd", "npm"], "unknown option \"--isolatd\""),
            (&["-x", "npm"], "unknown option \"-x\""),
            (&["--isolated=yes", "a"], "--isolated does not take a value"),
            (&["--isolated=yes"], "--isolated does not take a value"),
            (&["--network"], "--network needs a value"),
            // A forgotten value must not swallow the next option.
            (&["--network", "--isolated", "a"], "--network needs a value"),
            (&["--workspace", "--", "a"], "--workspace needs a value"),
            (&["--workspace=", "a"], "--workspace needs a value"),
            (&["--network", "on", "a"], "not off, proxy or direct"),
            (&["--network", "OFF", "a"], "not off, proxy or direct"),
            (&["--allow-host", "*", "a"], "invalid --allow-host"),
            (
                &["--allow-host", "https://x.y", "a"],
                "invalid --allow-host",
            ),
            (&["--allow-host", "x.y:0", "a"], "invalid --allow-host"),
            (&["--deny-host", "a b", "a"], "invalid --deny-host"),
            (&["--cpus", "0", "a"], "invalid --cpus"),
            (&["--cpus", "99999", "a"], "invalid --cpus"),
            (&["--memory", "2GB", "a"], "invalid --memory"),
            (&["--timeout", "0", "a"], "invalid --timeout"),
            (&["--timeout", "3601", "a"], "invalid --timeout"),
            (
                &["--audit-threshold", "bad", "a"],
                "invalid --audit-threshold",
            ),
            (
                &["--audit-threshold", "unknown", "a"],
                "invalid --audit-thr",
            ),
            (
                &["--no-audit", "--audit-threshold", "low", "a"],
                "--no-audit cannot be combined",
            ),
            (
                &["--network=off", "--egress-proxy-sock", "/s", "a"],
                "--egress-proxy-sock cannot be combined with --network off",
            ),
            (
                &["--egress-proxy-sock", "/s", "--network=direct", "a"],
                "--egress-proxy-sock cannot be combined with --network direct",
            ),
            (&["--network=off", "shell"], "put \"shell\" before"),
        ] {
            let error = error(args);
            assert!(error.contains(expected), "{args:?}: {error}");
        }
    }

    #[test]
    fn storage_options() {
        assert_eq!(run(&["a"]).0.policy.storage, None);
        for mode in StorageMode::ALL {
            let (options, _) = run(&["--storage", mode.as_str(), "a"]);
            assert_eq!(options.policy.storage, Some(mode));
            assert_eq!(options.policy.disk_mib, None);
        }
        let max = MAX_DISK_MIB.to_string();
        let too_large = (MAX_DISK_MIB + 1).to_string();
        // The order does not matter.
        let (options, _) = run(&["--disk-mb", &max, "--storage=persistent-disk", "a"]);
        assert_eq!(options.policy.disk_mib, Some(MAX_DISK_MIB));

        for command in [&["run", "a"][..], &["shell"], &["claude"], &["policy"]] {
            for (args, expected) in [
                (&["--storage"][..], "--storage needs a value"),
                (&["--storage=overlay"], "not direct-rw, persistent-disk or"),
                (&["--storage=Staged"], "not direct-rw, persistent-disk or"),
                (&["--storage=staged", "--disk-mb=0"], "invalid --disk-mb"),
                (&["--storage=staged", "--disk-mb=4GB"], "invalid --disk-mb"),
                (
                    &["--storage=staged", "--disk-mb", &too_large],
                    "invalid --disk-mb: at most",
                ),
                (&["--disk-mb=1"], "--storage staged use a disk"),
                (
                    &["--storage=direct-rw", "--disk-mb=1"],
                    "--storage staged use a disk",
                ),
            ] {
                let args = [&command[..1], args, &command[1..]].concat();
                // Here, the command would be taken for the value.
                if args.ends_with(&["--storage", "a"]) {
                    continue;
                }
                let error = error(&args);
                assert!(error.contains(expected), "{args:?}: {error}");
            }
        }
    }

    #[test]
    fn invalid_shares_and_ports_are_refused() {
        for (args, expected) in [
            (&["--rootfs"][..], "--rootfs needs a value"),
            (&["--ro-share=docs"], "is not <tag>=<host_path>"),
            (&["--ro-share=docs="], "is not <tag>=<host_path>"),
            (&["--ro-share==/docs"], "invalid share tag"),
            (&["--ro-share=a b=/docs"], "invalid share tag"),
            (&["--ro-share=tools=/docs"], "is reserved"),
            (&["--ro-share=a=/x", "--ro-share=a=/y"], "\"a\" is used"),
            (&["--forward-port="], "--forward-port needs a value"),
            (&["--forward-port=0"], "invalid --forward-port"),
            (&["--forward-port=65536"], "invalid --forward-port"),
            (&["--forward-port=http"], "invalid --forward-port"),
            (&["--forward-port=80:"], "invalid --forward-port"),
            (&["--forward-port=:80"], "invalid --forward-port"),
            (&["--forward-port=80:0"], "invalid --forward-port"),
            (&["--forward-port=1:2:3"], "invalid --forward-port"),
            (
                &["--forward-port=1:80", "--forward-port=2:80"],
                "host port 80 is used twice",
            ),
        ] {
            let error = error(args);
            assert!(error.contains(expected), "{args:?}: {error}");
        }
        // These get different ports.
        let (options, _) = run(&["--forward-port=80", "--forward-port=80", "a"]);
        assert_eq!(options.port_mappings.len(), 2);
        // Only what starts a command has these.
        for option in ["--rootfs=/r", "--ro-share=a=/a", "--forward-port=1"] {
            assert!(error(&["policy", option]).contains("unknown option"));
        }
    }

    #[test]
    fn help_describes_the_storage_and_port_options() {
        for topic in [HelpTopic::Run, HelpTopic::Shell, HelpTopic::Claude] {
            let help = help(topic);
            for option in [
                "--storage <mode>",
                "--disk-mb <n>",
                "--rootfs <path>",
                "--ro-share <tag>=<path>",
                "--forward-port <guest>[:<host>]",
            ] {
                assert!(help.contains(option), "{option}: {help}");
            }
            assert!(StorageMode::ALL.iter().all(|m| help.contains(m.as_str())));
        }
        assert!(help(HelpTopic::Policy).contains("--storage <mode>"));
    }

    #[test]
    fn errors_do_not_reveal_secrets() {
        for args in [
            &["--auth-token=hunter2", "npm"][..],
            &["stop", "NPM_TOKEN=hunter2"],
        ] {
            let error = error(args);
            assert!(!error.contains("hunter2"), "{error}");
            assert!(error.contains("<redacted>"), "{error}");
        }
    }

    #[test]
    fn shell_takes_options_but_no_command() {
        let Ok(Command::Shell(options)) = parse_words(&["shell", "--preset", "npm"]) else {
            panic!("expected a shell");
        };
        assert_eq!(options.policy.presets, ["npm"]);
        assert!(error(&["shell", "ls"]).contains("unexpected argument \"ls\""));
        assert!(error(&["shell", "--", "ls"]).contains("unexpected argument"));
    }

    #[test]
    fn claude_is_always_isolated() {
        for (args, expected) in [
            (&["claude"][..], &[][..]),
            (&["claude", "--", "-p", "hi"], &["-p", "hi"]),
            (&["claude", "--cpus", "2", "mcp", "-h"], &["mcp", "-h"]),
        ] {
            let Ok(Command::Claude { options, args }) = parse_words(args) else {
                panic!("expected claude");
            };
            assert!(options.isolated);
            assert_eq!(args, expected);
        }
        assert!(error(&["claude", "--resume"]).contains("unknown option"));
    }

    #[test]
    fn audit_options() {
        let expected = |path: Option<&str>, threshold, json| {
            Ok(Command::Audit(AuditOptions {
                path: path.map(PathBuf::from),
                threshold,
                json,
            }))
        };
        assert_eq!(
            parse_words(&["audit"]),
            expected(None, Severity::High, false)
        );
        let all = expected(Some("app"), Severity::Low, true);
        assert_eq!(
            parse_words(&["audit", "app", "--threshold", "low", "--json"]),
            all
        );
        assert_eq!(
            parse_words(&["audit", "--json", "--threshold=low", "--", "app"]),
            all
        );
        assert!(error(&["audit", "a", "b"]).contains("unexpected argument \"b\""));
        assert!(error(&["audit", "--threshold", "x"]).contains("invalid --threshold"));
        assert!(error(&["audit", "--fix"]).contains("unknown option"));
    }

    #[test]
    fn setup_options() {
        assert_eq!(
            parse_words(&["setup"]),
            Ok(Command::Setup(SetupOptions::default()))
        );
        assert_eq!(
            parse_words(&[
                "setup",
                "--verbose",
                "--skip-claude",
                "--force-downloads",
                "--rebuild-rootfs",
            ]),
            Ok(Command::Setup(SetupOptions {
                rebuild_rootfs: true,
                force_downloads: true,
                skip_claude: true,
                verbose: true,
            }))
        );
        assert!(error(&["setup", "now"]).contains("unexpected argument"));
        assert!(error(&["setup", "--verbose=1"]).contains("does not take a value"));
    }

    #[test]
    fn doctor_status_and_log() {
        for json in [false, true] {
            let flag: &[&str] = if json { &["--json"] } else { &[] };
            for (name, expected) in [
                ("doctor", Command::Doctor { json }),
                ("status", Command::Status { json }),
                (
                    "log",
                    Command::Log {
                        workspace: None,
                        json,
                    },
                ),
            ] {
                assert_eq!(parse_words(&[&[name], flag].concat()), Ok(expected));
            }
        }
        assert_eq!(
            parse_words(&["log", "--workspace", "/p"]),
            Ok(Command::Log {
                workspace: Some("/p".into()),
                json: false
            })
        );
        assert!(error(&["status", "--all"]).contains("unknown option"));
        assert!(error(&["doctor", "x"]).contains("unexpected argument"));
        assert!(error(&["log", "--"]).contains("unexpected argument"));
    }

    #[test]
    fn diff_and_apply_options() {
        for (name, build) in [
            ("diff", Command::Diff as fn(StagedOptions) -> Command),
            ("apply", Command::Apply),
        ] {
            assert_eq!(parse_words(&[name]), Ok(build(StagedOptions::default())));
            assert_eq!(
                parse_words(&[name, "--json", "--vm", "vm-1", "--workspace=/p"]),
                Ok(build(StagedOptions {
                    workspace: Some("/p".into()),
                    vm_id: Some("vm-1".to_string()),
                    json: true,
                }))
            );
            for (args, expected) in [
                (&["--vm"][..], "--vm needs a value"),
                (&["--json=1"], "--json does not take a value"),
                (&["--all"], "unknown option"),
                (&["src/a"], "unexpected argument"),
                (&["--"], "unexpected argument"),
            ] {
                let error = error(&[&[name], args].concat());
                assert!(error.contains(expected), "{args:?}: {error}");
            }
            // The programs of that name are still available.
            assert_eq!(run(&["--", name, "a"]).1, [name, "a"]);
            assert!(error(&["--isolated", name]).contains("before its options"));
        }
        let general = help(HelpTopic::General);
        assert!(general.contains("\n  diff ") && general.contains("\n  apply "));
        for topic in [HelpTopic::Diff, HelpTopic::Apply] {
            let help = help(topic);
            for expected in [
                "--workspace <path>",
                "--vm <id>",
                "--json",
                ".git",
                "blocked",
            ] {
                assert!(help.contains(expected), "{expected}: {help}");
            }
        }
    }

    #[test]
    fn stop_and_destroy_targets() {
        for (name, build) in [
            ("stop", Command::Stop as fn(Target) -> Command),
            ("destroy", Command::Destroy),
        ] {
            assert_eq!(parse_words(&[name]), Ok(build(Target::CurrentDir)));
            assert_eq!(parse_words(&[name, "--all"]), Ok(build(Target::All)));
            assert_eq!(
                parse_words(&[name, "--workspace=/p"]),
                Ok(build(Target::Workspace("/p".into())))
            );
            assert!(error(&[name, "--all", "--workspace", "/p"]).contains("cannot be combined"));
            assert!(error(&[name, "/p"]).contains("unexpected argument"));
        }
    }

    #[test]
    fn policy_options() {
        let args = [
            "policy",
            "--workspace=/p",
            "--network=direct",
            "--preset=npm",
            "--allow-host=a.b",
            "--deny-host=c.d",
            "--json",
        ];
        assert_eq!(
            parse_words(&args),
            Ok(Command::Policy(PolicyOptions {
                workspace: Some("/p".into()),
                policy: PolicyFlags {
                    network: Some(NetworkMode::Direct),
                    presets: vec!["npm".into()],
                    allow_hosts: vec![HostRule::parse("a.b").unwrap()],
                    deny_hosts: vec![HostRule::parse("c.d").unwrap()],
                    ..PolicyFlags::default()
                },
                list_presets: false,
                json: true,
            }))
        );
        assert_eq!(
            parse_words(&["policy", "--list-presets"]),
            Ok(Command::Policy(PolicyOptions {
                list_presets: true,
                ..PolicyOptions::default()
            }))
        );
        assert!(error(&["policy", "--isolated"]).contains("unknown option"));
    }

    #[test]
    fn projects_are_trusted_only_on_request() {
        for name in ["run", "shell", "claude", "policy"] {
            for trust in [false, true] {
                let mut args = vec![name];
                if trust {
                    args.push("--trust-project-policy");
                }
                if name == "run" {
                    args.push("ls");
                }
                let flags = match parse_words(&args) {
                    Ok(Command::Run { options, .. } | Command::Claude { options, .. }) => {
                        options.policy
                    }
                    Ok(Command::Shell(options)) => options.policy,
                    Ok(Command::Policy(options)) => options.policy,
                    other => panic!("{args:?}: {other:?}"),
                };
                assert_eq!(flags.trust_project_policy, trust, "{args:?}");
            }
        }
    }

    #[test]
    fn policy_approval() {
        for (args, workspace) in [
            (&["policy", "approve"][..], None),
            (&["policy", "approve", "--workspace", "/p"], Some("/p")),
        ] {
            let workspace = workspace.map(PathBuf::from);
            let expected = Command::ApprovePolicy { workspace };
            assert_eq!(parse_words(args), Ok(expected));
        }
        assert!(error(&["policy", "approve", "/p"]).contains("unexpected argument"));
        assert!(error(&["policy", "approve", "--preset=npm"]).contains("unknown option"));
        assert!(error(&["policy", "aprove"]).contains("unexpected argument"));
    }

    #[test]
    fn daemon_actions() {
        for (name, action) in [
            ("start", DaemonAction::Start),
            ("stop", DaemonAction::Stop),
            ("status", DaemonAction::Status),
        ] {
            assert_eq!(parse_words(&["daemon", name]), Ok(Command::Daemon(action)));
        }
        assert!(error(&["daemon"]).contains("expected start, stop or status"));
        assert!(error(&["daemon", "restart"]).contains("unexpected argument"));
        assert!(error(&["daemon", "stop", "now"]).contains("unexpected argument"));
        assert!(error(&["daemon", "stop", "--force"]).contains("unknown option"));
    }
}
