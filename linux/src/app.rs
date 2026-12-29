use std::env;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::auth;
use crate::bootstrap;
use crate::cli::{
    build_bootstrap_options, build_launch_config, build_run_launch_config, build_run_smoke_config,
    build_smoke_config, build_supervised_launch_config, doctor_usage_for, launch_usage_for,
    parse_args, plan_defaults_from_env, plan_usage_for, render_doctor_report, render_launch_plan,
    render_launch_summary, resolve_command_network, resolve_run_dir, resolve_runtime_dir,
    resolve_workspace, run_usage_for, setup_usage_for, smoke_usage_for, status_usage_for,
    stop_usage_for, usage_for, CliCommand, HelpTopic, PlanDefaults, PlanOptions, RunOptions,
    SetupOptions, SmokeOptions, StopOptions,
};
use crate::client;
use crate::doctor;
use crate::ipc::{self, VmConfig};
use crate::project_config::{CommandNetworkMode, ProjectConfig};
use crate::qemu::{self, LaunchConfig};
use crate::runtime;
use crate::session;
use crate::smoke;
use crate::supervisor::{stop_run_dir, ProcessIo, Supervisor, SupervisorOptions};

pub fn main_entry() -> ExitCode {
    main_entry_named("fend-linux")
}

pub fn main_entry_named(program: &str) -> ExitCode {
    match run(program, std::env::args().skip(1)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

pub fn run<I, S>(program: &str, args: I) -> Result<ExitCode, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let command = parse_args(args).map_err(|error| format!("{error}\n\n{}", usage_for(program)))?;

    match command {
        CliCommand::Help(topic) => {
            print!(
                "{}",
                match topic {
                    HelpTopic::General => usage_for(program),
                    HelpTopic::Doctor => doctor_usage_for(program),
                    HelpTopic::Setup => setup_usage_for(program),
                    HelpTopic::Plan => plan_usage_for(program),
                    HelpTopic::Launch => launch_usage_for(program),
                    HelpTopic::Run => run_usage_for(program),
                    HelpTopic::Stop => stop_usage_for(program),
                    HelpTopic::Status => status_usage_for(program),
                    HelpTopic::Smoke => smoke_usage_for(program),
                }
            );
            Ok(ExitCode::SUCCESS)
        }
        CliCommand::Version => {
            println!("{program} {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        CliCommand::Doctor(options) => {
            let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
            let runtime_dir = resolve_runtime_dir(options.runtime_dir.as_deref(), &defaults);
            let report = doctor::evaluate(&doctor::current_probe(runtime_dir));
            print!("{}", render_doctor_report(&report));
            if report.issues.is_empty() {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        CliCommand::Setup(options) => {
            let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
            let bootstrap = build_bootstrap_options(&options, &defaults);
            let report = bootstrap::ensure_linux_runtime(&bootstrap)?;
            println!("fend setup");
            println!("  runtime    {}", bootstrap.runtime_dir.display());
            println!("  work dir   {}", bootstrap.work_dir.display());
            println!("  metadata   {}", report.metadata_path.display());
            println!(
                "  status     {}",
                if report.bootstrapped {
                    "prepared"
                } else {
                    "already ready"
                }
            );
            Ok(ExitCode::SUCCESS)
        }
        CliCommand::Plan(options) => {
            let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
            let command_network = project_command_network(&options, &defaults)?;
            let config = build_launch_config(&options, &defaults, command_network);
            let plan = qemu::build_launch_plan(&config).map_err(|error| error.to_string())?;
            print!("{}", render_launch_plan(&plan));
            Ok(ExitCode::SUCCESS)
        }
        CliCommand::Launch(options) => {
            let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
            let command_network = project_command_network(&options, &defaults)?;
            let config = build_supervised_launch_config(&options, &defaults, command_network);
            let runtime_dir = resolve_runtime_dir(options.runtime_dir.as_deref(), &defaults);
            ensure_runtime(&runtime_dir, &config.tools_dir, &defaults)?;
            let probe = doctor::current_launch_probe(&runtime_dir);
            let report = doctor::evaluate_launch(&probe, config.network);
            if !report.issues.is_empty() {
                eprint!("{}", render_doctor_report(&report));
                return Ok(ExitCode::FAILURE);
            }
            let plan = qemu::build_launch_plan(&config).map_err(|error| error.to_string())?;
            print!("{}", render_launch_summary(&config));
            println!();
            let mut supervisor = Supervisor::new(SupervisorOptions::default());
            let mut vm = supervisor
                .launch_plan(&plan)
                .map_err(|error| error.to_string())?;
            let status = vm.wait_for_qemu().map_err(|error| error.to_string())?;
            if status.code == Some(0) {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        CliCommand::Run(options) => run_command(&options),
        CliCommand::Stop(options) => run_stop_command(options),
        CliCommand::Status => run_status_command(),
        CliCommand::Smoke(options) => run_smoke_command(&options),
    }
}

fn run_smoke_command(options: &SmokeOptions) -> Result<ExitCode, String> {
    let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
    let config = build_smoke_config(options, &defaults);
    let auth_image = auth::image_path(&resolve_run_dir(options.run_dir.as_deref(), &defaults));
    let auth_token = auth::read_image(&auth_image).map_err(|error| {
        format!(
            "cannot read the VM's auth token from {}: {error}; pass its --run-dir",
            auth_image.display()
        )
    })?;
    let result = smoke::run_smoke(&config, &auth_token).map_err(|error| error.to_string())?;
    std::io::stdout()
        .write_all(&result.stdout)
        .map_err(|error| error.to_string())?;
    std::io::stderr()
        .write_all(&result.stderr)
        .map_err(|error| error.to_string())?;
    if result.exit_code == 0 {
        eprintln!("ok    vsock smoke passed");
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("fail  vsock smoke exited {}", result.exit_code);
        Ok(ExitCode::FAILURE)
    }
}

/// Network policy the project asks for in `.fend.toml`.
fn project_command_network(
    options: &PlanOptions,
    defaults: &PlanDefaults,
) -> Result<CommandNetworkMode, String> {
    let workspace = resolve_workspace(options.workspace.as_deref(), defaults);
    let project = ProjectConfig::load(&workspace).map_err(|error| error.to_string())?;
    Ok(resolve_command_network(None, &project))
}

/// A guest command that is ready to run on whichever VM ends up hosting it.
struct GuestRun<'a> {
    options: &'a RunOptions,
    config: LaunchConfig,
    prepared: runtime::PreparedGuestCommand,
    command_network: CommandNetworkMode,
    forward_ports: bool,
}

impl GuestRun<'_> {
    fn attach(&self, cid: u32, auth_token: &str) -> Result<ExitCode, String> {
        let config = build_run_smoke_config(
            self.options,
            &self.config,
            cid,
            &self.prepared,
            self.command_network,
        );
        let result = session::run_attached(&config, auth_token, self.forward_ports)
            .map_err(|error| error.to_string())?;
        Ok(exit_code_from_i32(result.exit_code))
    }
}

fn run_command(options: &RunOptions) -> Result<ExitCode, String> {
    let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
    let workspace = resolve_workspace(options.workspace.as_deref(), &defaults);
    let project = ProjectConfig::load(&workspace).map_err(|error| error.to_string())?;
    let command_network = resolve_command_network(options.network, &project);
    let config = build_run_launch_config(options, &defaults, command_network);
    let runtime_dir = resolve_runtime_dir(options.runtime_dir.as_deref(), &defaults);
    ensure_runtime(&runtime_dir, &config.tools_dir, &defaults)?;
    let prepared = runtime::prepare_guest_command(
        &options.command,
        &config.workspace,
        &config.tools_dir,
        &project,
    )?;
    let probe = doctor::current_launch_probe(&runtime_dir);
    let report = doctor::evaluate_launch(&probe, config.network);
    if !report.issues.is_empty() {
        eprint!("{}", render_doctor_report(&report));
        return Ok(ExitCode::FAILURE);
    }

    let run = GuestRun {
        options,
        config,
        prepared,
        command_network,
        forward_ports: options.forward_ports || defaults.forward_ports,
    };
    if !daemon_disabled() {
        match try_run_via_daemon(&run, runtime_dir) {
            Ok(exit_code) => return Ok(exit_code),
            Err(DaemonAttemptError::Recoverable(message)) => {
                eprintln!("fend: daemon unavailable ({message}); using disposable VM");
            }
            Err(DaemonAttemptError::Fatal(message)) => return Err(message),
        }
    }

    run_disposable_direct(&run)
}

enum DaemonAttemptError {
    Recoverable(String),
    Fatal(String),
}

fn try_run_via_daemon(
    run: &GuestRun<'_>,
    runtime_dir: PathBuf,
) -> Result<ExitCode, DaemonAttemptError> {
    let config = &run.config;
    let vm_config = VmConfig {
        project: config.workspace.clone(),
        runtime_dir,
        cache_dir: config.cache_dir.clone(),
        tools_dir: config.tools_dir.clone(),
        guest_workspace: config.guest_workspace.clone(),
        cpus: config.cpus,
        memory_mib: config.memory_mib,
        network: config.network,
        epoch: config.epoch,
    };
    // Dropping the session closes the daemon socket, which ends this command's
    // claim on the VM, so it has to outlive the command.
    let session = match client::ensure_vm(&ipc::default_socket_path(), vm_config) {
        Ok(session) => session,
        Err(client::ClientError::Daemon(message)) => {
            return Err(DaemonAttemptError::Fatal(message));
        }
        Err(error) => return Err(DaemonAttemptError::Recoverable(error.to_string())),
    };
    run.attach(session.cid, &session.auth_token)
        .map_err(DaemonAttemptError::Fatal)
}

fn run_disposable_direct(run: &GuestRun<'_>) -> Result<ExitCode, String> {
    let plan = qemu::build_launch_plan(&run.config).map_err(|error| error.to_string())?;
    let mut supervisor = Supervisor::new(SupervisorOptions {
        qemu_io: ProcessIo::Log(plan.log_dir.join("qemu.log")),
        ..SupervisorOptions::default()
    });
    let vm = supervisor
        .launch_plan(&plan)
        .map_err(|error| error.to_string())?;
    run.attach(run.config.guest_cid, vm.auth_token())
}

fn daemon_disabled() -> bool {
    matches!(env::var("FEND_NO_DAEMON").as_deref(), Ok("1") | Ok("true"))
}

fn run_stop_command(options: StopOptions) -> Result<ExitCode, String> {
    if options.run_dir.is_some() || daemon_disabled() {
        return run_stop_legacy(options);
    }
    let socket = ipc::default_socket_path();
    // If no daemon is listening, --all/--project become silent no-ops.
    if !socket.exists() {
        println!("fend stop");
        println!("  daemon     not running");
        return Ok(ExitCode::SUCCESS);
    }
    let project = if options.all {
        None
    } else {
        Some(resolve_stop_project(&options)?)
    };
    match client::stop(&socket, project.clone()) {
        Ok(count) => {
            println!("fend stop");
            match &project {
                Some(path) => println!("  project    {}", path.display()),
                None => println!("  scope      all"),
            }
            println!("  stopped    {count}");
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => Err(error.to_string()),
    }
}

fn run_stop_legacy(options: StopOptions) -> Result<ExitCode, String> {
    let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
    let run_dir = resolve_run_dir(options.run_dir.as_deref(), &defaults);
    let timeout = std::time::Duration::from_secs(options.timeout_secs.unwrap_or(3));
    let report = stop_run_dir(&run_dir, timeout).map_err(|error| error.to_string())?;
    println!("fend linux stop");
    println!("  run dir    {}", run_dir.display());
    println!("  stopped    {}", report.terminated.len());
    println!("  stale      {}", report.stale.len());
    if !report.terminated.is_empty() {
        println!("  labels     {}", report.terminated.join(", "));
    }
    if !report.stale.is_empty() {
        println!("  stale ids  {}", report.stale.join(", "));
    }
    Ok(ExitCode::SUCCESS)
}

/// Absolute, because the daemon does not share this process's directory.
fn resolve_stop_project(options: &StopOptions) -> Result<PathBuf, String> {
    let defaults = plan_defaults_from_env().map_err(|error| error.to_string())?;
    Ok(resolve_workspace(options.project.as_deref(), &defaults))
}

fn run_status_command() -> Result<ExitCode, String> {
    let socket = ipc::default_socket_path();
    if !socket.exists() {
        println!("fend status");
        println!("  daemon     not running");
        return Ok(ExitCode::SUCCESS);
    }
    let vms = client::status(&socket).map_err(|error| error.to_string())?;
    if vms.is_empty() {
        println!("fend status");
        println!("  no warm VMs");
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{:<6}  {:<10}  {:<10}  {:<10}  PROJECT",
        "CID", "STATE", "SESSIONS", "IDLE"
    );
    for vm in vms {
        let idle = if vm.active_sessions > 0 {
            "-".to_string()
        } else {
            format_duration(vm.idle_secs)
        };
        println!(
            "{:<6}  {:<10}  {:<10}  {:<10}  {}",
            vm.cid,
            vm.state,
            vm.active_sessions,
            idle,
            vm.project.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        let clamped = code.clamp(1, u8::MAX as i32) as u8;
        ExitCode::from(clamped)
    }
}

/// Build the VM runtime on first use.
fn ensure_runtime(
    runtime_dir: &Path,
    tools_dir: &Path,
    defaults: &PlanDefaults,
) -> Result<(), String> {
    let mut options = build_bootstrap_options(
        &SetupOptions {
            runtime_dir: Some(runtime_dir.to_path_buf()),
            ..SetupOptions::default()
        },
        defaults,
    );
    options.tools_dir = tools_dir.to_path_buf();
    bootstrap::ensure_linux_runtime(&options).map(|_| ())
}
