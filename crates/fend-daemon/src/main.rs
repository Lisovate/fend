use std::process::ExitCode;
use std::time::Duration;

use fend_core::daemon::{self, DaemonConfig};

const USAGE: &str = "\
usage: fend-daemon [options]

options:
  --socket path        Unix socket path. Default: $FEND_DAEMON_SOCKET, or else
                       daemon.sock in $XDG_RUNTIME_DIR/fend, $FEND_HOME/run
                       or ~/.fend/run.
  --state-dir path     Directory for the pidfile and the VMs' run directories.
                       Default: $FEND_DAEMON_STATE_DIR, or else the directory
                       of the default socket.
  --reap-interval sec  How often to look for idle VMs. Default: 60.
  -h, --help           Show this help.
  -V, --version        Show version.

The daemon keeps one VM per project and serves fend's clients on the socket.
VMs without a session are stopped after 30 minutes.
";

#[derive(Debug)]
enum Command {
    Run(DaemonConfig),
    Help,
    Version,
}

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).map(|arg| {
        arg.into_string()
            .map_err(|arg| format!("argument is not UTF-8: {arg:?}"))
    });
    let command = args
        .collect::<Result<Vec<_>, _>>()
        .and_then(|args| parse_args(args, DaemonConfig::from_env()));
    match command {
        Ok(Command::Run(config)) => match daemon::run(config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("fend-daemon: {error}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("fend-daemon {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn parse_args(args: Vec<String>, mut config: DaemonConfig) -> Result<Command, String> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(Command::Help),
            "-V" | "--version" | "version" => return Ok(Command::Version),
            "--socket" => config.socket_path = value()?.into(),
            "--state-dir" => config.state_dir = value()?.into(),
            "--reap-interval" => {
                let value = value()?;
                let seconds = value.parse().ok().filter(|seconds| *seconds > 0);
                let seconds =
                    seconds.ok_or_else(|| format!("invalid --reap-interval: {value:?}"))?;
                config.reap_interval = Duration::from_secs(seconds);
            }
            _ => return Err(format!("unknown argument: {arg}")),
        }
    }
    Ok(Command::Run(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        let args = args.iter().map(ToString::to_string).collect();
        parse_args(args, DaemonConfig::new("/s".into(), "/d".into()))
    }

    #[test]
    fn options_override_the_defaults() {
        let Ok(Command::Run(config)) = parse(&["--socket", "/a", "--reap-interval", "5"]) else {
            panic!("expected to run");
        };
        assert_eq!(config.socket_path.to_str(), Some("/a"));
        assert_eq!(config.state_dir.to_str(), Some("/d"));
        assert_eq!(config.reap_interval, Duration::from_secs(5));
    }

    #[test]
    fn invalid_arguments_are_refused() {
        for (args, expected) in [
            (&["--socket"][..], "missing value for --socket"),
            (&["--reap-interval", "0"], "invalid --reap-interval"),
            (&["--reap-interval", "x"], "invalid --reap-interval"),
            (&["--sockt", "/a"], "unknown argument: --sockt"),
        ] {
            let error = parse(args).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
    }
}
