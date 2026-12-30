//! `fend`: run commands of untrusted projects in a microVM.

mod audit_flow;
mod cli;
mod commands;
mod env_file;
mod output;
mod paths;
mod project;
mod setup;
#[cfg(test)]
mod test_support;

use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

use output::tell;

/// Wrong usage.
const EXIT_USAGE: u8 = 2;

/// fend itself failed, as opposed to the command it ran.
const EXIT_FAILURE: u8 = 125;

fn main() -> ExitCode {
    // Not `env::args`, which panics if an argument is not UTF-8.
    run(env::args_os().skip(1)).into()
}

/// Returns the exit code.
fn run(args: impl Iterator<Item = OsString>) -> u8 {
    let args: Result<Vec<String>, _> = args.map(OsString::into_string).collect();
    let Ok(args) = args else {
        tell("arguments must be valid UTF-8");
        return EXIT_USAGE;
    };
    let command = match cli::parse(args) {
        Ok(command) => command,
        Err(error) => {
            tell(&format!("{error}\nSee `fend --help`."));
            return EXIT_USAGE;
        }
    };
    commands::run(command).unwrap_or_else(|error| {
        tell(&error.to_string());
        EXIT_FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;
    use test_support::TempDir;

    fn run_words(args: &[&str]) -> u8 {
        run(args.iter().map(OsString::from))
    }

    #[test]
    fn exit_codes() {
        for args in [
            &["--version"][..],
            &["--help"],
            &["run", "--help"],
            &["policy", "--list-presets"],
            &["policy", "--list-presets", "--json"],
        ] {
            assert_eq!(run_words(args), 0, "{args:?}");
        }
        for args in [&["--isolatd", "ls"][..], &["run"], &["daemon"]] {
            assert_eq!(run_words(args), EXIT_USAGE, "{args:?}");
        }
        let not_utf8 = OsString::from_vec(vec![0xff]);
        assert_eq!(run([not_utf8].into_iter()), EXIT_USAGE);
        assert_eq!(run_words(&["audit", "/nonexistent"]), EXIT_FAILURE);
    }

    /// None of these get as far as to prepare or boot a VM.
    #[test]
    fn requests_that_cannot_work_fail_early() {
        let dir = TempDir::new();
        dir.write("project/x", "");
        dir.write("bad/.fend.toml", "[network]\nmode = \"on\"\n");
        let project = dir.path().join("project").display().to_string();
        let bad = dir.path().join("bad").display().to_string();
        for args in [
            &["run", "--workspace", "/nonexistent", "ls"][..],
            &["run", "--workspace", "/", "ls"],
            &["run", "--workspace", &bad, "ls"],
            &["run", "--workspace", &project, "--preset", "x", "ls"],
            &["run", "--workspace", &project, "--env-file", "/x/y", "ls"],
            &["run", "--workspace", &project, "pnpm", "install"],
            &["run", "--workspace", &project, "--rootfs", "/x/y", "ls"],
            &["run", "--workspace", &project, "--ro-share=a=/x/y", "ls"],
            &[
                "run",
                "--workspace",
                &project,
                "--storage=staged",
                "npm",
                "install",
            ],
            &["claude", "--workspace", "/"],
            &["shell", "--workspace", "/"],
            &["policy", "--workspace", &bad],
        ] {
            assert_eq!(run_words(args), EXIT_FAILURE, "{args:?}");
        }
        assert_eq!(run_words(&["policy", "--workspace", &project]), 0);
        let staged = ["policy", "--workspace", &project, "--storage", "staged"];
        assert_eq!(run_words(&staged), 0);
        assert_eq!(run_words(&[&staged[..], &["--json"]].concat()), 0);
    }
}
