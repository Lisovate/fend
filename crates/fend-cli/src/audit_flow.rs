//! Package installs that are audited before any package code runs.
//!
//! 1. Fetch: the install as requested, but with `--ignore-scripts=true`.
//! 2. Audit: look up everything that was installed.
//! 3. Only if that passes: run the install scripts, and tests if requested.
//!
//! This fails closed. An audit that cannot be completed, or an install that
//! cannot be audited, is an error, and only `--no-audit` gets around it.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use fend_audit::{AuditError, AuditReport, InstallIntent, PackageManager, Severity};
use fend_core::storage::StorageMode;

use crate::env_file::redact_args;

/// What the flow needs from its surroundings.
pub trait InstallHost {
    /// Run a command in the sandbox and return its exit code.
    fn run(&mut self, command: &[String]) -> Result<i32, Box<dyn Error>>;

    /// Audit what is installed in the workspace.
    fn audit(&mut self) -> Result<AuditReport, AuditError>;

    /// Tell the user about the progress.
    fn tell(&mut self, message: &str);
}

#[derive(Debug)]
pub enum InstallError {
    /// This package manager might run package code during the fetch.
    Unsupported(PackageManager),
    /// The packages might end up where the audit does not look.
    OtherDirectory,
    /// The packages end up on a disk that only the VM can read.
    OnVmDisk(StorageMode),
    /// Says nothing about the packages.
    Incomplete(AuditError),
    Blocked {
        threshold: Severity,
    },
    Run(Box<dyn Error>),
}

/// How a blocked install left the project.
const NOTHING_RAN: &str = "The packages were downloaded, but none of their code has run. \
                           Delete node_modules before you use the project.";

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(manager) => write!(
                f,
                "installs with {} cannot be audited before package code runs; use npm, or \
                 --no-audit to install without an audit",
                manager.as_str()
            ),
            Self::OtherDirectory => write!(
                f,
                "installs outside of the workspace, such as global ones, cannot be audited; \
                 use --no-audit to install without an audit"
            ),
            Self::OnVmDisk(mode) => write!(
                f,
                "installs with --storage {} cannot be audited, because the packages are only \
                 visible in the VM; use --storage direct-rw, or --no-audit to install without \
                 an audit",
                mode.as_str()
            ),
            Self::Incomplete(error) => write!(
                f,
                "install blocked: the audit could not be completed: {error}. {NOTHING_RAN}"
            ),
            Self::Blocked { threshold } => write!(
                f,
                "install blocked: findings reach the threshold \"{threshold}\" or are of \
                 unknown severity. {NOTHING_RAN}"
            ),
            Self::Run(error) => error.fmt(f),
        }
    }
}

impl Error for InstallError {}

/// An install that can be audited.
#[derive(Debug)]
pub struct AuditedInstall {
    fetch: Vec<String>,
    /// What to run once the audit has passed.
    after_audit: Vec<Vec<String>>,
}

impl AuditedInstall {
    /// Fails if the install cannot be audited.
    pub fn new(intent: &InstallIntent, storage: StorageMode) -> Result<Self, InstallError> {
        // The audit would look at what the project had before, and pass.
        if storage.uses_disk() {
            return Err(InstallError::OnVmDisk(storage));
        }
        let fetch = intent
            .fetch_command()
            .ok_or(InstallError::Unsupported(intent.package_manager()))?;
        if intent.targets_other_directory() {
            return Err(InstallError::OtherDirectory);
        }
        let rebuild = intent.rebuild_command().filter(|_| intent.wants_scripts());
        Ok(Self {
            fetch,
            after_audit: rebuild.into_iter().chain(intent.test_command()).collect(),
        })
    }

    /// Returns the exit code of the first command that failed, or else 0.
    pub fn run(
        &self,
        threshold: Severity,
        host: &mut impl InstallHost,
    ) -> Result<i32, InstallError> {
        host.tell("downloading packages without running their code");
        let code = run_step(host, &self.fetch)?;
        if code != 0 {
            return Ok(code);
        }

        host.tell("auditing the installed packages");
        let report = host.audit().map_err(InstallError::Incomplete)?;
        host.tell(&report.to_string());
        if !report.passes_threshold(threshold) {
            return Err(InstallError::Blocked { threshold });
        }

        for command in &self.after_audit {
            let code = run_step(host, command)?;
            if code != 0 {
                return Ok(code);
            }
        }
        Ok(0)
    }
}

fn run_step(host: &mut impl InstallHost, command: &[String]) -> Result<i32, InstallError> {
    host.tell(&format!("$ {}", redact_args(command).join(" ")));
    host.run(command).map_err(InstallError::Run)
}

/// Keep npm's configuration, which the project's `.npmrc` is part of, from
/// moving the install to where the audit does not look, from running programs
/// during the fetch, and from hiding where packages come from. Environment
/// variables take precedence over it.
pub fn confine_npm(env: &mut BTreeMap<String, String>) {
    const SETTINGS: [(&str, &str); 7] = [
        ("npm_config_global", "false"),
        ("npm_config_location", "project"),
        // npm runs this program for git dependencies, even without scripts.
        ("npm_config_git", "/bin/false"),
        ("npm_config_allow_git", "none"),
        ("npm_config_registry", "https://registry.npmjs.org/"),
        // Download from the URLs in the lockfile, which are what is audited.
        ("npm_config_replace_registry_host", "never"),
        ("npm_config_omit_lockfile_registry_resolved", "false"),
    ];
    // npm ignores case and takes `-` for `_`, so another spelling could win.
    env.retain(|name, _| {
        let name = name.to_ascii_lowercase().replace('-', "_");
        SETTINGS.iter().all(|(setting, _)| name != *setting)
    });
    env.extend(SETTINGS.map(|(name, value)| (name.to_string(), value.to_string())));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{audit_report, TempDir};
    use fend_audit::{parse_install_intent, LockfileError};

    fn words(command: &str) -> Vec<String> {
        command.split(' ').map(str::to_string).collect()
    }

    fn install(command: &str) -> Result<AuditedInstall, InstallError> {
        let intent = parse_install_intent(&words(command)).unwrap();
        AuditedInstall::new(&intent, StorageMode::DirectRw)
    }

    #[test]
    fn installs_that_the_host_cannot_see_are_refused() {
        let intent = parse_install_intent(&words("npm install")).unwrap();
        for mode in [StorageMode::PersistentDisk, StorageMode::Staged] {
            let error = AuditedInstall::new(&intent, mode).unwrap_err().to_string();
            assert!(error.contains(mode.as_str()), "{error}");
            assert!(error.contains("--no-audit"), "{error}");
        }
    }

    /// Records what happens, in order.
    struct FakeHost {
        /// Severity of what the audit finds.
        finding: Result<Option<&'static str>, AuditError>,
        /// Commands containing this fail with exit code 7.
        failing: &'static str,
        steps: Vec<String>,
        told: String,
    }

    impl FakeHost {
        fn new(finding: Result<Option<&'static str>, AuditError>) -> Self {
            Self {
                finding,
                failing: "nothing",
                steps: Vec::new(),
                told: String::new(),
            }
        }
    }

    impl InstallHost for FakeHost {
        fn run(&mut self, command: &[String]) -> Result<i32, Box<dyn Error>> {
            let command = command.join(" ");
            let code = if command.contains(self.failing) { 7 } else { 0 };
            self.steps.push(command);
            Ok(code)
        }

        fn audit(&mut self) -> Result<AuditReport, AuditError> {
            self.steps.push("audit".to_string());
            let dir = TempDir::new();
            self.finding.clone().map(|f| audit_report(&dir, f))
        }

        fn tell(&mut self, message: &str) {
            self.told.push_str(message);
            self.told.push('\n');
        }
    }

    #[test]
    fn scripts_run_only_after_the_audit() {
        let mut host = FakeHost::new(Ok(None));
        let code = install("npm install left-pad")
            .unwrap()
            .run(Severity::High, &mut host);
        assert_eq!(code.unwrap(), 0);
        assert_eq!(
            host.steps,
            [
                "npm install --ignore-scripts=true left-pad",
                "audit",
                "npm rebuild"
            ]
        );
        assert!(host.told.contains("No known vulnerabilities"));
    }

    #[test]
    fn tests_wait_for_the_audit_too() {
        let mut host = FakeHost::new(Ok(None));
        let install = install("npm install-ci-test").unwrap();
        assert_eq!(install.run(Severity::High, &mut host).unwrap(), 0);
        assert_eq!(
            host.steps,
            [
                "npm ci --ignore-scripts=true",
                "audit",
                "npm rebuild",
                "npm test"
            ]
        );
    }

    #[test]
    fn scripts_stay_off_if_the_user_turned_them_off() {
        let mut host = FakeHost::new(Ok(None));
        let install = install("npm ci --ignore-scripts").unwrap();
        assert_eq!(install.run(Severity::High, &mut host).unwrap(), 0);
        assert_eq!(host.steps.last().unwrap(), "audit");
    }

    #[test]
    fn findings_from_the_threshold_on_block_the_install() {
        for (finding, threshold, is_blocked) in [
            ("LOW", Severity::High, false),
            ("MODERATE", Severity::High, false),
            ("MODERATE", Severity::Moderate, true),
            ("HIGH", Severity::High, true),
            ("CRITICAL", Severity::High, true),
            // Nobody knows how bad it is.
            ("???", Severity::Critical, true),
        ] {
            let mut host = FakeHost::new(Ok(Some(finding)));
            let result = install("npm ci").unwrap().run(threshold, &mut host);
            assert!(host.told.contains("ADVISORY-1"), "{}", host.told);
            if is_blocked {
                let error = result.unwrap_err();
                assert!(matches!(error, InstallError::Blocked { .. }), "{error}");
                assert_eq!(host.steps.last().unwrap(), "audit", "{finding}");
            } else {
                assert_eq!(result.unwrap(), 0);
                assert_eq!(host.steps.last().unwrap(), "npm rebuild");
            }
        }
    }

    #[test]
    fn an_incomplete_audit_blocks_the_install() {
        let mut host = FakeHost::new(Err(LockfileError::NotFound.into()));
        let result = install("npm ci")
            .unwrap()
            .run(Severity::Critical, &mut host);
        let error = result.unwrap_err().to_string();
        assert!(error.contains("no lockfile found"), "{error}");
        assert_eq!(host.steps, ["npm ci --ignore-scripts=true", "audit"]);
    }

    #[test]
    fn a_failing_step_ends_the_install_with_its_exit_code() {
        for (failing, count) in [("ignore-scripts", 1), ("rebuild", 3), ("test", 4)] {
            let mut host = FakeHost::new(Ok(None));
            host.failing = failing;
            let install = install("npm install-ci-test").unwrap();
            assert_eq!(install.run(Severity::High, &mut host).unwrap(), 7);
            assert_eq!(host.steps.len(), count, "{failing}");
        }
    }

    #[test]
    fn installs_that_cannot_be_audited_are_refused() {
        for command in ["pnpm install", "yarn", "bun add x"] {
            let error = install(command).unwrap_err();
            assert!(matches!(error, InstallError::Unsupported(_)), "{command}");
            assert!(error.to_string().contains("--no-audit"));
        }
        for command in ["npm i -g x", "npm install --prefix /tmp x"] {
            let error = install(command).unwrap_err();
            assert!(matches!(error, InstallError::OtherDirectory), "{command}");
        }
    }

    #[test]
    fn credentials_are_not_shown() {
        let mut host = FakeHost::new(Ok(None));
        let install = install("npm ci --//registry.npmjs.org/:_authToken=hunter2").unwrap();
        install.run(Severity::High, &mut host).unwrap();
        assert!(host.steps[0].contains("hunter2"));
        assert!(!host.told.contains("hunter2"), "{}", host.told);
    }

    #[test]
    fn npm_configuration_cannot_get_around_the_audit() {
        let confined = [
            ("npm_config_allow_git", "none"),
            ("npm_config_git", "/bin/false"),
            ("npm_config_global", "false"),
            ("npm_config_location", "project"),
            ("npm_config_omit_lockfile_registry_resolved", "false"),
            ("npm_config_registry", "https://registry.npmjs.org/"),
            ("npm_config_replace_registry_host", "never"),
        ];
        let confine = |env: &[(&str, &str)]| {
            let mut env = env
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect();
            confine_npm(&mut env);
            env.into_iter().collect::<Vec<_>>()
        };
        let expected = confined.map(|(name, value)| (name.to_string(), value.to_string()));
        assert_eq!(confine(&[]), expected);

        // Whatever the caller sets, in any spelling that npm understands.
        for (name, _) in confined {
            let (prefix, key) = name.split_at("npm_config_".len());
            for spelling in [
                name.to_string(),
                name.to_uppercase(),
                format!("{prefix}{}", key.replace('_', "-")),
            ] {
                assert_eq!(confine(&[(&spelling, "evil")]), expected, "{spelling}");
            }
        }

        // Everything else is left alone.
        let env = confine(&[("NPM_CONFIG_CACHE", "/c"), ("registry", "r")]);
        assert_eq!(env.len(), expected.len() + 2);
    }
}
