//! The files VMs boot from, and whether this machine can run VMs.

use std::env::consts;

use fend_core::bootstrap::{self, BootstrapOptions};
use fend_core::doctor::{self, DoctorReport};
use fend_core::macos_bootstrap::{self, MacosBootstrapOptions};
use fend_core::policy::NetworkMode;
use fend_core::tools;

use crate::cli::SetupOptions;
use crate::paths::HostPaths;

/// Prepare what is missing, or everything that `options` ask for. True if
/// there was something to do.
pub fn ensure_runtime(paths: &HostPaths, options: &SetupOptions) -> Result<bool, String> {
    if cfg!(target_os = "macos") {
        return setup_macos_runtime(paths, options);
    }
    let options = BootstrapOptions {
        runtime_dir: paths.runtime_dir.clone(),
        work_dir: bootstrap::default_work_dir(&paths.home),
        tools_dir: paths.tools_dir.clone(),
        rebuild_rootfs: options.rebuild_rootfs,
        force_downloads: options.force_downloads,
        skip_claude: options.skip_claude,
        verbose: options.verbose,
    };
    bootstrap::ensure_linux_runtime(&options).map(|report| report.bootstrapped)
}

/// The runtime for macOS is downloaded as a whole, so asking for any part of it
/// again means all of it. It does not include Claude Code.
fn setup_macos_runtime(paths: &HostPaths, options: &SetupOptions) -> Result<bool, String> {
    let report = macos_bootstrap::ensure_macos_runtime(&MacosBootstrapOptions {
        runtime_dir: paths.runtime_dir.clone(),
        force: options.rebuild_rootfs || options.force_downloads,
        verbose: options.verbose,
    })?;
    if !options.skip_claude {
        bootstrap::ensure_claude_tool(&paths.tools_dir, options.verbose);
    }
    Ok(report.bootstrapped)
}

pub fn doctor(paths: &HostPaths) -> DoctorReport {
    if cfg!(target_os = "macos") {
        macos_doctor(paths)
    } else {
        doctor::evaluate(&doctor::current_probe(&paths.runtime_dir))
    }
}

/// Known reasons why a VM cannot start with this kind of network.
pub fn launch_issues(paths: &HostPaths, network: NetworkMode) -> Vec<String> {
    let report = if cfg!(target_os = "macos") {
        macos_doctor(paths)
    } else {
        let probe = doctor::current_launch_probe(&paths.runtime_dir);
        doctor::evaluate_launch(&probe, network)
    };
    report.issues
}

/// fend-core only knows what Linux needs.
fn macos_doctor(paths: &HostPaths) -> DoctorReport {
    let mut issues = Vec::new();
    if consts::ARCH != "aarch64" {
        issues.push("fend needs a Mac with Apple silicon.".to_string());
    }
    let helper = tools::resolve_vz_helper();
    if helper.is_none() {
        issues.push(format!(
            "{} was not found. Reinstall fend, or set {} to its path.",
            tools::VZ_HELPER_NAME,
            tools::VZ_HELPER_ENV
        ));
    }
    let is_runtime_missing = bootstrap::runtime_missing(&paths.runtime_dir);
    if is_runtime_missing {
        issues.push(format!(
            "The VM's system files are missing in {}.",
            paths.runtime_dir.display()
        ));
    }
    let field = |name: &str, value: String| (name.to_string(), value);
    DoctorReport {
        title: "fend macos doctor",
        ok_message: "ok  macos backend prerequisites look ready",
        fields: vec![
            field("host", format!("{}/{}", consts::OS, consts::ARCH)),
            field(
                "vz helper",
                helper.map_or("missing".to_string(), |path| path.display().to_string()),
            ),
            field("runtime dir", paths.runtime_dir.display().to_string()),
            field(
                "runtime",
                if is_runtime_missing {
                    "missing"
                } else {
                    "ready"
                }
                .to_string(),
            ),
        ],
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use fend_core::backend::RuntimeArtifacts;
    use fend_core::runtime_manifest;

    fn paths(dir: &TempDir) -> HostPaths {
        HostPaths {
            home: dir.path().to_path_buf(),
            runtime_dir: dir.path().join("runtime"),
            tools_dir: dir.path().join("tools"),
            cache_dir: dir.path().join("cache"),
        }
    }

    fn add_runtime(paths: &HostPaths) {
        std::fs::create_dir_all(&paths.runtime_dir).unwrap();
        let artifacts = RuntimeArtifacts::from_runtime_dir(&paths.runtime_dir);
        for path in [artifacts.kernel, artifacts.initrd, artifacts.rootfs] {
            std::fs::write(path, "x").unwrap();
        }
        let manifest = format!(
            r#"{{"schema_version": {}, "runtime_version": "{}"}}"#,
            runtime_manifest::SCHEMA_VERSION,
            runtime_manifest::RUNTIME_VERSION
        );
        std::fs::write(paths.runtime_dir.join("manifest.json"), manifest).unwrap();
    }

    /// Anything else would download Claude Code on macOS.
    fn without_claude() -> SetupOptions {
        SetupOptions {
            skip_claude: true,
            ..SetupOptions::default()
        }
    }

    #[test]
    fn existing_files_need_no_setup() {
        let dir = TempDir::new();
        let paths = paths(&dir);
        add_runtime(&paths);
        assert_eq!(ensure_runtime(&paths, &without_claude()), Ok(false));
    }

    /// Then macOS setup does not look at the directories of these tests.
    fn overrides_runtime() -> bool {
        std::env::var_os(macos_bootstrap::RUNTIME_DIR_ENV).is_some_and(|dir| !dir.is_empty())
    }

    #[test]
    fn macos_setup_accepts_an_installed_runtime() {
        if overrides_runtime() {
            return;
        }
        let dir = TempDir::new();
        let paths = paths(&dir);
        add_runtime(&paths);
        assert_eq!(setup_macos_runtime(&paths, &without_claude()), Ok(false));
        assert!(!paths.tools_dir.exists());

        // Claude Code that is already there is kept, without a download.
        let claude_dir = bootstrap::default_claude_dir(&paths.tools_dir);
        std::fs::create_dir_all(&claude_dir).unwrap();
        std::fs::write(claude_dir.join("claude"), "x").unwrap();
        let options = SetupOptions::default();
        assert_eq!(setup_macos_runtime(&paths, &options), Ok(false));
        let claude = std::fs::read_to_string(claude_dir.join("claude"));
        assert_eq!(claude.unwrap(), "x");
    }

    /// Other builds would start a download here.
    #[test]
    fn macos_setup_of_development_builds_says_what_is_missing() {
        if !runtime_manifest::is_dev_build() || overrides_runtime() {
            return;
        }
        let dir = TempDir::new();
        let paths = paths(&dir);
        let options = without_claude();
        let error = setup_macos_runtime(&paths, &options).unwrap_err();
        assert!(error.contains(paths.runtime_dir.to_str().unwrap()));

        add_runtime(&paths);
        for force in [
            SetupOptions {
                rebuild_rootfs: true,
                ..options.clone()
            },
            SetupOptions {
                force_downloads: true,
                ..options
            },
        ] {
            let error = setup_macos_runtime(&paths, &force).unwrap_err();
            assert!(error.contains("forced"), "{error}");
        }
    }

    #[test]
    fn macos_doctor_reports_missing_files() {
        let dir = TempDir::new();
        let paths = paths(&dir);
        let mentions_runtime = |report: DoctorReport| {
            let issues = report.issues.join("\n");
            issues.contains("system files are missing")
        };
        assert!(mentions_runtime(macos_doctor(&paths)));
        add_runtime(&paths);
        assert!(!mentions_runtime(macos_doctor(&paths)));
    }
}
