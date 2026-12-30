//! Checking a finished request against the org and user policies.
//!
//! `fend` reduces requests to the ceilings before it sends them. The daemon
//! cannot rely on that, as anything can connect to its socket, so it checks
//! again. Whatever [`resolve_policy`](super::resolve_policy) returns passes.

use std::path::{Path, PathBuf};

use super::layers::{resolve_ceilings, Result};
use super::{
    EgressPolicy, LayerKind, NetworkMode, PolicyError, PolicyLayer, PolicyPaths, OFFLINE_PRESET,
};
use crate::storage::StorageMode;

/// Where the org and user policies are read from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CeilingSource {
    /// The standard locations, see [`PolicyPaths::for_project`].
    #[default]
    System,
    Files {
        org: PathBuf,
        user: PathBuf,
    },
}

impl CeilingSource {
    /// Read both files. A missing one sets no limits.
    pub fn load(&self) -> Result<PolicyCeilings> {
        let (org, user) = match self {
            Self::System => {
                // Only the project's file depends on the directory.
                let paths = PolicyPaths::for_project(Path::new("/"))?;
                (paths.org, paths.user)
            }
            Self::Files { org, user } => (org.clone(), user.clone()),
        };
        Ok(PolicyCeilings {
            org: PolicyLayer::load(&org, LayerKind::Ceiling)?,
            user: PolicyLayer::load(&user, LayerKind::Ceiling)?,
        })
    }
}

/// The limits that the org and the user set for all sandboxes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyCeilings {
    pub org: PolicyLayer,
    pub user: PolicyLayer,
}

impl PolicyCeilings {
    fn layers(&self) -> [(&'static str, &PolicyLayer); 2] {
        [("org", &self.org), ("user", &self.user)]
    }

    /// How many VMs can be running at a time, if that is limited.
    pub fn max_vms(&self) -> Option<usize> {
        let limits = self.layers().map(|(_, layer)| layer.max_vms);
        limits.into_iter().flatten().min()
    }

    pub fn allowed_storage_modes(&self) -> Vec<StorageMode> {
        let mut modes = StorageMode::ALL.to_vec();
        // Without a disk, its size is no problem.
        modes.retain(|mode| self.check_storage(*mode, 0).is_ok());
        modes
    }

    pub fn check_resources(&self, cpus: u32, memory_mib: u64) -> Result<()> {
        for (source, layer) in self.layers() {
            if let Some(max) = layer.max_cpus.filter(|max| cpus > *max) {
                return Err(PolicyError::new(format!(
                    "{cpus} CPUs exceed the {source} policy's maximum of {max}"
                )));
            }
            if let Some(max) = layer.max_memory_mib.filter(|max| memory_mib > *max) {
                return Err(PolicyError::new(format!(
                    "{memory_mib} MiB of memory exceed the {source} policy's maximum of {max}"
                )));
            }
        }
        Ok(())
    }

    /// Check how a VM stores its data, and the size of its data disk (0 for none).
    pub fn check_storage(&self, mode: StorageMode, disk_mib: u64) -> Result<()> {
        for (source, layer) in self.layers() {
            let allowed = layer.allowed_storage_modes.as_ref();
            if let Some(allowed) = allowed.filter(|allowed| !allowed.contains(&mode)) {
                let names: Vec<_> = allowed.iter().map(|mode| mode.as_str()).collect();
                return Err(PolicyError::new(format!(
                    "storage mode {} is not allowed by the {source} policy, which allows {}",
                    mode.as_str(),
                    if names.is_empty() {
                        "none".to_string()
                    } else {
                        names.join(", ")
                    }
                )));
            }
            if let Some(max) = layer.max_disk_mib.filter(|max| disk_mib > *max) {
                return Err(PolicyError::new(format!(
                    "a disk of {disk_mib} MiB exceeds the {source} policy's maximum of {max}"
                )));
            }
        }
        Ok(())
    }

    /// Check whether another VM can be started while `running` are up.
    pub fn check_vm_count(&self, running: usize) -> Result<()> {
        for (source, layer) in self.layers() {
            if let Some(max) = layer.max_vms.filter(|max| running >= *max) {
                return Err(PolicyError::new(format!(
                    "{running} VMs are running, and the {source} policy's maximum is {max}"
                )));
            }
        }
        Ok(())
    }

    pub fn check_network(&self, mode: NetworkMode) -> Result<()> {
        for (source, layer) in self.layers() {
            let max = if layer.presets.iter().any(|name| name == OFFLINE_PRESET) {
                NetworkMode::Off
            } else {
                layer.max_network()
            };
            if mode > max {
                return Err(PolicyError::new(format!(
                    "network mode {} exceeds the {source} policy's maximum of {}",
                    mode.as_str(),
                    max.as_str()
                )));
            }
        }
        Ok(())
    }

    /// Fail if there are limits that a proxy other than the built-in one would
    /// not know about.
    pub fn check_external_proxy(&self) -> Result<()> {
        for (source, layer) in self.layers() {
            if layer.restricts_egress() {
                return Err(PolicyError::new(format!(
                    "an external egress proxy is not allowed, because the {source} policy limits \
                     egress, and only the built-in proxy enforces that"
                )));
            }
        }
        Ok(())
    }

    /// Check a policy that the built-in proxy is to apply.
    pub fn check_egress(&self, policy: &EgressPolicy) -> Result<()> {
        for (source, layer) in self.layers() {
            for (key, is_on, limit) in [
                ("allow_raw_ips", policy.allow_raw_ips, layer.allow_raw_ips),
                (
                    "allow_private_ips",
                    policy.allow_private_ips,
                    layer.allow_private_ips,
                ),
                (
                    "allow_plain_http",
                    policy.allow_plain_http,
                    layer.allow_plain_http,
                ),
            ] {
                if is_on && limit == Some(false) {
                    return Err(PolicyError::new(format!(
                        "{key} is forbidden by the {source} policy"
                    )));
                }
            }
            if layer.allow_plain_http == Some(false) && !policy.forbid_plain_http {
                return Err(PolicyError::new(format!(
                    "forbid_plain_http must be set, because the {source} policy forbids plain HTTP"
                )));
            }
            let mut denied = layer.deny_hosts.iter();
            if let Some(rule) = denied.find(|rule| !policy.deny_hosts.contains(rule)) {
                return Err(PolicyError::new(format!(
                    "deny_hosts lacks {rule}, which the {source} policy denies"
                )));
            }
        }

        let (_, host_ceilings) = resolve_ceilings(self.layers())?;
        for ceiling in &host_ceilings {
            let mut allowed = policy.allow_hosts.iter();
            if let Some(rule) =
                allowed.find(|rule| !ceiling.contains(rule, policy.allow_plain_http))
            {
                return Err(PolicyError::new(format!(
                    "host {rule} is not allowed by the {} policy",
                    ceiling.source
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{resolve_policy, HostRule, PolicyOverrides};

    fn ceilings(org: &str, user: &str) -> PolicyCeilings {
        let parse = |content| PolicyLayer::parse(content, LayerKind::Ceiling).unwrap();
        PolicyCeilings {
            org: parse(org),
            user: parse(user),
        }
    }

    fn rules(texts: &[&str]) -> Vec<HostRule> {
        let rules = texts.iter().map(|text| HostRule::parse(text).unwrap());
        rules.collect()
    }

    fn allowing(hosts: &[&str]) -> EgressPolicy {
        EgressPolicy {
            allow_hosts: rules(hosts),
            ..EgressPolicy::default()
        }
    }

    #[track_caller]
    fn assert_refused(result: Result<()>, expected: &str) {
        let error = result.unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }

    #[test]
    fn without_ceilings_everything_is_possible() {
        let none = PolicyCeilings::default();
        none.check_resources(u32::MAX, u64::MAX).unwrap();
        none.check_storage(StorageMode::Staged, u64::MAX).unwrap();
        none.check_vm_count(usize::MAX).unwrap();
        none.check_network(NetworkMode::Direct).unwrap();
        none.check_external_proxy().unwrap();
        let mut policy = allowing(&["a.com", "1.1.1.1:22"]);
        policy.allow_raw_ips = true;
        policy.allow_private_ips = true;
        policy.allow_plain_http = true;
        none.check_egress(&policy).unwrap();
    }

    #[test]
    fn resources_and_modes_are_capped_by_both_layers() {
        let limit = "[resources]\nmax_cpus = 2\nmax_memory_mib = 1024\n[network]\nmode = \"proxy\"";
        for (source, ceilings) in [("org", ceilings(limit, "")), ("user", ceilings("", limit))] {
            ceilings.check_resources(2, 1024).unwrap();
            assert_refused(ceilings.check_resources(3, 1024), source);
            assert_refused(ceilings.check_resources(2, 1025), "1025 MiB");
            ceilings.check_network(NetworkMode::Proxy).unwrap();
            assert_refused(ceilings.check_network(NetworkMode::Direct), source);
        }
        let offline = ceilings("", "[egress]\npresets = [\"offline\"]");
        assert_refused(offline.check_network(NetworkMode::Proxy), "maximum of off");
        offline.check_network(NetworkMode::Off).unwrap();
    }

    #[test]
    fn storage_and_vm_counts_are_capped_by_both_layers() {
        let limit = "[resources]\nmax_disk_mib = 100\nmax_vms = 2\n\
                     allowed_storage_modes = [\"staged\", \"persistent-disk\"]";
        for (source, ceilings) in [("org", ceilings(limit, "")), ("user", ceilings("", limit))] {
            ceilings.check_storage(StorageMode::Staged, 100).unwrap();
            assert_refused(ceilings.check_storage(StorageMode::Staged, 101), source);
            assert_refused(
                ceilings.check_storage(StorageMode::DirectRw, 0),
                &format!("the {source} policy, which allows staged, persistent-disk"),
            );
            ceilings.check_vm_count(1).unwrap();
            assert_refused(ceilings.check_vm_count(2), source);
        }
        let nothing = ceilings("[resources]\nallowed_storage_modes = []", "");
        assert_refused(nothing.check_storage(StorageMode::Staged, 1), "allows none");
        assert_eq!(nothing.allowed_storage_modes(), []);

        let other = "[resources]\nmax_vms = 1\nallowed_storage_modes = [\"direct-rw\", \"staged\"]";
        let both = ceilings(limit, other);
        assert_eq!(both.max_vms(), Some(1));
        assert_eq!(both.allowed_storage_modes(), [StorageMode::Staged]);
        let none = PolicyCeilings::default();
        assert_eq!(none.max_vms(), None);
        assert_eq!(none.allowed_storage_modes(), StorageMode::ALL);
    }

    #[test]
    fn egress_limits_rule_out_modes_that_do_not_enforce_them() {
        for limit in [
            "deny_hosts = [\"a.com\"]",
            "allowed_presets = [\"npm\"]",
            "allowed_hosts_ceiling = [\"a.com\"]",
            "allow_raw_ips = false",
        ] {
            let ceilings = ceilings(&format!("[egress]\n{limit}"), "");
            assert_refused(ceilings.check_network(NetworkMode::Direct), "org");
            assert_refused(ceilings.check_external_proxy(), "org");
        }
    }

    #[test]
    fn egress_policies_must_respect_every_limit() {
        let flags = ceilings(
            "[egress]\nallow_raw_ips = false\nallow_private_ips = false",
            "[egress]\nallow_plain_http = false",
        );
        let compliant = EgressPolicy {
            forbid_plain_http: true,
            ..allowing(&["a.com"])
        };
        flags.check_egress(&compliant).unwrap();
        type Change = fn(&mut EgressPolicy);
        let changes: [(Change, &str); 4] = [
            (|p| p.allow_raw_ips = true, "allow_raw_ips"),
            (|p| p.allow_private_ips = true, "allow_private_ips"),
            (|p| p.allow_plain_http = true, "allow_plain_http"),
            (|p| p.forbid_plain_http = false, "forbid_plain_http"),
        ];
        for (change, expected) in changes {
            let mut policy = compliant.clone();
            change(&mut policy);
            assert_refused(flags.check_egress(&policy), expected);
        }

        let deny = ceilings("[egress]\ndeny_hosts = [\"evil.com\"]", "");
        assert_refused(deny.check_egress(&allowing(&[])), "lacks evil.com");

        let hosts = ceilings(
            "[egress]\nallowed_hosts_ceiling = [\"*.a.com\", \"b.com\"]",
            "[egress]\nallowed_presets = [\"npm\"]\n\
             allowed_hosts_ceiling = [\"*.a.com\"]",
        );
        hosts.check_egress(&allowing(&["x.a.com"])).unwrap();
        assert_refused(hosts.check_egress(&allowing(&["b.com"])), "user");
        for wider in ["a.com", "x.a.com:22", "c.com", "*.com"] {
            assert_refused(hosts.check_egress(&allowing(&[wider])), wider);
        }
    }

    #[test]
    fn resolved_policies_pass() {
        let layers = [
            "",
            "[resources]\nmax_cpus = 2\nmax_memory_mib = 1024\n[network]\nmode = \"direct\"",
            "[resources]\nmax_disk_mib = 50\nallowed_storage_modes = [\"staged\"]",
            "[network]\nmode = \"off\"",
            "[egress]\npresets = [\"offline\"]",
            "[egress]\npresets = [\"npm\"]\nallowed_presets = [\"npm\"]\ndeny_hosts = [\"*.b.com\"]",
            "[egress]\nallowed_hosts_ceiling = [\"*.a.com:443\", \"*.npmjs.org\", \"b.com:80\"]",
            "[egress]\nallowed_hosts_ceiling = [\"x.a.com\", \"registry.npmjs.org:443\", \"*.com\"]",
            "[egress]\nallow_plain_http = false\nallow_raw_ips = false\nallow_private_ips = false",
        ];
        for org in layers {
            for user in layers {
                for (mode, flag) in [
                    (NetworkMode::Proxy, false),
                    (NetworkMode::Proxy, true),
                    (NetworkMode::Direct, true),
                ] {
                    let ceilings = ceilings(org, user);
                    let overrides = PolicyOverrides {
                        cpus: Some(8),
                        memory_mib: Some(4096),
                        disk_mib: Some(4096),
                        network: Some(mode),
                        presets: vec!["npm".to_string()],
                        allow_hosts: rules(&["*.a.com", "x.a.com:443", "b.com:80", "1.1.1.1"]),
                        allow_raw_ips: Some(flag),
                        allow_private_ips: Some(flag),
                        allow_plain_http: Some(flag),
                        ..PolicyOverrides::default()
                    };
                    let project = PolicyLayer::default();
                    let policy =
                        resolve_policy(&ceilings.org, &ceilings.user, &project, &overrides)
                            .unwrap();
                    let context = format!("{org}\n{user}\n{policy:?}");
                    ceilings
                        .check_resources(policy.cpus_or(8), policy.memory_mib_or(4096))
                        .expect(&context);
                    ceilings
                        .check_storage(StorageMode::Staged, policy.disk_mib_or(4096))
                        .expect(&context);
                    ceilings.check_network(policy.network).expect(&context);
                    if policy.network == NetworkMode::Proxy {
                        ceilings.check_egress(&policy.egress).expect(&context);
                    }
                }
            }
        }
    }

    #[test]
    fn unreadable_ceilings_are_errors() {
        let source = CeilingSource::Files {
            org: "/nonexistent/org.toml".into(),
            user: "/".into(),
        };
        let error = source.load().unwrap_err();
        assert_eq!(error.path.as_deref(), Some(Path::new("/")));
    }
}
