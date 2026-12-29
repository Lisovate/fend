//! What a sandbox may reach on the network, and who gets to decide.
//!
//! [`EgressPolicy`] answers whether one connection is allowed. [`load_policy`]
//! builds it from the organization, user and project files plus command-line
//! overrides, where the first two set ceilings the others cannot exceed. What the
//! project adds has to be approved in an [`ApprovalStore`]. [`PolicyCeilings`]
//! checks requests that were not built that way.

use serde::{Deserialize, Deserializer, Serialize};

mod approval;
mod ceilings;
mod host;
mod layers;

pub use approval::{ApprovalStore, EgressGrants, ProjectApproval, ProjectTrust};
pub use ceilings::{CeilingSource, PolicyCeilings};
pub use host::{Host, HostRule, DEFAULT_HTTP_PORT, DEFAULT_TLS_PORT};
pub use layers::{
    inspect_policy, load_policy, resolve_policy, LayerKind, PolicyError, PolicyLayer,
    PolicyOverrides, PolicyPaths, PolicyReport, ResolvedPolicy,
};

/// How a sandbox reaches the network, from most to least restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// No network at all.
    Off,
    /// Only through the egress proxy, which enforces an [`EgressPolicy`].
    Proxy,
    /// Unfiltered. Host rules cannot be enforced in this mode.
    Direct,
}

impl NetworkMode {
    /// Parse a network mode (`off`, `proxy`, or `direct`).
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "proxy" => Some(Self::Proxy),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Proxy => "proxy",
            Self::Direct => "direct",
        }
    }
}

/// A named, built-in allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPreset {
    pub name: &'static str,
    pub hosts: &'static [&'static str],
}

/// The preset that turns networking off instead of allowing hosts.
pub const OFFLINE_PRESET: &str = "offline";

pub const BUILTIN_PRESETS: &[EgressPreset] = &[
    EgressPreset {
        name: OFFLINE_PRESET,
        hosts: &[],
    },
    EgressPreset {
        name: "npm",
        hosts: &["registry.npmjs.org", "*.npmjs.org", "registry.yarnpkg.com"],
    },
    EgressPreset {
        name: "bun",
        hosts: &[
            "registry.npmjs.org",
            "*.npmjs.org",
            "bun.sh",
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ],
    },
    EgressPreset {
        name: "pypi",
        hosts: &["pypi.org", "files.pythonhosted.org"],
    },
    EgressPreset {
        name: "cargo",
        hosts: &[
            "crates.io",
            "static.crates.io",
            "index.crates.io",
            "static.rust-lang.org",
        ],
    },
    EgressPreset {
        name: "go",
        hosts: &[
            "proxy.golang.org",
            "sum.golang.org",
            "storage.googleapis.com",
        ],
    },
    EgressPreset {
        name: "github",
        hosts: &[
            "github.com",
            "api.github.com",
            "codeload.github.com",
            "objects.githubusercontent.com",
            "raw.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ],
    },
    EgressPreset {
        name: "claude",
        hosts: &[
            "api.anthropic.com",
            "claude.ai",
            "platform.claude.com",
            "mcp-proxy.anthropic.com",
        ],
    },
    EgressPreset {
        name: "codex",
        hosts: &["api.openai.com", "chatgpt.com"],
    },
    EgressPreset {
        name: "opencode",
        hosts: &["api.opencode.ai", "opencode.ai", "models.dev"],
    },
];

impl EgressPreset {
    pub fn find(name: &str) -> Option<&'static Self> {
        BUILTIN_PRESETS.iter().find(|preset| preset.name == name)
    }

    pub fn rules(&self) -> Vec<HostRule> {
        self.hosts
            .iter()
            .map(|host| HostRule::parse(host).expect("built-in presets are valid"))
            .collect()
    }

    /// The mode this preset forces regardless of what else is configured.
    pub fn forced_mode(&self) -> Option<NetworkMode> {
        (self.name == OFFLINE_PRESET).then_some(NetworkMode::Off)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow { rule: String },
    Deny { reason: String },
}

impl PolicyDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    fn deny(reason: impl Into<String>) -> Self {
        Self::Deny {
            reason: reason.into(),
        }
    }
}

/// Rules applied to each connection a sandbox opens through the proxy. The
/// default denies everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EgressPolicy {
    pub allow_hosts: Vec<HostRule>,
    #[serde(deserialize_with = "deserialize_deny_rules")]
    pub deny_hosts: Vec<HostRule>,
    /// Permit IP address literals. They still have to match an allow rule.
    pub allow_raw_ips: bool,
    /// Permit destinations on private networks. Loopback, link-local and cloud
    /// metadata addresses stay blocked.
    pub allow_private_ips: bool,
    pub allow_plain_http: bool,
    /// Refuse plain HTTP even for rules that name a port, and tunnels to port
    /// 80, which would carry it unseen. Set when an org or user policy says
    /// `allow_plain_http = false`.
    pub forbid_plain_http: bool,
}

/// Unlike an allow list, a deny list may contain `*`.
fn deserialize_deny_rules<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<HostRule>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .map(|text| HostRule::parse_allowing_any(text).map_err(serde::de::Error::custom))
        .collect()
}

impl EgressPolicy {
    /// Policy allowing exactly the hosts of a built-in preset.
    pub fn from_preset(name: &str) -> Option<Self> {
        EgressPreset::find(name).map(|preset| Self {
            allow_hosts: preset.rules(),
            ..Self::default()
        })
    }

    /// Decide on a connection to `host:port`. This looks at names only; the
    /// proxy separately checks the addresses a name resolves to.
    pub fn evaluate(&self, host: &str, port: u16, is_plain_http: bool) -> PolicyDecision {
        match Host::parse(host) {
            Ok(host) => self.evaluate_host(&host, port, is_plain_http),
            Err(reason) => PolicyDecision::deny(format!("invalid host: {reason}")),
        }
    }

    pub(crate) fn evaluate_host(
        &self,
        host: &Host,
        port: u16,
        is_plain_http: bool,
    ) -> PolicyDecision {
        if let Some(rule) = self.deny_hosts.iter().find(|rule| rule.denies(host, port)) {
            return PolicyDecision::deny(format!("{host}:{port} is denied by rule {rule}"));
        }
        if port == 0 {
            return PolicyDecision::deny("port 0 is not valid");
        }
        if matches!(host, Host::Ip(_)) && !self.allow_raw_ips {
            return PolicyDecision::deny(format!("{host} is a raw IP address"));
        }
        if self.forbid_plain_http && (is_plain_http || port == DEFAULT_HTTP_PORT) {
            return PolicyDecision::deny("plain HTTP is forbidden by policy");
        }

        let mut host_is_listed = false;
        for rule in self.allow_hosts.iter().filter(|r| r.matches_host(host)) {
            host_is_listed = true;
            let port_matches = match rule.explicit_port() {
                Some(allowed) => allowed == port,
                None if is_plain_http => {
                    self.allow_plain_http && matches!(port, DEFAULT_HTTP_PORT | DEFAULT_TLS_PORT)
                }
                None => port == DEFAULT_TLS_PORT,
            };
            if port_matches {
                return PolicyDecision::Allow {
                    rule: rule.to_string(),
                };
            }
        }
        PolicyDecision::deny(if !host_is_listed {
            format!("{host} is not in the allowlist")
        } else if is_plain_http && !self.allow_plain_http {
            format!("plain HTTP to {host}:{port} is not allowed")
        } else {
            format!("port {port} is not allowed for {host}")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(texts: &[&str]) -> Vec<HostRule> {
        texts
            .iter()
            .map(|text| HostRule::parse_allowing_any(text).unwrap())
            .collect()
    }

    fn allowing(texts: &[&str]) -> EgressPolicy {
        EgressPolicy {
            allow_hosts: rules(texts),
            ..EgressPolicy::default()
        }
    }

    #[test]
    fn network_mode_uses_snake_case_and_orders_by_strictness() {
        for mode in [NetworkMode::Off, NetworkMode::Proxy, NetworkMode::Direct] {
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{}\"", mode.as_str()));
            assert_eq!(serde_json::from_str::<NetworkMode>(&json).unwrap(), mode);
            assert_eq!(NetworkMode::parse(mode.as_str()), Some(mode));
        }
        assert!(NetworkMode::Off < NetworkMode::Proxy);
        assert!(NetworkMode::Proxy < NetworkMode::Direct);
        assert_eq!(NetworkMode::parse("on"), None);
        assert_eq!(NetworkMode::parse("offf"), None);
    }

    #[test]
    fn presets_allow_exactly_their_hosts() {
        let expected: &[(&str, &[&str])] = &[
            ("offline", &[]),
            (
                "npm",
                &["registry.npmjs.org", "*.npmjs.org", "registry.yarnpkg.com"],
            ),
            (
                "bun",
                &[
                    "registry.npmjs.org",
                    "*.npmjs.org",
                    "bun.sh",
                    "github.com",
                    "objects.githubusercontent.com",
                    "release-assets.githubusercontent.com",
                ],
            ),
            ("pypi", &["pypi.org", "files.pythonhosted.org"]),
            (
                "cargo",
                &[
                    "crates.io",
                    "static.crates.io",
                    "index.crates.io",
                    "static.rust-lang.org",
                ],
            ),
            (
                "go",
                &[
                    "proxy.golang.org",
                    "sum.golang.org",
                    "storage.googleapis.com",
                ],
            ),
            (
                "github",
                &[
                    "github.com",
                    "api.github.com",
                    "codeload.github.com",
                    "objects.githubusercontent.com",
                    "raw.githubusercontent.com",
                    "release-assets.githubusercontent.com",
                ],
            ),
            (
                "claude",
                &[
                    "api.anthropic.com",
                    "claude.ai",
                    "platform.claude.com",
                    "mcp-proxy.anthropic.com",
                ],
            ),
            ("codex", &["api.openai.com", "chatgpt.com"]),
            (
                "opencode",
                &["api.opencode.ai", "opencode.ai", "models.dev"],
            ),
        ];
        assert_eq!(BUILTIN_PRESETS.len(), expected.len());
        for (name, hosts) in expected {
            let policy = EgressPolicy::from_preset(name).unwrap();
            assert_eq!(policy, allowing(hosts), "{name}");
        }
        assert!(EgressPolicy::from_preset("nope").is_none());

        let npm = EgressPolicy::from_preset("npm").unwrap();
        assert!(npm.evaluate("registry.npmjs.org", 443, false).is_allowed());
        assert!(npm.evaluate("cdn.npmjs.org", 443, false).is_allowed());
        assert!(!npm.evaluate("npmjs.org", 443, false).is_allowed());
        assert!(!npm.evaluate("registry.npmjs.org", 80, true).is_allowed());
    }

    #[test]
    fn default_policy_denies_everything() {
        let policy = EgressPolicy::default();
        assert!(!policy.evaluate("example.com", 443, false).is_allowed());
        assert!(!policy.evaluate("1.1.1.1", 443, false).is_allowed());
    }

    #[test]
    fn deny_always_wins() {
        let mut policy = allowing(&["*.example.com", "bad.example.com", "x.example.com:8443"]);
        policy.deny_hosts = rules(&["bad.example.com", "x.example.com", "y.example.com:443"]);

        assert!(policy.evaluate("ok.example.com", 443, false).is_allowed());
        assert!(!policy.evaluate("BAD.example.com.", 443, false).is_allowed());
        // A deny rule without a port covers all of them.
        assert!(!policy.evaluate("x.example.com", 8443, false).is_allowed());
        assert!(!policy.evaluate("y.example.com", 443, false).is_allowed());

        policy.deny_hosts = rules(&["*"]);
        assert!(!policy.evaluate("ok.example.com", 443, false).is_allowed());
    }

    #[test]
    fn ports_default_to_443() {
        let policy = allowing(&["example.com", "alt.example.com:8443"]);
        assert!(policy.evaluate("example.com", 443, false).is_allowed());
        assert!(!policy.evaluate("example.com", 8443, false).is_allowed());
        assert!(!policy.evaluate("example.com", 0, false).is_allowed());
        assert!(policy.evaluate("alt.example.com", 8443, false).is_allowed());
        assert!(!policy.evaluate("alt.example.com", 443, false).is_allowed());
    }

    #[test]
    fn plain_http_needs_the_flag_or_an_explicit_port() {
        let mut policy = allowing(&["example.com", "legacy.example.com:80"]);
        assert!(!policy.evaluate("example.com", 80, true).is_allowed());
        assert!(policy.evaluate("legacy.example.com", 80, true).is_allowed());

        policy.allow_plain_http = true;
        assert!(policy.evaluate("example.com", 80, true).is_allowed());
        assert!(!policy.evaluate("example.com", 8080, true).is_allowed());
        // The flag is about plain HTTP, not about tunnels to port 80.
        assert!(!policy.evaluate("example.com", 80, false).is_allowed());

        policy.forbid_plain_http = true;
        assert!(!policy.evaluate("legacy.example.com", 80, true).is_allowed());
        assert!(policy.evaluate("example.com", 443, false).is_allowed());
    }

    #[test]
    fn forbidding_plain_http_covers_tunnels_to_port_80() {
        let mut policy = allowing(&["allowed.example", "allowed.example:80"]);
        assert!(policy.evaluate("allowed.example", 80, false).is_allowed());

        policy.forbid_plain_http = true;
        for allow_plain_http in [false, true] {
            policy.allow_plain_http = allow_plain_http;
            for is_plain_http in [false, true] {
                assert_eq!(
                    policy.evaluate("allowed.example", 80, is_plain_http),
                    PolicyDecision::deny("plain HTTP is forbidden by policy")
                );
            }
            assert!(policy.evaluate("allowed.example", 443, false).is_allowed());
        }
    }

    #[test]
    fn raw_ips_need_the_flag_and_a_rule() {
        let mut policy = allowing(&["1.1.1.1", "[2606:4700:4700::1111]", "example.com"]);
        assert!(!policy.evaluate("1.1.1.1", 443, false).is_allowed());
        assert!(!policy
            .evaluate("[2606:4700:4700::1111]", 443, false)
            .is_allowed());

        policy.allow_raw_ips = true;
        assert!(policy.evaluate("1.1.1.1", 443, false).is_allowed());
        assert!(policy.evaluate("::ffff:1.1.1.1", 443, false).is_allowed());
        assert!(policy
            .evaluate("2606:4700:4700::1111", 443, false)
            .is_allowed());
        assert!(!policy.evaluate("8.8.8.8", 443, false).is_allowed());
    }

    #[test]
    fn malformed_hosts_are_denied() {
        let mut policy = allowing(&["*"]);
        policy.allow_raw_ips = true;
        assert!(policy.evaluate("example.com", 443, false).is_allowed());
        for host in [
            "",
            "a b",
            "u@example.com",
            "example.com/",
            "a\r\nb",
            "127.1",
        ] {
            assert!(!policy.evaluate(host, 443, false).is_allowed(), "{host:?}");
        }
    }

    #[test]
    fn policies_survive_serialization_and_reject_unknown_fields() {
        let mut policy = allowing(&["*.example.com", "a.com:8443"]);
        policy.deny_hosts = rules(&["*"]);
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<EgressPolicy>(&json).unwrap(), policy);

        assert!(serde_json::from_str::<EgressPolicy>(r#"{"deny_host":["a.com"]}"#).is_err());
        assert!(serde_json::from_str::<EgressPolicy>(r#"{"allow_hosts":["*"]}"#).is_err());
    }
}
