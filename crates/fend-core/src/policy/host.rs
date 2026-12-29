//! Host names and the rules that match them.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

pub const DEFAULT_TLS_PORT: u16 = 443;
pub const DEFAULT_HTTP_PORT: u16 = 80;

/// A validated host in canonical form: lowercase, without a trailing dot, and
/// with IP addresses recognized as such.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Name(String),
    Ip(IpAddr),
}

impl Host {
    /// Accepts a DNS name, an IPv4 address, or an IPv6 address with or without
    /// brackets. Never a port, credentials or a path.
    pub fn parse(text: &str) -> Result<Self, String> {
        if let Some(inner) = text.strip_prefix('[') {
            return inner
                .strip_suffix(']')
                .and_then(|address| address.parse::<Ipv6Addr>().ok())
                .map(Self::from_ipv6)
                .ok_or_else(|| "invalid bracketed IPv6 address".to_string());
        }
        if text.contains(':') {
            return text
                .parse::<Ipv6Addr>()
                .map(Self::from_ipv6)
                .map_err(|_| "invalid IPv6 address".to_string());
        }

        let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
        if name.is_empty() {
            return Err("host is empty".to_string());
        }
        if name.len() > 253 {
            return Err("host is too long".to_string());
        }
        if let Some(ch) = name
            .chars()
            .find(|ch| !(ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.')))
        {
            return Err(format!("host contains {ch:?}"));
        }
        if name
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
        {
            return Err("host has an empty or overlong label".to_string());
        }
        if let Ok(address) = name.parse::<Ipv4Addr>() {
            return Ok(Self::Ip(address.into()));
        }
        // Resolvers read `127.1`, `0x7f.1` and `2130706433` as IPv4 addresses.
        let last = name.rsplit('.').next().unwrap_or_default();
        let is_numeric = last.bytes().all(|byte| byte.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        if is_numeric {
            return Err("ambiguous numeric host".to_string());
        }
        Ok(Self::Name(name))
    }

    fn from_ipv6(address: Ipv6Addr) -> Self {
        // `::ffff:1.2.3.4` reaches the same host as `1.2.3.4`.
        Self::Ip(address.to_canonical())
    }

    /// Split `host[:port]`. IPv6 addresses must be bracketed.
    pub fn parse_authority(text: &str) -> Result<(Self, Option<u16>), String> {
        let (host, port) = match text.rfind(':') {
            Some(colon) if !text.ends_with(']') => {
                (&text[..colon], Some(parse_port(&text[colon + 1..])?))
            }
            _ => (text, None),
        };
        if host.contains(':') && !host.starts_with('[') {
            return Err("IPv6 addresses must be in brackets".to_string());
        }
        Ok((Self::parse(host)?, port))
    }
}

/// IPv6 addresses are bracketed, so a `:port` can always be appended.
impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ip(IpAddr::V4(address)) => write!(f, "{address}"),
            Self::Ip(IpAddr::V6(address)) => write!(f, "[{address}]"),
        }
    }
}

fn parse_port(text: &str) -> Result<u16, String> {
    // `u16::from_str` alone would accept a leading `+`.
    Some(text)
        .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|text| text.parse().ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| "invalid port".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    Exact(Host),
    /// `*.suffix`: strict subdomains only.
    Subdomains(String),
    Any,
}

impl Pattern {
    fn matches(&self, host: &Host) -> bool {
        match (self, host) {
            (Self::Any, _) => true,
            (Self::Exact(expected), host) => expected == host,
            (Self::Subdomains(suffix), Host::Name(name)) => is_subdomain(name, suffix),
            (Self::Subdomains(_), Host::Ip(_)) => false,
        }
    }

    fn intersect(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Any, pattern) | (pattern, Self::Any) => Some(pattern.clone()),
            (Self::Exact(host), pattern) | (pattern, Self::Exact(host)) => {
                pattern.matches(host).then(|| Self::Exact(host.clone()))
            }
            (Self::Subdomains(a), Self::Subdomains(b)) => {
                if a == b || is_subdomain(a, b) {
                    Some(self.clone())
                } else if is_subdomain(b, a) {
                    Some(other.clone())
                } else {
                    None
                }
            }
        }
    }
}

fn is_subdomain(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix)
        .and_then(|rest| rest.strip_suffix('.'))
        .is_some_and(|label| !label.is_empty())
}

/// One entry of an allow or deny list: `host`, `*.suffix`, either with an
/// optional `:port`.
///
/// Without a port an allow rule covers 443 only (and 80 for plain HTTP where
/// the policy permits that), while a deny rule covers every port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostRule {
    pattern: Pattern,
    port: Option<u16>,
}

impl HostRule {
    /// Parse a rule. The match-everything rule `*` is refused.
    pub fn parse(text: &str) -> Result<Self, String> {
        let rule = Self::parse_allowing_any(text)?;
        if rule.pattern == Pattern::Any {
            return Err("host rule \"*\" matches every host and is not allowed here".to_string());
        }
        Ok(rule)
    }

    /// Parse a rule where `*` is acceptable, such as in a deny list.
    pub fn parse_allowing_any(text: &str) -> Result<Self, String> {
        let invalid = |reason: String| format!("invalid host rule {text:?}: {reason}");
        if text == "*" {
            return Ok(Self {
                pattern: Pattern::Any,
                port: None,
            });
        }
        if text.starts_with("*:") {
            return Err(invalid("\"*\" cannot be combined with a port".to_string()));
        }
        if let Some(rest) = text.strip_prefix("*.") {
            let (host, port) = Host::parse_authority(rest).map_err(invalid)?;
            let Host::Name(suffix) = host else {
                return Err(invalid("an IP address has no subdomains".to_string()));
            };
            return Ok(Self {
                pattern: Pattern::Subdomains(suffix),
                port,
            });
        }
        let (host, port) = match text.parse::<Ipv6Addr>() {
            Ok(address) => (Host::from_ipv6(address), None),
            Err(_) => Host::parse_authority(text).map_err(invalid)?,
        };
        Ok(Self {
            pattern: Pattern::Exact(host),
            port,
        })
    }

    /// The port written in the rule, if any.
    pub fn explicit_port(&self) -> Option<u16> {
        self.port
    }

    pub fn matches_host(&self, host: &Host) -> bool {
        self.pattern.matches(host)
    }

    /// Whether this deny rule covers `host:port`.
    pub(super) fn denies(&self, host: &Host, port: u16) -> bool {
        self.matches_host(host) && self.port.is_none_or(|denied| denied == port)
    }

    /// The rule allowing what both `self` and `other` allow, or `None` if that
    /// is nothing. Never wider than either of them.
    pub(super) fn intersect(&self, other: &Self, allow_plain_http: bool) -> Option<Self> {
        let port = match (self.port, other.port) {
            (a, b) if a == b => a,
            // Both cover TLS on 443. An explicit port also permits plain HTTP
            // on it, a missing one permits port 80 if plain HTTP is allowed.
            (None, Some(DEFAULT_TLS_PORT)) | (Some(DEFAULT_TLS_PORT), None) => {
                allow_plain_http.then_some(DEFAULT_TLS_PORT)
            }
            _ => return None,
        };
        let pattern = self.pattern.intersect(&other.pattern)?;
        // "*" with a port is not a valid rule.
        (pattern != Pattern::Any || port.is_none()).then_some(Self { pattern, port })
    }
}

impl fmt::Display for HostRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pattern {
            Pattern::Exact(host) => write!(f, "{host}")?,
            Pattern::Subdomains(suffix) => write!(f, "*.{suffix}")?,
            Pattern::Any => f.write_str("*")?,
        }
        match self.port {
            Some(port) => write!(f, ":{port}"),
            None => Ok(()),
        }
    }
}

impl TryFrom<String> for HostRule {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        Self::parse(&text)
    }
}

impl From<HostRule> for String {
    fn from(rule: HostRule) -> Self {
        rule.to_string()
    }
}

impl std::str::FromStr for HostRule {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Self::parse(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(text: &str) -> HostRule {
        HostRule::parse(text).unwrap()
    }

    fn matches(rule_text: &str, host: &str) -> bool {
        rule(rule_text).matches_host(&Host::parse(host).unwrap())
    }

    #[test]
    fn exact_rules_match_only_that_host() {
        assert!(matches("api.anthropic.com", "api.anthropic.com"));
        assert!(matches("API.Anthropic.com.", "api.anthropic.COM."));
        assert!(!matches("api.anthropic.com", "x.api.anthropic.com"));
        assert!(!matches("api.anthropic.com", "anthropic.com"));
        assert!(!matches("api.anthropic.com", "api.anthropic.com.evil.com"));
    }

    #[test]
    fn wildcards_match_strict_subdomains_only() {
        assert!(matches("*.npmjs.org", "foo.npmjs.org"));
        assert!(matches("*.npmjs.org", "a.b.npmjs.org"));
        assert!(matches("*.NPMJS.org.", "Foo.npmjs.org."));
        assert!(!matches("*.npmjs.org", "npmjs.org"));
        assert!(!matches("*.npmjs.org", "evilnpmjs.org"));
        assert!(!matches("*.npmjs.org", "foo.npmjs.org.evil.com"));
    }

    #[test]
    fn rules_round_trip_in_canonical_form() {
        for (text, canonical) in [
            ("Example.COM.", "example.com"),
            ("example.com:8443", "example.com:8443"),
            ("example.com.:8443", "example.com:8443"),
            ("*.Example.com:80", "*.example.com:80"),
            ("1.1.1.1", "1.1.1.1"),
            ("[2606:4700::0001]:443", "[2606:4700::1]:443"),
            ("2606:4700::1", "[2606:4700::1]"),
            ("[::ffff:10.0.0.1]", "10.0.0.1"),
        ] {
            assert_eq!(rule(text).to_string(), canonical);
            assert_eq!(rule(canonical), rule(text));
        }
    }

    #[test]
    fn malformed_rules_are_rejected() {
        for text in [
            "",
            ".",
            "*",
            "*:443",
            "*.",
            "**.example.com",
            "*example.com",
            "foo.*.com",
            "*.*.com",
            "*.1.1.1.1",
            "*.[::1]",
            "example.com..",
            ".example.com",
            "a..b",
            " example.com",
            "example.com ",
            "exa mple.com",
            "example.com\n",
            "exam\0ple.com",
            "user@example.com",
            "https://example.com",
            "example.com/path",
            "example.com?q",
            "example.com#f",
            "example.com\\x",
            "ex%61mple.com",
            "exämple.com",
            "example.com:",
            "example.com:0",
            "example.com:+80",
            "example.com:65536",
            "example.com:80:80",
            "example.com:*",
            "[example.com]",
            "[::1",
            "::1]",
            "[fe80::1%eth0]",
        ] {
            assert!(HostRule::parse(text).is_err(), "{text:?}");
        }
        assert!(HostRule::parse(&"a".repeat(64)).is_err());
        assert!(HostRule::parse(&"a.".repeat(200)).is_err());
        assert!(HostRule::parse_allowing_any("*").is_ok());
        assert!(HostRule::parse_allowing_any("*:443").is_err());
    }

    #[test]
    fn numeric_hosts_cannot_masquerade_as_names() {
        assert_eq!(
            Host::parse("127.0.0.1.").unwrap(),
            Host::Ip(Ipv4Addr::LOCALHOST.into())
        );
        for text in [
            "127.1",
            "2130706433",
            "0x7f.1",
            "0x7f000001",
            "0177.0.0.1",
            "1.0x",
        ] {
            assert!(Host::parse(text).is_err(), "{text}");
        }
        assert!(matches!(Host::parse("1.example"), Ok(Host::Name(_))));
    }

    #[test]
    fn intersection_is_never_wider_than_either_rule() {
        for (a, b, expected) in [
            ("a.com", "a.com", Some("a.com")),
            ("a.com", "b.com", None),
            ("x.a.com", "*.a.com", Some("x.a.com")),
            ("a.com", "*.a.com", None),
            ("*.a.com", "*.a.com", Some("*.a.com")),
            ("*.b.a.com", "*.a.com", Some("*.b.a.com")),
            ("*.a.com", "*.xa.com", None),
            ("a.com:8443", "a.com", None),
            ("a.com:8443", "a.com:8443", Some("a.com:8443")),
            ("a.com:443", "a.com", Some("a.com")),
        ] {
            let expected = expected.map(rule);
            assert_eq!(rule(a).intersect(&rule(b), false), expected, "{a} {b}");
            assert_eq!(rule(b).intersect(&rule(a), false), expected, "{b} {a}");
        }
        assert_eq!(
            rule("a.com:443").intersect(&rule("a.com"), true),
            Some(rule("a.com:443"))
        );
        let any = HostRule::parse_allowing_any("*").unwrap();
        assert_eq!(
            any.intersect(&rule("*.a.com"), false),
            Some(rule("*.a.com"))
        );
    }
}
