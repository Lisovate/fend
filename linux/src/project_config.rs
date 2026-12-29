//! The subset of the project's `.fend.toml` used by the Linux host.
//!
//! Network policy is a security boundary, so anything about it that cannot be
//! understood is an error instead of a silent fallback to unrestricted access.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

const FILE_NAME: &str = ".fend.toml";

/// Network policy the guest agent applies to a sandboxed command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandNetworkMode {
    On,
    Off,
}

impl CommandNetworkMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "on" | "allow" | "allowed" | "enabled" | "true" => Some(Self::On),
            "off" | "deny" | "denied" | "disabled" | "false" | "none" => Some(Self::Off),
            _ => None,
        }
    }

    /// Canonical spelling understood by the guest agent.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectConfig {
    pub node: Option<String>,
    pub bun: Option<String>,
    pub network: Option<CommandNetworkMode>,
}

#[derive(Debug)]
pub enum ConfigError {
    Read(io::Error),
    InvalidNetwork { line: usize, message: String },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => write!(f, "cannot read {FILE_NAME}: {error}"),
            Self::InvalidNetwork { line, message } => {
                write!(f, "{FILE_NAME}:{line}: {message}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl ProjectConfig {
    /// Load `.fend.toml` from `workspace`. A missing file means defaults.
    pub fn load(workspace: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(workspace.join(FILE_NAME)) {
            Ok(content) => Self::parse(&content),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(ConfigError::Read(error)),
        }
    }

    fn parse(content: &str) -> Result<Self, ConfigError> {
        // Some editors save a byte order mark, which is not part of any key.
        let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
        let mut config = Self::default();
        let mut section = String::new();
        let mut open_brackets = 0i32;

        for (index, raw_line) in content.lines().enumerate() {
            let line = strip_comment(raw_line).trim();
            if open_brackets > 0 {
                open_brackets += bracket_balance(line);
                continue;
            }
            if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = normalize_key(header);
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            open_brackets = bracket_balance(value);

            let key = normalize_key(key);
            let path = if section.is_empty() {
                key
            } else {
                format!("{section}.{key}")
            };
            let value = unquote(value);
            match path.as_str() {
                "runtime.node" => config.node = non_empty(value),
                "runtime.bun" => config.bun = non_empty(value),
                "network.mode" => {
                    let invalid = |message| ConfigError::InvalidNetwork {
                        line: index + 1,
                        message,
                    };
                    if config.network.is_some() {
                        return Err(invalid("network.mode is set more than once".to_string()));
                    }
                    config.network = Some(CommandNetworkMode::parse(value).ok_or_else(|| {
                        invalid(format!("invalid network.mode {value:?}; use on or off"))
                    })?);
                }
                "network" => {
                    return Err(ConfigError::InvalidNetwork {
                        line: index + 1,
                        message: "set the network policy as `mode` in a [network] section"
                            .to_string(),
                    });
                }
                _ => {}
            }
        }

        Ok(config)
    }
}

fn non_empty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_string())
}

/// Canonical dotted form of a key or table name, e.g. ` network . "mode" `.
fn normalize_key(key: &str) -> String {
    key.split('.').map(unquote).collect::<Vec<_>>().join(".")
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner.trim();
        }
    }
    value
}

/// Yield the characters of `line` that are outside string literals. Backslash
/// escapes only exist in double-quoted strings.
fn unquoted_chars(line: &str) -> impl Iterator<Item = (usize, char)> + '_ {
    let mut quote = None;
    let mut escaped = false;
    line.char_indices().filter(move |(_, ch)| match quote {
        Some(open) => {
            if escaped {
                escaped = false;
            } else if *ch == '\\' && open == '"' {
                escaped = true;
            } else if *ch == open {
                quote = None;
            }
            false
        }
        None if matches!(ch, '"' | '\'') => {
            quote = Some(*ch);
            false
        }
        None => true,
    })
}

fn strip_comment(line: &str) -> &str {
    let end = unquoted_chars(line)
        .find(|(_, ch)| *ch == '#')
        .map_or(line.len(), |(index, _)| index);
    &line[..end]
}

fn bracket_balance(value: &str) -> i32 {
    unquoted_chars(value)
        .map(|(_, ch)| match ch {
            '[' => 1,
            ']' => -1,
            _ => 0,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(content: &str) -> Option<CommandNetworkMode> {
        ProjectConfig::parse(content).unwrap().network
    }

    #[test]
    fn parses_runtime_pins_and_network_mode() {
        let config = ProjectConfig::parse(
            "[runtime]\nnode = \"22\" # pinned\nbun = '1.2'\n\n[network]\nmode = \"off\"\n",
        )
        .unwrap();

        assert_eq!(
            config,
            ProjectConfig {
                node: Some("22".to_string()),
                bun: Some("1.2".to_string()),
                network: Some(CommandNetworkMode::Off),
            }
        );
    }

    #[test]
    fn network_off_is_honored_in_every_supported_spelling() {
        for content in [
            "[network] # policy\nmode = \"off\"",
            "[ network ]\n\"mode\" = 'OFF'",
            "network.mode = \"deny\"",
            "[network]\nallow = [\n  \"a\", # ]\n  \"b\"\n]\nmode = \"none\"",
        ] {
            assert_eq!(
                network(content),
                Some(CommandNetworkMode::Off),
                "{content:?}"
            );
        }
    }

    #[test]
    fn escaped_quotes_do_not_hide_later_settings() {
        for line in [
            r#"note = "a \"quoted\" [value""#,
            r#"note = "a \" [ # b""#,
            r#"note = "ends with a backslash \\" # [ ""#,
            r#"note = "\\\" [""#,
            r"note = 'literal backslash \' # [ '",
            r#"note = ["\"[", "b"]"#,
        ] {
            assert_eq!(
                network(&format!("{line}\n[network]\nmode = \"off\"\n")),
                Some(CommandNetworkMode::Off),
                "{line}"
            );
        }
    }

    #[test]
    fn leading_byte_order_mark_is_ignored() {
        for content in [
            "\u{FEFF}[network]\nmode = \"off\"\n",
            "\u{FEFF}network.mode = \"off\"\n",
        ] {
            assert_eq!(
                network(content),
                Some(CommandNetworkMode::Off),
                "{content:?}"
            );
        }
    }

    #[test]
    fn network_defaults_to_unset() {
        assert_eq!(network(""), None);
        assert_eq!(network("# mode = \"off\"\n[audit]\nmode = \"off\""), None);
        assert_eq!(
            network("[network]\nmode = \"on\""),
            Some(CommandNetworkMode::On)
        );
    }

    #[test]
    fn unusable_network_settings_fail_closed() {
        for content in [
            "[network]\nmode = \"offf\"",
            "[network]\nmode =",
            "[network]\nmode = \"off\"\nmode = \"on\"",
            "network = { mode = \"off\" }",
        ] {
            assert!(
                matches!(
                    ProjectConfig::parse(content),
                    Err(ConfigError::InvalidNetwork { .. })
                ),
                "{content:?}"
            );
        }
        let error = ProjectConfig::parse("[network]\nmode = \"maybe\"").unwrap_err();
        assert_eq!(
            error.to_string(),
            ".fend.toml:2: invalid network.mode \"maybe\"; use on or off"
        );
    }

    #[test]
    fn missing_file_is_default_but_unreadable_file_is_an_error() {
        let dir = std::path::PathBuf::from(format!("/tmp/fend-config-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(ProjectConfig::load(&dir).unwrap(), ProjectConfig::default());

        fs::create_dir(dir.join(FILE_NAME)).unwrap();
        assert!(matches!(
            ProjectConfig::load(&dir),
            Err(ConfigError::Read(_))
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}
