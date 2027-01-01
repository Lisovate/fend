//! The `[runtime]` table of a project's `.fend.toml`:
//!
//! ```toml
//! [runtime]
//! node = "22.12.0"
//! bun = "^1.1"
//! ```
//!
//! The rest of the file is read by `fend_core::policy`.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use fend_core::runtime::RuntimePins;

use toml::{TomlError, Value};

// The same source as in fend-core, where the module is private. That way a file
// can't mean something else here than it does for the policy.
#[allow(dead_code)]
#[path = "../../fend-core/src/toml.rs"]
mod toml;

const PROJECT_FILE_NAME: &str = ".fend.toml";
const MAX_FILE_LEN: u64 = 1024 * 1024;
const MAX_VERSION_LEN: usize = 64;

#[derive(Debug)]
pub struct ProjectError {
    path: PathBuf,
    line: Option<usize>,
    message: String,
}

impl fmt::Display for ProjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.path.display())?;
        if let Some(line) = self.line {
            write!(f, "{line}:")?;
        }
        write!(f, " {}", self.message)
    }
}

impl std::error::Error for ProjectError {}

/// The versions that the project pins. None if it has no `.fend.toml`.
pub fn load_runtime_pins(workspace: &Path) -> Result<RuntimePins, ProjectError> {
    let path = workspace.join(PROJECT_FILE_NAME);
    let content = match read_file(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(RuntimePins::default()),
        Err(error) => {
            return Err(ProjectError {
                path,
                line: None,
                message: format!("cannot read file: {error}"),
            });
        }
    };
    parse_runtime_pins(&content).map_err(|error| ProjectError {
        path,
        line: Some(error.line),
        message: error.message,
    })
}

fn read_file(path: &Path) -> io::Result<String> {
    // O_NONBLOCK keeps a FIFO planted in the project from blocking the open.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut content = String::new();
    file.take(MAX_FILE_LEN + 1).read_to_string(&mut content)?;
    if content.len() as u64 > MAX_FILE_LEN {
        return Err(io::Error::other("file is too large"));
    }
    Ok(content)
}

fn parse_runtime_pins(content: &str) -> Result<RuntimePins, TomlError> {
    let mut pins = RuntimePins::default();
    let Some(section) = toml::parse(content)?.entries.remove("runtime") else {
        return Ok(pins);
    };
    let Value::Table(table) = section.value else {
        return Err(TomlError {
            line: section.line,
            message: "\"runtime\" must be a [runtime] section".to_string(),
        });
    };
    for (key, entry) in table.entries {
        let error = |message| TomlError {
            line: entry.line,
            message,
        };
        let pin = match key.as_str() {
            "node" => &mut pins.node,
            "bun" => &mut pins.bun,
            _ => return Err(error(format!("unknown key runtime.{key}"))),
        };
        let Value::String(version) = entry.value else {
            return Err(error(format!(
                "runtime.{key} must be a string, not {}",
                entry.value.type_name()
            )));
        };
        if !is_version_requirement(&version) {
            return Err(error(format!(
                "invalid version {version:?} for runtime.{key}"
            )));
        }
        *pin = Some(version);
    }
    Ok(pins)
}

/// Versions end up in download URLs and directory names, so only characters
/// that a version requirement can contain are accepted.
fn is_version_requirement(version: &str) -> bool {
    let is_allowed = |byte: u8| byte.is_ascii_alphanumeric() || b".^~<>=|*+- ".contains(&byte);
    !version.trim().is_empty()
        && version.len() <= MAX_VERSION_LEN
        && version.bytes().all(is_allowed)
        && !version.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    fn pins(node: Option<&str>, bun: Option<&str>) -> RuntimePins {
        RuntimePins {
            node: node.map(str::to_string),
            bun: bun.map(str::to_string),
        }
    }

    #[test]
    fn reads_pins_next_to_other_sections() {
        let dir = TempDir::new();
        assert_eq!(load_runtime_pins(dir.path()).unwrap(), pins(None, None));
        dir.write(
            ".fend.toml",
            "[network]\nmode = \"proxy\"\n\n[runtime]\nnode = \"22.12.0\" # LTS\nbun = '^1.1'\n",
        );
        assert_eq!(
            load_runtime_pins(dir.path()).unwrap(),
            pins(Some("22.12.0"), Some("^1.1"))
        );
    }

    #[test]
    fn pins_are_optional() {
        for (content, expected) in [
            ("", pins(None, None)),
            ("[runtime]", pins(None, None)),
            ("[egress]\npresets = []", pins(None, None)),
            ("runtime.node = \">=20 <23\"", pins(Some(">=20 <23"), None)),
            ("runtime = { bun = \"1.x\" }", pins(None, Some("1.x"))),
        ] {
            assert_eq!(parse_runtime_pins(content), Ok(expected), "{content:?}");
        }
    }

    #[test]
    fn invalid_pins_are_errors_with_their_line() {
        for (content, line, message) in [
            ("[runtime]\nnode = 22", 2, "must be a string, not integer"),
            ("[runtime]\n\ndeno = \"2\"", 3, "unknown key runtime.deno"),
            ("[runtime]\nnode = \"\"", 2, "invalid version"),
            ("[runtime]\nnode = \"../../x\"", 2, "invalid version"),
            ("[runtime]\nnode = \"22/x\"", 2, "invalid version"),
            ("[runtime]\nbun = \"1..2\"", 2, "invalid version"),
            ("[runtime]\nbun = \"1\\n2\"", 2, "invalid version"),
            ("runtime = \"22\"", 1, "must be a [runtime] section"),
            ("[runtime]\nnode = 22.1.1", 2, "invalid value"),
            ("[runtime]\nnode = \"1\"\nnode = \"2\"", 3, "more than once"),
        ] {
            let error = parse_runtime_pins(content).unwrap_err();
            assert_eq!(error.line, line, "{content:?}");
            assert!(error.message.contains(message), "{}", error.message);
        }
        let long = format!("[runtime]\nnode = \"{}\"", "1".repeat(MAX_VERSION_LEN + 1));
        assert!(parse_runtime_pins(&long).is_err());
    }

    #[test]
    fn unreadable_files_are_errors() {
        let dir = TempDir::new();
        std::fs::create_dir(dir.path().join(".fend.toml")).unwrap();
        let error = load_runtime_pins(dir.path()).unwrap_err().to_string();
        assert!(error.contains(".fend.toml: cannot read file"), "{error}");

        let dir = TempDir::new();
        dir.write(".fend.toml", "[runtime]\nnode = 1");
        let error = load_runtime_pins(dir.path()).unwrap_err().to_string();
        assert!(error.contains(".fend.toml:2: runtime.node"), "{error}");
    }
}
