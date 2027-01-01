//! Variables for the sandboxed command from `--env-file`, and hiding secrets in
//! what fend prints.
//!
//! Errors never quote the content of a file, because it may be a secret.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const MAX_FILE_LEN: u64 = 1024 * 1024;

/// Variables with this prefix configure the guest agent, for example whether
/// a command has network access.
const RESERVED_PREFIX: &str = "FEND_";

#[derive(Debug)]
pub struct EnvFileError {
    path: PathBuf,
    line: Option<usize>,
    problem: String,
}

impl EnvFileError {
    fn new(path: &Path, problem: impl fmt::Display) -> Self {
        Self {
            path: path.to_path_buf(),
            line: None,
            problem: problem.to_string(),
        }
    }
}

impl fmt::Display for EnvFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "env file {}", self.path.display())?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
        }
        write!(f, ": {}", self.problem)
    }
}

impl std::error::Error for EnvFileError {}

/// Read several files. Variables in later ones replace those in earlier ones.
pub fn load(paths: &[PathBuf]) -> Result<BTreeMap<String, String>, EnvFileError> {
    let mut env = BTreeMap::new();
    for path in paths {
        env.extend(parse(&read(path)?, path)?);
    }
    Ok(env)
}

// ── Parsing ─────────────────────────────────────────────────────────

/// Parse `KEY=VALUE` lines. Blank lines and lines starting with `#` are skipped,
/// `export ` in front of a key is ignored, and a value may be quoted. Nothing
/// is expanded. Anything else is an error: running the command without a value
/// it needs would be worse.
fn parse(content: &str, path: &Path) -> Result<BTreeMap<String, String>, EnvFileError> {
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let mut env = BTreeMap::new();
    for (index, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = parse_assignment(line).map_err(|problem| EnvFileError {
            line: Some(index + 1),
            ..EnvFileError::new(path, format_args!("{problem} (content hidden)"))
        })?;
        env.insert(key, value);
    }
    Ok(env)
}

fn parse_assignment(line: &str) -> Result<(String, String), &'static str> {
    let assignment = line.strip_prefix("export ").unwrap_or(line);
    let (key, value) = assignment.split_once('=').ok_or("expected KEY=VALUE")?;
    let key = key.trim_start();
    if !is_valid_key(key) {
        return Err("invalid variable name");
    }
    if key.starts_with(RESERVED_PREFIX) {
        return Err("variables starting with FEND_ are reserved");
    }
    let value = unquote(value)?;
    if value.contains('\0') {
        return Err("value contains a NUL character");
    }
    Ok((key.to_string(), value.to_string()))
}

/// Whether `key` is a name as POSIX defines it: letters, digits and `_`, not
/// starting with a digit.
fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && !key.starts_with(|first: char| first.is_ascii_digit())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn unquote(value: &str) -> Result<&str, &'static str> {
    let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
        return Ok(value);
    };
    match value[1..].strip_suffix(quote) {
        Some(inner) => Ok(inner),
        None if value[1..].contains(quote) => Err("unexpected text after the closing quote"),
        None => Err("unterminated quote; values with several lines are not supported"),
    }
}

// ── Reading ─────────────────────────────────────────────────────────

/// Read a file without following symlinks. A project could contain one, also
/// as a directory, that leads to a secret elsewhere on the host.
///
/// Symlinks directly in `/`, such as `/tmp` on macOS or `/home` on some Linux
/// distributions, are part of the system and therefore followed.
fn read(path: &Path) -> Result<String, EnvFileError> {
    let file = open_without_symlinks(path).map_err(|error| {
        if has_symlink(path) {
            EnvFileError::new(
                path,
                "the path contains a symlink; pass the real path instead",
            )
        } else {
            EnvFileError::new(path, error)
        }
    })?;
    let is_file = file.metadata().map(|metadata| metadata.is_file());
    if !is_file.map_err(|error| EnvFileError::new(path, error))? {
        return Err(EnvFileError::new(path, "not a regular file"));
    }
    let mut content = Vec::new();
    file.take(MAX_FILE_LEN + 1)
        .read_to_end(&mut content)
        .map_err(|error| EnvFileError::new(path, error))?;
    if content.len() as u64 > MAX_FILE_LEN {
        return Err(EnvFileError::new(path, "file is too large"));
    }
    String::from_utf8(content).map_err(|_| EnvFileError::new(path, "not a UTF-8 text file"))
}

/// Open one component after the other, each relative to the one before. Unlike
/// checking the path first, this leaves no time to replace a directory.
fn open_without_symlinks(path: &Path) -> io::Result<File> {
    let mut dir = open_at(None, OsStr::new("."), libc::O_DIRECTORY)?;
    let mut in_root = false;
    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        let is_last = components.peek().is_none();
        let kind = if is_last { 0 } else { libc::O_DIRECTORY };
        let follow = if in_root { 0 } else { libc::O_NOFOLLOW };
        dir = match component {
            Component::Prefix(_) | Component::CurDir => continue,
            Component::RootDir => open_at(None, OsStr::new("/"), libc::O_DIRECTORY)?,
            // This is the real parent, as no symlink led here.
            Component::ParentDir => open_at(Some(&dir), OsStr::new(".."), libc::O_DIRECTORY)?,
            Component::Normal(name) => open_at(Some(&dir), name, kind | follow)?,
        };
        in_root = component == Component::RootDir;
    }
    Ok(File::from(dir))
}

fn open_at(dir: Option<&OwnedFd>, name: &OsStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    let name = CString::new(name.as_bytes())?;
    let dir = dir.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    // O_NONBLOCK keeps a FIFO from blocking the open.
    let flags = flags | libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let fd = unsafe { libc::openat(dir, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just opened and has no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Only to explain an error: systems differ in how they report symlinks.
fn has_symlink(path: &Path) -> bool {
    path.ancestors()
        .filter(|ancestor| ancestor.parent() != Some(Path::new("/")))
        .filter_map(|ancestor| ancestor.symlink_metadata().ok())
        .any(|metadata| metadata.is_symlink())
}

// ── Redaction ───────────────────────────────────────────────────────

const REDACTED: &str = "<redacted>";

const SENSITIVE_WORDS: &[&str] = &[
    "token",
    "password",
    "passwd",
    "passphrase",
    "secret",
    "apikey",
    "api-key",
    "api_key",
    "private-key",
    "private_key",
    "credential",
    "_auth",
    "authorization",
    "cookie",
];

fn is_sensitive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SENSITIVE_WORDS.iter().any(|word| name.contains(word))
}

/// Replace what looks like a credential in a command, so that it can be shown:
/// `--token=x`, `--token x`, `API_KEY=x`, `Authorization: x` and
/// `https://user:x@host`.
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut redacted = Vec::with_capacity(args.len());
    let mut is_value = false;
    for arg in args {
        if std::mem::take(&mut is_value) {
            redacted.push(REDACTED.to_string());
            continue;
        }
        if let Some((name, _)) = arg.split_once('=').filter(|(name, _)| is_sensitive(name)) {
            redacted.push(format!("{name}={REDACTED}"));
        } else if let Some((name, _)) = arg
            .split_once(": ")
            .filter(|(name, _)| !name.contains(' ') && is_sensitive(name))
        {
            redacted.push(format!("{name}: {REDACTED}"));
        } else {
            is_value = arg.starts_with('-') && !arg.contains('=') && is_sensitive(arg);
            redacted.push(redact_url(arg));
        }
    }
    redacted
}

/// Hide the user name and password of a URL. Either can be a token.
fn redact_url(text: &str) -> String {
    let Some(start) = text.find("://").map(|index| index + 3) else {
        return text.to_string();
    };
    let authority_len = text[start..]
        .find(['/', '?', '#'])
        .unwrap_or(text.len() - start);
    match text[start..start + authority_len].rfind('@') {
        Some(at) => format!("{}{REDACTED}{}", &text[..start], &text[start + at..]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;
    use std::os::unix::fs::symlink;

    fn parse_content(content: &str) -> Result<BTreeMap<String, String>, EnvFileError> {
        parse(content, Path::new(".env"))
    }

    #[test]
    fn parses_assignments() {
        let env = parse_content(
            "\u{FEFF}# comment\n\nA=1\r\n  export B = two words \n_C3=\"quoted # text\"\n\
             D='it is \"fine\"'\nE=\nF=a=b\nG=\"\"\nA=last\n",
        );
        // A space before `=` is not a valid name.
        assert!(env.is_err());

        let env = parse_content(
            "\u{FEFF}# comment\n\nA=1\r\n  export B=two words \n_C3=\"quoted # text\"\n\
             D='it is \"fine\"'\nE=\nF=a=b\nG=\"\"\nA=last\n",
        )
        .unwrap();
        let expected = [
            ("A", "last"),
            ("B", "two words"),
            ("D", "it is \"fine\""),
            ("E", ""),
            ("F", "a=b"),
            ("G", ""),
            ("_C3", "quoted # text"),
        ];
        let env: Vec<_> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(env, expected);
    }

    #[test]
    fn keys_are_validated_strictly() {
        for key in ["A", "_", "a1_B", "LD_PRELOAD"] {
            assert!(is_valid_key(key), "{key}");
        }
        for key in ["", "1A", "A-B", "A.B", "A B", " A", "Ä", "A\0", "A$"] {
            assert!(!is_valid_key(key), "{key:?}");
        }
    }

    #[test]
    fn malformed_lines_are_errors_that_hide_the_content() {
        for (line, problem) in [
            ("hunter2", "expected KEY=VALUE"),
            ("hunter2-x=1", "invalid variable name"),
            ("=hunter2", "invalid variable name"),
            ("A=\"hunter2", "unterminated quote"),
            ("A=\"", "unterminated quote"),
            ("A='hunter2' # x", "after the closing quote"),
            ("A=hunter2\0", "NUL"),
            ("FEND_NETWORK_MODE=hunter2", "reserved"),
        ] {
            let error = parse_content(&format!("OK=1\n{line}\n")).unwrap_err();
            let error = error.to_string();
            assert!(error.starts_with("env file .env:2: "), "{error}");
            assert!(error.contains(problem), "{error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn later_files_win() {
        let dir = TempDir::new();
        dir.write("a", "X=1\nY=1\n");
        dir.write("b", "Y=2\n");
        let env = load(&[dir.path().join("a"), dir.path().join("b")]).unwrap();
        assert_eq!(env["X"], "1");
        assert_eq!(env["Y"], "2");
        assert!(load(&[]).unwrap().is_empty());
    }

    #[test]
    fn symlinks_are_refused_wherever_they_are_in_the_path() {
        let outside = TempDir::new();
        outside.write("secret/env", "A=hunter2\n");
        let project = TempDir::new();
        project.write("real/env", "A=1\n");
        let path = |name: &str| project.path().join(name);
        symlink(outside.path().join("secret/env"), path("file")).unwrap();
        symlink(outside.path().join("secret"), path("dir")).unwrap();
        symlink("real", path("inside")).unwrap();
        symlink("missing", path("dangling")).unwrap();

        assert!(read(&path("real/env")).is_ok());
        assert!(read(&path("./real/../real/env")).is_ok());
        for name in [
            "file",
            "dir/env",
            "inside/env",
            "dangling",
            "dir/../secret/env",
        ] {
            let error = read(&path(name)).unwrap_err().to_string();
            assert!(error.contains("symlink"), "{name}: {error}");
        }
    }

    #[test]
    fn only_readable_text_files_are_accepted() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join("binary"), [0xff, 0xfe]).unwrap();
        dir.write("large", &"#".repeat(MAX_FILE_LEN as usize + 1));
        let fifo = CString::new(dir.path().join("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: the path is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        for (name, problem) in [
            ("missing", "No such file"),
            ("", "not a regular file"),
            ("fifo", "not a regular file"),
            ("binary", "not a UTF-8 text file"),
            ("large", "too large"),
        ] {
            let error = read(&dir.path().join(name)).unwrap_err().to_string();
            assert!(error.contains(problem), "{name}: {error}");
        }
    }

    #[test]
    fn credentials_in_arguments_are_redacted() {
        for (args, expected) in [
            (&["--token=x"][..], &["--token=<redacted>"][..]),
            (
                &["--auth-token", "x", "y"],
                &["--auth-token", REDACTED, "y"],
            ),
            (&["--password", "--x"], &["--password", REDACTED]),
            (
                &["--//registry.npmjs.org/:_authToken=x"],
                &["--//registry.npmjs.org/:_authToken=<redacted>"],
            ),
            (&["API_KEY=x=y"], &["API_KEY=<redacted>"]),
            (
                &["-H", "Authorization: Bearer x"],
                &["-H", "Authorization: <redacted>"],
            ),
            (
                &["git+https://user:x@host/a@b"],
                &["git+https://<redacted>@host/a@b"],
            ),
            (
                &["--registry=https://x@host"],
                &["--registry=https://<redacted>@host"],
            ),
        ] {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            assert_eq!(redact_args(&args), expected);
        }
    }

    #[test]
    fn other_arguments_stay_as_they_are() {
        let args = [
            "npm",
            "install",
            "@scope/pkg@1.0.0",
            "js-tokens",
            "--registry=https://registry.npmjs.org/a@b",
            "--loglevel",
            "silent",
            "",
        ];
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        assert_eq!(redact_args(&args), args);
    }
}
