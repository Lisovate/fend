//! Reads the set of `name@version` pairs that a lockfile installs.
//!
//! The parsers accept what the package managers write and reject the rest.
//! Advisories only cover packages from the npm registry, so anything that is
//! installed from elsewhere is an error too. Directories of the project itself,
//! such as workspaces, are skipped.
//!
//! Lockfiles of pnpm, bun and later yarn versions don't always record the
//! registry. Where they don't, the package manager's configuration decides,
//! which isn't looked at here. npm's have to record it.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{Map, Value};

const MAX_LOCKFILE_BYTES: u64 = 64 * 1024 * 1024;

const REGISTRIES: [&str; 4] = [
    "https://registry.npmjs.org",
    "http://registry.npmjs.org",
    "https://registry.yarnpkg.com",
    "http://registry.yarnpkg.com",
];

/// A package from the npm registry, at an exact version.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
}

impl LockedPackage {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: version.into(),
        }
    }
}

impl fmt::Display for LockedPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.name, self.version)
    }
}

/// Reasons the set of packages can't be determined. Never treated as an empty
/// set, which would look like a clean audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockfileError {
    /// The directory has no lockfile.
    NotFound,
    /// `node_modules` exists without npm's record of what is in it.
    InstallNotRecorded,
    /// The lockfile is malformed, incomplete or of an unknown format.
    Unreadable(String),
    /// A package is installed from somewhere other than the npm registry.
    NotFromRegistry(String),
}

impl fmt::Display for LockfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("no lockfile found"),
            Self::InstallNotRecorded => f.write_str(
                "npm left no record of the installed packages in node_modules (requires npm 7 or later)",
            ),
            Self::Unreadable(message) => f.write_str(message),
            Self::NotFromRegistry(package) => write!(
                f,
                "the lockfile doesn't install {package:?} from the npm registry, so it can't be audited"
            ),
        }
    }
}

impl std::error::Error for LockfileError {}

type Result<T, E = LockfileError> = std::result::Result<T, E>;

/// Lockfile contents are untrusted, so `problem` has to quote them with `{:?}`,
/// which escapes terminal control sequences.
fn unreadable(file: &str, problem: impl fmt::Display) -> LockfileError {
    LockfileError::Unreadable(format!("{file} {problem}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockfileKind {
    /// `package-lock.json` and `npm-shrinkwrap.json`
    Npm,
    /// `yarn.lock` of any yarn version
    Yarn,
    /// `pnpm-lock.yaml`
    Pnpm,
    /// `bun.lock`, but not the binary `bun.lockb`
    Bun,
}

impl LockfileKind {
    pub fn from_file_name(name: &str) -> Option<Self> {
        match name {
            "package-lock.json" | "npm-shrinkwrap.json" | ".package-lock.json" => Some(Self::Npm),
            "yarn.lock" => Some(Self::Yarn),
            "pnpm-lock.yaml" => Some(Self::Pnpm),
            "bun.lock" => Some(Self::Bun),
            _ => None,
        }
    }

    fn file_name(self) -> &'static str {
        match self {
            Self::Npm => "package-lock.json",
            Self::Yarn => "yarn.lock",
            Self::Pnpm => "pnpm-lock.yaml",
            Self::Bun => "bun.lock",
        }
    }
}

// MARK: Loading

/// Packages pinned by the lockfile at `path`, whose name determines the format.
/// Sorted and without duplicates.
pub fn parse_lockfile(path: &Path) -> Result<Vec<LockedPackage>> {
    Ok(parse_file(path)?.into_iter().collect())
}

/// Like [`parse_lockfile`], for contents that are already in memory.
pub fn parse_lockfile_contents(kind: LockfileKind, contents: &str) -> Result<Vec<LockedPackage>> {
    Ok(parse(kind, kind.file_name(), contents)?
        .into_iter()
        .collect())
}

/// Packages pinned by the lockfiles in `dir`.
///
/// If several package managers left a lockfile, any of them could be the one in
/// use, so the result covers all of them.
pub fn load_pinned_packages(dir: &Path) -> Result<Vec<LockedPackage>> {
    // Each package manager uses the first of its files that exists.
    let candidates: [&[&str]; 4] = [
        NPM_LOCKFILES,
        &["yarn.lock"],
        &["pnpm-lock.yaml"],
        &["bun.lock", "bun.lockb"],
    ];
    let mut packages = BTreeSet::new();
    let mut found = false;
    for names in candidates {
        if let Some(path) = first_existing(dir, names)? {
            packages.append(&mut parse_file(&path)?);
            found = true;
        }
    }
    if !found {
        return Err(LockfileError::NotFound);
    }
    Ok(packages.into_iter().collect())
}

/// Packages that a finished `npm install` put on disk, plus those pinned by
/// npm's lockfile.
///
/// The lockfile alone isn't enough: `package-lock=false` in the project's
/// `.npmrc` makes npm ignore it, so it could list harmless packages while others
/// are installed. npm records the real tree in `node_modules`.
pub fn load_installed_packages(dir: &Path) -> Result<Vec<LockedPackage>> {
    let pinned = first_existing(dir, NPM_LOCKFILES)?;
    let mut packages = BTreeSet::new();
    if first_existing(dir, &["node_modules"])?.is_some() {
        let record = first_existing(&dir.join("node_modules"), &[".package-lock.json"])?
            .ok_or(LockfileError::InstallNotRecorded)?;
        packages = parse_file(&record)?;
    } else if pinned.is_none() {
        return Err(LockfileError::NotFound);
    }
    if let Some(path) = pinned {
        packages.append(&mut parse_file(&path)?);
    }
    Ok(packages.into_iter().collect())
}

/// npm prefers the shrinkwrap file when both exist.
const NPM_LOCKFILES: &[&str] = &["npm-shrinkwrap.json", "package-lock.json"];

fn first_existing(dir: &Path, names: &[&str]) -> Result<Option<PathBuf>> {
    for name in names {
        let path = dir.join(name);
        // Doesn't follow symlinks, so a broken one isn't mistaken for no file.
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(Some(path)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(unreadable(name, format_args!("can't be read: {error}"))),
        }
    }
    Ok(None)
}

fn parse_file(path: &Path) -> Result<BTreeSet<LockedPackage>> {
    let file = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    if file == "bun.lockb" {
        return Err(unreadable(
            &file,
            "is binary; run `bun install --save-text-lockfile` to create a bun.lock",
        ));
    }
    let kind = LockfileKind::from_file_name(&file)
        .ok_or_else(|| unreadable(&format!("{file:?}"), "is not a supported lockfile"))?;
    let contents = read_bounded(path)
        .map_err(|error| unreadable(&file, format_args!("can't be read: {error}")))?;
    parse(kind, &file, &contents)
}

fn read_bounded(path: &Path) -> io::Result<String> {
    // Opening a FIFO would block.
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut contents = String::new();
    File::open(path)?
        .take(MAX_LOCKFILE_BYTES + 1)
        .read_to_string(&mut contents)?;
    if contents.len() as u64 > MAX_LOCKFILE_BYTES {
        return Err(io::Error::other("file is too large"));
    }
    Ok(contents)
}

fn parse(kind: LockfileKind, file: &str, contents: &str) -> Result<BTreeSet<LockedPackage>> {
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    match kind {
        LockfileKind::Npm => npm::parse(file, contents),
        LockfileKind::Yarn => yarn::parse(file, contents),
        LockfileKind::Pnpm => pnpm::parse(file, contents),
        LockfileKind::Bun => bun::parse(file, contents),
    }
}

// MARK: Identifying packages

/// The package, provided that it is the registry's `name@version`. Otherwise the
/// advisories for them say nothing about the code that gets installed.
///
/// `resolved` is the URL it is downloaded from, if the lockfile has one.
fn registry_package(
    file: &str,
    name: &str,
    version: &str,
    resolved: Option<&str>,
) -> Result<LockedPackage> {
    // OSV has no advisories for names and versions that don't exist, which
    // would look like a clean package.
    if !is_package_name(name) {
        return Err(unreadable(
            file,
            format_args!("has an invalid package name {name:?}"),
        ));
    }
    if version.contains([':', '/']) {
        return Err(LockfileError::NotFromRegistry(format!("{name}@{version}")));
    }
    if !is_exact_version(version) {
        return Err(unreadable(
            file,
            format_args!("has no valid version for {name:?}"),
        ));
    }
    if let Some(resolved) = resolved {
        if !is_registry_tarball(name, version, resolved) {
            return Err(LockfileError::NotFromRegistry(format!("{name}@{version}")));
        }
    }
    Ok(LockedPackage::new(name, version))
}

/// Compares the URL as a whole rather than parsing it, because the package
/// manager could parse an unusual one differently. Scopes may be written as
/// `@scope%2fname`, and the fragment may hold a checksum.
fn is_registry_tarball(name: &str, version: &str, resolved: &str) -> bool {
    let unscoped = name.rsplit('/').next().unwrap_or(name);
    let tarball = format!("/{name}/-/{unscoped}-{version}.tgz");
    let url = resolved.split('#').next().unwrap_or_default();
    let url = url.replace("%2f", "/").replace("%2F", "/");
    REGISTRIES
        .iter()
        .any(|registry| url.strip_prefix(registry) == Some(tarball.as_str()))
}

/// Whether `name` is `name` or `@scope/name`, as the registry allows them.
/// Includes names that only old packages may have.
pub(crate) fn is_package_name(name: &str) -> bool {
    let is_part = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~!*'()".contains(&b))
    };
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, name)| is_part(scope) && is_part(name)),
        None => is_part(name) && !name.starts_with('_'),
    }
}

/// Whether `version` is a full semantic version, not a range or a tag.
fn is_exact_version(version: &str) -> bool {
    let identifiers = |s: &str| {
        s.split('.').all(|identifier| {
            !identifier.is_empty()
                && identifier
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    };
    let (version, build) = match version.split_once('+') {
        Some((version, build)) => (version, Some(build)),
        None => (version, None),
    };
    let (core, prerelease) = match version.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (version, None),
    };
    core.split('.').count() == 3
        && core
            .split('.')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        && prerelease.is_none_or(identifiers)
        && build.is_none_or(identifiers)
}

/// Split `name@reference` at the first `@` that isn't the one of a scope.
pub(crate) fn split_descriptor(descriptor: &str) -> Option<(&str, &str)> {
    let first = descriptor.chars().next()?.len_utf8();
    let at = first + descriptor[first..].find('@')?;
    Some((&descriptor[..at], &descriptor[at + 1..]))
}

/// Whether `reference` is a directory, given as `file:<path>`. Tarballs aren't
/// part of the project's code, even if they are stored in it.
fn is_local_directory(reference: &str) -> bool {
    let reference = reference.to_lowercase();
    let is_tarball = |path: &str| {
        [".tgz", ".tar.gz", ".tar"]
            .iter()
            .any(|extension| path.ends_with(extension))
    };
    // yarn appends a fragment and parameters.
    let path = reference.split('#').next().unwrap_or_default();
    let path = path.split("::").next().unwrap_or_default();
    reference.starts_with("file:") && !is_tarball(&reference) && !is_tarball(path)
}

// MARK: JSON helpers

fn json_object<'a>(file: &str, key: &str, value: &'a Value) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| unreadable(file, format_args!("has an invalid entry for {key:?}")))
}

/// The string at `field`. Only an absent one is `None`; other types are errors.
fn json_string<'a>(
    file: &str,
    key: &str,
    entry: &'a Map<String, Value>,
    field: &str,
) -> Result<Option<&'a str>> {
    match entry.get(field) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(unreadable(
            file,
            format_args!("has an invalid {field} for {key:?}"),
        )),
    }
}

// MARK: npm

mod npm {
    use super::*;

    pub(super) fn parse(file: &str, contents: &str) -> Result<BTreeSet<LockedPackage>> {
        let root: Map<String, Value> = serde_json::from_str(contents)
            .map_err(|_| unreadable(file, "is not a readable JSON object"))?;
        let mut packages = BTreeSet::new();
        match root.get("lockfileVersion").map(Value::as_u64) {
            // The first npm versions with lockfiles didn't write a version.
            None => {
                let dependencies = root
                    .get("dependencies")
                    .ok_or_else(|| unreadable(file, "has no package list"))?;
                collect_v1(file, dependencies, &mut packages)?;
            }
            Some(Some(1)) => {
                if root.contains_key("packages") {
                    return Err(unreadable(file, "has a package list of another version"));
                }
                if let Some(dependencies) = root.get("dependencies") {
                    collect_v1(file, dependencies, &mut packages)?;
                }
            }
            // v2 also has v1-style "dependencies" for backwards compatibility,
            // but "packages" is authoritative.
            Some(Some(2 | 3)) => {
                let entries = root
                    .get("packages")
                    .and_then(Value::as_object)
                    .ok_or_else(|| unreadable(file, "has no package list"))?;
                collect(file, entries, &mut packages)?;
            }
            Some(_) => return Err(unreadable(file, "has an unsupported lockfileVersion")),
        }
        Ok(packages)
    }

    /// v2 and v3 are keyed by path.
    fn collect(
        file: &str,
        entries: &Map<String, Value>,
        out: &mut BTreeSet<LockedPackage>,
    ) -> Result<()> {
        for (path, value) in entries {
            // Other paths are the project itself and its workspaces, which don't
            // come from the registry.
            let Some((_, path_name)) = path.rsplit_once("node_modules/") else {
                continue;
            };
            let entry = json_object(file, path, value)?;
            // A symlink to a directory of the project, such as a workspace.
            if entry.get("link") == Some(&Value::Bool(true)) {
                continue;
            }
            let version = json_string(file, path, entry, "version")?
                .ok_or_else(|| unreadable(file, format_args!("has no version for {path:?}")))?;
            // An explicit name means the package is installed under an alias.
            let name = json_string(file, path, entry, "name")?.unwrap_or(path_name);
            out.insert(package(file, path, name, version, entry, "inBundle")?);
        }
        Ok(())
    }

    /// The package of the entry for `key`. Without a `resolved` URL, the
    /// project's `.npmrc` would decide where npm gets it from. Only a package
    /// that is part of another one's tarball, which `bundle_flag` marks, has no
    /// URL of its own.
    fn package(
        file: &str,
        key: &str,
        name: &str,
        version: &str,
        entry: &Map<String, Value>,
        bundle_flag: &str,
    ) -> Result<LockedPackage> {
        let resolved = json_string(file, key, entry, "resolved")?;
        let package = registry_package(file, name, version, resolved)?;
        if resolved.is_none() && entry.get(bundle_flag) != Some(&Value::Bool(true)) {
            return Err(unreadable(
                file,
                format_args!("doesn't say where {key:?} comes from"),
            ));
        }
        Ok(package)
    }

    /// v1 is keyed by name, and nested like `node_modules`.
    fn collect_v1(
        file: &str,
        dependencies: &Value,
        out: &mut BTreeSet<LockedPackage>,
    ) -> Result<()> {
        for (key, value) in json_object(file, "dependencies", dependencies)? {
            let entry = json_object(file, key, value)?;
            let version = json_string(file, key, entry, "version")?
                .ok_or_else(|| unreadable(file, format_args!("has no version for {key:?}")))?;
            // v1 doesn't mark links. npm links `file:` directories.
            if !is_local_directory(version) {
                // The version of an alias is `npm:<name>@<version>`.
                let (name, version) = version
                    .strip_prefix("npm:")
                    .and_then(split_descriptor)
                    .unwrap_or((key, version));
                out.insert(package(file, key, name, version, entry, "bundled")?);
            }
            if let Some(nested) = entry.get("dependencies") {
                collect_v1(file, nested, out)?;
            }
        }
        Ok(())
    }
}

// MARK: Line-based formats

/// A line with content, split into its indentation and the rest.
#[derive(Clone, Copy)]
struct Line<'a> {
    indent: usize,
    text: &'a str,
}

/// All lines except for blank ones and comments.
fn content_lines<'a>(file: &str, contents: &'a str) -> Result<Vec<Line<'a>>> {
    let mut lines = Vec::new();
    for line in contents.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        // Package managers would see a line break here.
        if line.contains('\r') {
            return Err(unreadable(file, "has an invalid line break"));
        }
        let line = line.trim_end_matches(' ');
        let text = line.trim_start_matches(' ');
        if text.starts_with('\t') {
            return Err(unreadable(file, "is indented with tabs"));
        }
        if !text.is_empty() && !text.starts_with('#') {
            lines.push(Line {
                indent: line.len() - text.len(),
                text,
            });
        }
    }
    Ok(lines)
}

fn invalid_line(file: &str, line: Line) -> LockfileError {
    let start: String = line.text.chars().take(80).collect();
    unreadable(file, format_args!("has an unexpected line {start:?}"))
}

/// Read the quoted string that `text` starts with. Returns it with the rest.
fn quoted(text: &str) -> Option<(String, &str)> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let bytes = text.as_bytes();
    let mut end = 1;
    loop {
        match *bytes.get(end)? {
            b'\\' if quote == '"' => end += 2,
            // YAML escapes a single quote by doubling it.
            b'\'' if quote == '\'' && bytes.get(end + 1) == Some(&b'\'') => end += 2,
            byte if byte == quote as u8 => break,
            _ => end += 1,
        }
    }
    let rest = &text[end + 1..];
    if quote == '"' {
        // YAML's additional escapes aren't valid JSON, so they are rejected.
        Some((serde_json::from_str(&text[..=end]).ok()?, rest))
    } else {
        Some((text[1..end].replace("''", "'"), rest))
    }
}

/// The subset of YAML that pnpm and yarn write.
mod yaml {
    use super::*;

    pub(super) struct Entry<'a> {
        pub key: String,
        properties: Vec<Property<'a>>,
    }

    pub(super) struct Property<'a> {
        key: String,
        /// The rest of the key's line.
        pub value: &'a str,
        /// Lines that are indented deeper than the key.
        pub nested: Vec<Line<'a>>,
    }

    impl<'a> Entry<'a> {
        pub fn property(&self, key: &str) -> Option<&Property<'a>> {
            self.properties.iter().find(|property| property.key == key)
        }

        pub fn scalar(&self, file: &str, key: &str) -> Result<Option<String>> {
            let Some(property) = self.property(key) else {
                return Ok(None);
            };
            scalar(property.value)
                .filter(|_| property.nested.is_empty())
                .map(Some)
                .ok_or_else(|| {
                    unreadable(
                        file,
                        format_args!("has an invalid {key} for {:?}", self.key),
                    )
                })
        }
    }

    /// Read a map of maps, whose keys are indented by `indent`.
    pub(super) fn entries<'a>(
        file: &str,
        lines: &[Line<'a>],
        indent: usize,
    ) -> Result<Vec<Entry<'a>>> {
        let mut entries: Vec<Entry> = Vec::new();
        let mut lines = lines.iter().copied();
        while let Some(line) = lines.next() {
            let invalid = || invalid_line(file, line);
            if line.indent == indent {
                let key = if let Some(long_key) = line.text.strip_prefix("? ") {
                    // The colon of a long key is on its own line.
                    lines
                        .next()
                        .filter(|next| next.indent == indent && next.text == ":")
                        .ok_or_else(invalid)?;
                    scalar(long_key).ok_or_else(invalid)?
                } else {
                    let (key, value) = key(line.text).ok_or_else(invalid)?;
                    if !value.is_empty() {
                        return Err(invalid());
                    }
                    key
                };
                entries.push(Entry {
                    key,
                    properties: Vec::new(),
                });
                continue;
            }
            let entry = entries.last_mut().ok_or_else(invalid)?;
            if line.indent == indent + 2 {
                let (key, value) = key(line.text).ok_or_else(invalid)?;
                if entry.property(&key).is_some() {
                    return Err(invalid());
                }
                entry.properties.push(Property {
                    key,
                    value,
                    nested: Vec::new(),
                });
            } else if line.indent > indent + 2 {
                let property = entry.properties.last_mut().ok_or_else(invalid)?;
                property.nested.push(line);
            } else {
                return Err(invalid());
            }
        }
        Ok(entries)
    }

    /// Characters that give a plain scalar another meaning at its start.
    const INDICATORS: &str = "?-:,[]{}#&*!|>'\"%@`";

    /// Split `key: value`. The value is empty if it isn't on the same line.
    pub(super) fn key(text: &str) -> Option<(String, &str)> {
        let (key, rest) = if text.starts_with(['"', '\'']) {
            let (key, rest) = quoted(text)?;
            (key, rest.strip_prefix(':')?)
        } else if let Some((key, _)) = text.split_once(": ") {
            (key.to_owned(), &text[key.len() + 1..])
        } else {
            (text.strip_suffix(':')?.to_owned(), "")
        };
        if !text.starts_with(['"', '\'']) && !is_plain(&key) {
            return None;
        }
        let value = rest.trim_start_matches(' ');
        (rest.is_empty() || value.len() < rest.len()).then_some((key, value))
    }

    /// A string that ends on the line it starts on.
    pub(super) fn scalar(text: &str) -> Option<String> {
        if text.starts_with(['"', '\'']) {
            let (value, rest) = quoted(text)?;
            return rest.is_empty().then_some(value);
        }
        (is_plain(text) && !text.contains(": ") && !text.ends_with(':')).then(|| text.to_owned())
    }

    fn is_plain(text: &str) -> bool {
        !text.is_empty() && !text.starts_with(|c| INDICATORS.contains(c)) && !text.contains(" #")
    }

    /// Read `{key: value, …}` with only strings in it.
    pub(super) fn flow_map(text: &str) -> Option<Vec<(String, String)>> {
        let mut map = Vec::new();
        let mut rest = text.strip_prefix('{')?.strip_suffix('}')?.trim();
        while !rest.is_empty() {
            let (key, after) = key(rest)?;
            let (value, after) = if after.starts_with(['"', '\'']) {
                quoted(after)?
            } else {
                let (value, after) = after.split_at(after.find(',').unwrap_or(after.len()));
                (scalar(value.trim_end())?, after)
            };
            if key.contains(['{', '}', '[', ']', ',']) || value.contains(['{', '}', '[', ']']) {
                return None;
            }
            map.push((key, value));
            rest = after.trim_start();
            if !rest.is_empty() {
                rest = rest.strip_prefix(',')?.trim_start();
            }
        }
        Some(map)
    }
}

// MARK: yarn

mod yarn {
    use super::*;

    pub(super) fn parse(file: &str, contents: &str) -> Result<BTreeSet<LockedPackage>> {
        let lines = content_lines(file, contents)?;
        if lines
            .iter()
            .any(|line| line.indent == 0 && line.text == "__metadata:")
        {
            return parse_berry(file, &lines);
        }
        // Without entries this comment is all that tells a lockfile from an
        // empty or truncated file.
        if !contents
            .lines()
            .any(|line| line.trim_end() == "# yarn lockfile v1")
        {
            return Err(unreadable(file, "is not a yarn lockfile"));
        }
        parse_v1(file, &lines)
    }

    // v1 has its own format, which only looks like YAML.

    #[derive(Default)]
    struct EntryV1 {
        /// The `name@range` pairs that this entry satisfies.
        patterns: Vec<String>,
        version: Option<String>,
        resolved: Option<String>,
        /// Whether the last property was the start of a map.
        in_map: bool,
    }

    fn parse_v1(file: &str, lines: &[Line]) -> Result<BTreeSet<LockedPackage>> {
        let mut entries: Vec<EntryV1> = Vec::new();
        for &line in lines {
            let invalid = || invalid_line(file, line);
            if line.indent == 0 {
                entries.push(EntryV1 {
                    patterns: patterns_v1(line.text).ok_or_else(invalid)?,
                    ..EntryV1::default()
                });
                continue;
            }
            let entry = entries.last_mut().ok_or_else(invalid)?;
            match line.indent {
                2 => property_v1(entry, line.text).ok_or_else(invalid)?,
                4.. if entry.in_map => {}
                _ => return Err(invalid()),
            }
        }

        let mut packages = BTreeSet::new();
        for entry in &entries {
            packages.extend(package_v1(file, entry)?);
        }
        Ok(packages)
    }

    /// Read `pattern, pattern:`.
    fn patterns_v1(text: &str) -> Option<Vec<String>> {
        let mut patterns = Vec::new();
        let mut rest = text;
        loop {
            let (pattern, after) = token_v1(rest)?;
            patterns.push(pattern);
            if after == ":" {
                return Some(patterns);
            }
            rest = after.strip_prefix(',')?.trim_start_matches(' ');
        }
    }

    /// Read `key value`, or `key:` if a map follows. yarn also accepts
    /// `key: value`.
    fn property_v1(entry: &mut EntryV1, text: &str) -> Option<()> {
        let (key, rest) = token_v1(text)?;
        entry.in_map = rest == ":";
        let field = match key.as_str() {
            "version" => Some(&mut entry.version),
            "resolved" => Some(&mut entry.resolved),
            _ => None,
        };
        if entry.in_map {
            return field.is_none().then_some(());
        }
        let rest = rest.strip_prefix(':').unwrap_or(rest);
        let (value, rest) = token_v1(rest.trim_start_matches(' '))?;
        if !rest.is_empty() {
            return None;
        }
        if let Some(field) = field {
            if field.replace(value).is_some() {
                return None;
            }
        }
        Some(())
    }

    fn token_v1(text: &str) -> Option<(String, &str)> {
        if text.starts_with('"') {
            return quoted(text);
        }
        let (token, rest) = text.split_at(text.find([':', ',', ' ']).unwrap_or(text.len()));
        (!token.is_empty()).then(|| (token.to_owned(), rest))
    }

    /// `None` for a directory of the project.
    fn package_v1(file: &str, entry: &EntryV1) -> Result<Option<LockedPackage>> {
        let first = entry.patterns.first().map_or("", String::as_str);
        let version = entry
            .version
            .as_deref()
            .ok_or_else(|| unreadable(file, format_args!("has no version for {first:?}")))?;

        let mut names = BTreeSet::new();
        for pattern in &entry.patterns {
            names.insert(registry_name_v1(pattern)?);
        }
        let mut names = names.into_iter();
        let (Some(name), None) = (names.next(), names.next()) else {
            return Err(unreadable(
                file,
                format_args!("has different packages in the entry for {first:?}"),
            ));
        };

        match (name, entry.resolved.as_deref()) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(LockfileError::NotFromRegistry(first.to_owned())),
            (Some(name), Some(resolved)) => {
                registry_package(file, name, version, Some(resolved)).map(Some)
            }
            (Some(_), None) => Err(unreadable(
                file,
                format_args!("doesn't say where {first:?} comes from"),
            )),
        }
    }

    /// The registry package that a pattern asks for, or `None` if it asks for a
    /// directory of the project.
    fn registry_name_v1(pattern: &str) -> Result<Option<&str>> {
        let not_from_registry = || LockfileError::NotFromRegistry(pattern.to_owned());
        let (name, range) = split_descriptor(pattern).ok_or_else(not_from_registry)?;
        if range.starts_with("link:") || is_local_directory(range) {
            return Ok(None);
        }
        let (name, range) = match range.strip_prefix("npm:") {
            Some(target) => split_descriptor(target).unwrap_or((target, "")),
            None => (name, range),
        };
        // Anything but a version range or a tag is a URL, a path or a GitHub
        // repository.
        if range.contains([':', '/']) || !is_package_name(name) {
            return Err(not_from_registry());
        }
        Ok(Some(name))
    }

    // Later versions, also called berry, write YAML.

    fn parse_berry(file: &str, lines: &[Line]) -> Result<BTreeSet<LockedPackage>> {
        let mut packages = BTreeSet::new();
        for entry in yaml::entries(file, lines, 0)? {
            if entry.key == "__metadata" {
                continue;
            }
            let missing =
                |field| unreadable(file, format_args!("has no {field} for {:?}", entry.key));
            let version = entry
                .scalar(file, "version")?
                .ok_or_else(|| missing("version"))?;
            let resolution = entry
                .scalar(file, "resolution")?
                .ok_or_else(|| missing("resolution"))?;
            let Some(package) = package_berry(file, &resolution)? else {
                continue;
            };
            if package.version != version {
                return Err(unreadable(
                    file,
                    format_args!("has different versions for {:?}", entry.key),
                ));
            }
            packages.insert(package);
        }
        Ok(packages)
    }

    /// `None` for a directory of the project.
    fn package_berry(file: &str, resolution: &str) -> Result<Option<LockedPackage>> {
        let not_from_registry = || LockfileError::NotFromRegistry(resolution.to_owned());
        let (name, reference) = split_descriptor(resolution).ok_or_else(not_from_registry)?;

        let is_linked = ["workspace:", "link:", "portal:"]
            .iter()
            .any(|protocol| reference.starts_with(protocol));
        if is_linked || is_local_directory(reference) {
            return Ok(None);
        }
        // A package with a patch of the project, or one built into yarn, applied.
        if let Some(patched) = reference.strip_prefix("patch:") {
            let source = patched
                .split_once('#')
                .and_then(|(source, _)| percent_decode(source))
                .ok_or_else(not_from_registry)?;
            return package_berry(file, &source);
        }
        let version = reference
            .strip_prefix("npm:")
            .ok_or_else(not_from_registry)?;
        // Added if the registry's metadata has an unusual tarball URL.
        let (version, resolved) = match version.split_once("::") {
            None => (version, None),
            Some((version, parameters)) => {
                let url = parameters
                    .strip_prefix("__archiveUrl=")
                    .and_then(percent_decode)
                    .ok_or_else(not_from_registry)?;
                (version, Some(url))
            }
        };
        registry_package(file, name, version, resolved.as_deref()).map(Some)
    }

    fn percent_decode(text: &str) -> Option<String> {
        let mut decoded = Vec::with_capacity(text.len());
        let mut rest = text.as_bytes();
        while let Some((&byte, after)) = rest.split_first() {
            rest = after;
            if byte != b'%' {
                decoded.push(byte);
                continue;
            }
            let (digits, after) = rest.split_at_checked(2)?;
            let digit = |byte: u8| char::from(byte).to_digit(16);
            decoded.push(u8::try_from(digit(digits[0])? * 16 + digit(digits[1])?).ok()?);
            rest = after;
        }
        String::from_utf8(decoded).ok()
    }
}

// MARK: pnpm

mod pnpm {
    use super::*;

    pub(super) fn parse(file: &str, contents: &str) -> Result<BTreeSet<LockedPackage>> {
        let lines = content_lines(file, contents)?;

        let mut version = None;
        let mut entries = None;
        let mut start = 0;
        while let Some(&line) = lines.get(start) {
            let invalid = || invalid_line(file, line);
            let (key, value) = yaml::key(line.text)
                .filter(|_| line.indent == 0)
                .ok_or_else(invalid)?;
            let end = lines[start + 1..]
                .iter()
                .position(|line| line.indent == 0)
                .map_or(lines.len(), |length| start + 1 + length);
            let nested = &lines[start + 1..end];
            start = end;

            let is_duplicate = match key.as_str() {
                "lockfileVersion" => version
                    .replace(yaml::scalar(value).ok_or_else(invalid)?)
                    .is_some(),
                "packages" => {
                    // An empty map is the only one written on the same line.
                    if !(value.is_empty() || value == "{}" && nested.is_empty()) {
                        return Err(invalid());
                    }
                    entries.replace(yaml::entries(file, nested, 2)?).is_some()
                }
                _ => false,
            };
            if is_duplicate {
                return Err(invalid());
            }
        }

        let version = version.ok_or_else(|| unreadable(file, "has no lockfileVersion"))?;
        let split_key = match version.split('.').next() {
            Some("5") => split_key_v5,
            Some("6") => split_key_v6,
            Some("9") => split_key_v9,
            _ => return Err(unreadable(file, "has an unsupported lockfileVersion")),
        };
        let mut packages = BTreeSet::new();
        for entry in entries.ok_or_else(|| unreadable(file, "has no package list"))? {
            packages.extend(package(file, &entry, split_key)?);
        }
        Ok(packages)
    }

    /// Splits the key of a package into name and version. Fails if the package
    /// isn't from the default registry.
    type SplitKey = fn(&str) -> Option<(&str, &str)>;

    /// `/name/1.0.0_peers`
    fn split_key_v5(key: &str) -> Option<(&str, &str)> {
        let key = key.strip_prefix('/')?;
        let scope = if key.starts_with('@') {
            key.find('/')? + 1
        } else {
            0
        };
        let slash = scope + key[scope..].find('/')?;
        let version = &key[slash + 1..];
        Some((&key[..slash], version.split('_').next()?))
    }

    /// `/name@1.0.0(peers)`
    fn split_key_v6(key: &str) -> Option<(&str, &str)> {
        split_key_v9(key.strip_prefix('/')?)
    }

    /// `name@1.0.0`
    fn split_key_v9(key: &str) -> Option<(&str, &str)> {
        let (name, version) = split_descriptor(key)?;
        Some((name, version.split('(').next()?))
    }

    /// `None` for a directory of the project.
    fn package(
        file: &str,
        entry: &yaml::Entry,
        split_key: SplitKey,
    ) -> Result<Option<LockedPackage>> {
        let resolution = resolution(entry).ok_or_else(|| {
            unreadable(
                file,
                format_args!("has no valid resolution for {:?}", entry.key),
            )
        })?;
        let field = |name: &str| {
            resolution
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        if field("type") == Some("directory") && field("directory").is_some() {
            return Ok(None);
        }
        // Others are for git repositories and the like.
        let is_download = resolution
            .iter()
            .all(|(key, _)| key == "integrity" || key == "tarball");
        let (name, version) = split_key(&entry.key)
            .filter(|_| is_download)
            .ok_or_else(|| LockfileError::NotFromRegistry(entry.key.clone()))?;
        let package = registry_package(file, name, version, field("tarball"))?;

        // Only written for packages whose key doesn't have them.
        let contradicts = |field: &str, value: &str| -> Result<bool> {
            Ok(entry.scalar(file, field)?.is_some_and(|v| v != value))
        };
        if contradicts("name", name)? || contradicts("version", version)? {
            return Err(unreadable(
                file,
                format_args!("has contradictory entries for {:?}", entry.key),
            ));
        }
        Ok(Some(package))
    }

    /// Where the package comes from, as a map that is on one line or nested.
    fn resolution(entry: &yaml::Entry) -> Option<Vec<(String, String)>> {
        let property = entry.property("resolution")?;
        let map = if property.value.is_empty() {
            let indent = property.nested.first()?.indent;
            property
                .nested
                .iter()
                .map(|line| {
                    let (key, value) = yaml::key(line.text).filter(|_| line.indent == indent)?;
                    Some((key, yaml::scalar(value)?))
                })
                .collect::<Option<Vec<_>>>()?
        } else {
            yaml::flow_map(property.value).filter(|_| property.nested.is_empty())?
        };
        let keys: BTreeSet<_> = map.iter().map(|(key, _)| key).collect();
        (!map.is_empty() && keys.len() == map.len()).then_some(map)
    }
}

// MARK: bun

mod bun {
    use super::*;

    pub(super) fn parse(file: &str, contents: &str) -> Result<BTreeSet<LockedPackage>> {
        let root: Map<String, Value> = serde_json::from_slice(&jsonc_to_json(contents))
            .map_err(|_| unreadable(file, "is not a readable JSON object"))?;
        if !matches!(
            root.get("lockfileVersion").and_then(Value::as_u64),
            Some(0 | 1)
        ) {
            return Err(unreadable(file, "has an unsupported lockfileVersion"));
        }
        let entries = root
            .get("packages")
            .and_then(Value::as_object)
            .ok_or_else(|| unreadable(file, "has no package list"))?;

        let mut packages = BTreeSet::new();
        for (key, entry) in entries {
            packages.extend(package(file, key, entry)?);
        }
        Ok(packages)
    }

    /// Entries are arrays that start with `name@reference`. The rest depends on
    /// the kind of reference. `None` for a directory of the project.
    fn package(file: &str, key: &str, entry: &Value) -> Result<Option<LockedPackage>> {
        let invalid = || unreadable(file, format_args!("has an invalid entry for {key:?}"));
        let entry = entry.as_array().ok_or_else(invalid)?;
        let id = entry.first().and_then(Value::as_str).ok_or_else(invalid)?;
        let (name, reference) = split_descriptor(id)
            .filter(|(_, reference)| !reference.is_empty())
            .ok_or_else(|| unreadable(file, format_args!("has no version for {key:?}")))?;

        let is_linked = ["workspace:", "link:", "root:"]
            .iter()
            .any(|protocol| reference.starts_with(protocol));
        if is_linked || is_local_directory(reference) {
            return Ok(None);
        }
        if !is_exact_version(reference) {
            return Err(LockfileError::NotFromRegistry(id.to_owned()));
        }
        // Registry packages are `[id, tarball URL, metadata, integrity]`, with an
        // empty URL for the default registry.
        let [_, Value::String(resolved), Value::Object(_), Value::String(_)] = entry.as_slice()
        else {
            return Err(invalid());
        };
        let resolved = Some(resolved.as_str()).filter(|url| !url.is_empty());
        registry_package(file, name, reference, resolved).map(Some)
    }

    /// Remove comments and trailing commas. What isn't valid JSONC doesn't
    /// become valid JSON, other than a lone comma in an empty list.
    fn jsonc_to_json(contents: &str) -> Vec<u8> {
        let mut json: Vec<u8> = Vec::with_capacity(contents.len());
        // Position in `json` of a comma that nothing but whitespace follows.
        let mut comma = None;
        let mut rest = contents.as_bytes();
        while let Some((&byte, after)) = rest.split_first() {
            if rest.starts_with(b"//") {
                let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
                rest = &rest[end..];
                continue;
            }
            if rest.starts_with(b"/*") {
                if let Some(length) = rest[2..].windows(2).position(|w| w == b"*/") {
                    json.push(b' ');
                    rest = &rest[length + 4..];
                    continue;
                }
            }
            match byte {
                b'"' => {
                    let mut end = 1;
                    while end < rest.len() && rest[end] != b'"' {
                        end += if rest[end] == b'\\' { 2 } else { 1 };
                    }
                    let end = (end + 1).min(rest.len());
                    json.extend_from_slice(&rest[..end]);
                    rest = &rest[end..];
                    comma = None;
                    continue;
                }
                b',' => comma = Some(json.len()),
                b'}' | b']' => {
                    if let Some(comma) = comma.take() {
                        json[comma] = b' ';
                    }
                }
                _ if byte.is_ascii_whitespace() => {}
                _ => comma = None,
            }
            json.push(byte);
            rest = after;
        }
        json
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    const LEFT_PAD: &str = "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz";

    /// Sources that aren't the registry's left-pad@1.0.0.
    const ELSEWHERE: [&str; 9] = [
        "git+ssh://git@github.com/evil/left-pad.git#0123456",
        "https://codeload.github.com/evil/left-pad/tar.gz/0123456",
        "file:left-pad-1.0.0.tgz",
        "https://evil.com/left-pad/-/left-pad-1.0.0.tgz",
        "https://registry.npmjs.org.evil.com/left-pad/-/left-pad-1.0.0.tgz",
        "https://registry.npmjs.org@evil.com/left-pad/-/left-pad-1.0.0.tgz",
        // From the registry, but not the package we would look up.
        "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
        "https://registry.npmjs.org/left-pad/-/left-pad-0.0.9.tgz",
        "",
    ];

    fn load(kind: LockfileKind, contents: &str) -> Result<Vec<String>> {
        let packages = parse_lockfile_contents(kind, contents)?;
        Ok(packages.iter().map(ToString::to_string).collect())
    }

    #[track_caller]
    fn assert_packages(kind: LockfileKind, contents: &str, expected: &[&str]) {
        assert_eq!(load(kind, contents).unwrap(), expected);
    }

    #[track_caller]
    fn assert_unreadable(kind: LockfileKind, contents: &str) {
        let result = load(kind, contents);
        assert!(
            matches!(result, Err(LockfileError::Unreadable(_))),
            "{result:?} for {contents}"
        );
    }

    #[track_caller]
    fn assert_not_from_registry(kind: LockfileKind, contents: &str) {
        let result = load(kind, contents);
        assert!(
            matches!(result, Err(LockfileError::NotFromRegistry(_))),
            "{result:?} for {contents}"
        );
    }

    // MARK: npm

    fn npm(packages: &str) -> String {
        format!(r#"{{"lockfileVersion": 3, "packages": {{{packages}}}}}"#)
    }

    /// A lockfile with version 1.0.0 of the registry's `name`.
    fn npm_with(name: &str) -> String {
        npm(&format!(
            r#""node_modules/{name}": {{
              "version": "1.0.0", "resolved": "https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz"
            }}"#
        ))
    }

    fn npm_v1(dependencies: &str) -> String {
        format!(r#"{{"lockfileVersion": 1, "dependencies": {{{dependencies}}}}}"#)
    }

    #[test]
    fn npm_loads_registry_packages() {
        let packages = format!(
            r#"
            "": {{"name": "app"}},
            "packages/ui": {{"version": "0.0.0"}},
            "node_modules/ui": {{"resolved": "packages/ui", "link": true}},
            "node_modules/left-pad": {{"version": "1.0.0", "resolved": "{LEFT_PAD}"}},
            "node_modules/a/node_modules/bundled": {{"version": "2.0.0-rc.1", "inBundle": true}},
            "node_modules/@scope/pkg": {{
              "version": "3.0.0", "resolved": "https://registry.npmjs.org/@scope%2fpkg/-/pkg-3.0.0.tgz"
            }},
            "node_modules/alias": {{
              "name": "real", "version": "4.0.0",
              "resolved": "https://registry.yarnpkg.com/real/-/real-4.0.0.tgz#abc"
            }}"#
        );
        let expected = [
            "@scope/pkg@3.0.0",
            "bundled@2.0.0-rc.1",
            "left-pad@1.0.0",
            "real@4.0.0",
        ];
        assert_packages(LockfileKind::Npm, &npm(&packages), &expected);
        let v2 = npm(&packages).replace(r#""lockfileVersion": 3"#, r#""lockfileVersion": 2"#);
        assert_packages(LockfileKind::Npm, &v2, &expected);
    }

    #[test]
    fn npm_missing_version_fails_unless_linked() {
        let entries = [
            format!(r#"{{"resolved": "{LEFT_PAD}"}}"#),
            r#"{"link": false}"#.to_owned(),
            r#"{"version": null}"#.to_owned(),
            r#"{"version": ""}"#.to_owned(),
            r#"{"version": "latest"}"#.to_owned(),
            r#"{"version": "^1.0.0"}"#.to_owned(),
            "{}".to_owned(),
            "null".to_owned(),
        ];
        for entry in entries {
            assert_unreadable(
                LockfileKind::Npm,
                &npm(&format!(r#""node_modules/left-pad": {entry}"#)),
            );
        }
    }

    #[test]
    fn npm_packages_from_elsewhere_fail() {
        for source in ELSEWHERE {
            let entry = format!(
                r#""node_modules/left-pad": {{"version": "1.0.0", "resolved": "{source}"}}"#
            );
            assert_not_from_registry(LockfileKind::Npm, &npm(&entry));
        }
    }

    #[test]
    fn npm_alias_cannot_hide_the_downloaded_package() {
        assert_not_from_registry(
            LockfileKind::Npm,
            &npm(r#""node_modules/left-pad": {"version": "1.0.0",
                   "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}"#),
        );
        assert_unreadable(
            LockfileKind::Npm,
            &npm(r#""node_modules/left-pad": {"name": 1, "version": "1.0.0"}"#),
        );
    }

    #[test]
    fn npm_invalid_names_fail() {
        for name in ["", "../evil", "left pad", "@scope", "a/b", "l\u{435}ft-pad"] {
            assert_unreadable(
                LockfileKind::Npm,
                &npm(&format!(r#""node_modules/{name}": {{"version": "1.0.0"}}"#)),
            );
        }
    }

    #[test]
    fn npm_malformed_files_fail() {
        let files = [
            "",
            "[]",
            "{}",
            "not json",
            r#"{"lockfileVersion": 3}"#,
            r#"{"lockfileVersion": 3, "packages": []}"#,
            r#"{"lockfileVersion": 4, "packages": {}}"#,
            r#"{"lockfileVersion": "3", "packages": {}}"#,
            r#"{"lockfileVersion": 1, "packages": {}}"#,
            r#"{"lockfileVersion": 1, "dependencies": []}"#,
            r#"{"packages": {}}"#,
        ];
        for file in files {
            assert_unreadable(LockfileKind::Npm, file);
        }
    }

    #[test]
    fn npm_v1_loads_registry_packages() {
        let lockfile = npm_v1(&format!(
            r#"
            "left-pad": {{"version": "1.0.0", "resolved": "{LEFT_PAD}", "dependencies": {{
              "nested": {{"version": "2.0.0", "bundled": true}}
            }}}},
            "alias": {{
              "version": "npm:@scope/real@3.0.0",
              "resolved": "https://registry.npmjs.org/@scope/real/-/real-3.0.0.tgz"
            }},
            "local": {{"version": "file:../local"}}"#
        ));
        assert_packages(
            LockfileKind::Npm,
            &lockfile,
            &["@scope/real@3.0.0", "left-pad@1.0.0", "nested@2.0.0"],
        );
    }

    #[test]
    fn npm_v1_packages_from_elsewhere_fail() {
        for version in [
            "git+ssh://git@github.com/evil/left-pad.git#0123456",
            "https://evil.com/left-pad.tgz",
            "file:left-pad.tgz",
            "github:evil/left-pad#0123456",
        ] {
            assert_not_from_registry(
                LockfileKind::Npm,
                &npm_v1(&format!(r#""left-pad": {{"version": "{version}"}}"#)),
            );
        }
        assert_unreadable(LockfileKind::Npm, &npm_v1(r#""left-pad": {}"#));
    }

    #[test]
    fn npm_packages_without_a_source_fail_unless_bundled() {
        let v3 = |fields: &str| {
            npm(&format!(
                r#""node_modules/left-pad": {{"version": "1.0.0"{fields}}}"#
            ))
        };
        let v2 =
            |fields: &str| v3(fields).replace(r#""lockfileVersion": 3"#, r#""lockfileVersion": 2"#);
        let v1 = |fields: &str| npm_v1(&format!(r#""left-pad": {{"version": "1.0.0"{fields}}}"#));
        let nested_v1 = |fields: &str| {
            npm_v1(&format!(
                r#""local": {{"version": "file:../local", "dependencies": {{
                  "left-pad": {{"version": "1.0.0"{fields}}}
                }}}}"#
            ))
        };
        type Format<'a> = (&'a dyn Fn(&str) -> String, &'a str);
        let formats: [Format; 4] = [
            (&v3, "inBundle"),
            (&v2, "inBundle"),
            (&v1, "bundled"),
            (&nested_v1, "bundled"),
        ];
        for (lockfile, flag) in formats {
            let error = load(LockfileKind::Npm, &lockfile("")).unwrap_err();
            assert!(error.to_string().contains("comes from"), "{error}");
            for value in ["false", "\"true\"", "1", "null"] {
                assert_unreadable(
                    LockfileKind::Npm,
                    &lockfile(&format!(r#", "{flag}": {value}"#)),
                );
            }
            assert_unreadable(LockfileKind::Npm, &lockfile(r#", "resolved": null"#));

            for fields in [
                format!(r#", "{flag}": true"#),
                format!(r#", "resolved": "{LEFT_PAD}""#),
            ] {
                assert_packages(LockfileKind::Npm, &lockfile(&fields), &["left-pad@1.0.0"]);
            }
            // Being bundled doesn't excuse a wrong source.
            assert_not_from_registry(
                LockfileKind::Npm,
                &lockfile(&format!(
                    r#", "{flag}": true, "resolved": "https://evil.com/a.tgz""#
                )),
            );
        }
    }

    // MARK: yarn v1

    fn yarn_v1(entries: &str) -> String {
        format!("# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n\n{entries}")
    }

    #[test]
    fn yarn_v1_loads_registry_packages() {
        let lockfile = yarn_v1(
            r#""@scope/pkg@^3.0.0", "@scope/pkg@^3.0.0 || ^4.0.0":
  version "3.0.0"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-3.0.0.tgz#33e25903"
  integrity sha512-abc+/w==
  dependencies:
    left-pad "^1.0.0"
    "@scope/other" "2"

alias@npm:real@^4.0.0, "other@npm:real@4":
  version "4.0.0"
  resolved "https://registry.yarnpkg.com/real/-/real-4.0.0.tgz#abc"

left-pad@^1.0.0, left-pad@latest:
  version "1.0.0"
  resolved "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"

"linked@link:../linked":
  version "0.0.0"
  uid ""

"copied@file:./copied":
  version "0.0.0"
"#,
        );
        let expected = ["@scope/pkg@3.0.0", "left-pad@1.0.0", "real@4.0.0"];
        // yarn quotes everything with a colon.
        let lockfile = lockfile.replace("alias@npm:real@^4.0.0,", "\"alias@npm:real@^4.0.0\",");
        assert_packages(LockfileKind::Yarn, &lockfile, &expected);
        assert_packages(
            LockfileKind::Yarn,
            &lockfile.replace('\n', "\r\n"),
            &expected,
        );
        assert_packages(LockfileKind::Yarn, &yarn_v1(""), &[]);
    }

    #[test]
    fn yarn_v1_missing_fields_fail() {
        for entry in [
            format!("left-pad@1:\n  resolved \"{LEFT_PAD}\"\n"),
            "left-pad@1:\n  version \"1.0.0\"\n".to_owned(),
            format!("left-pad@1:\n  version \"\"\n  resolved \"{LEFT_PAD}\"\n"),
            "left-pad@1:\n".to_owned(),
            "\"linked@link:../linked\":\n".to_owned(),
        ] {
            assert_unreadable(LockfileKind::Yarn, &yarn_v1(&entry));
        }
    }

    #[test]
    fn yarn_v1_packages_from_elsewhere_fail() {
        for source in ELSEWHERE {
            assert_not_from_registry(
                LockfileKind::Yarn,
                &yarn_v1(&format!(
                    "left-pad@^1.0.0:\n  version \"1.0.0\"\n  resolved \"{source}\"\n"
                )),
            );
        }
        for pattern in [
            "left-pad@evil/left-pad",
            "left-pad@github:evil/left-pad",
            "left-pad@https://evil.com/a.tgz",
            "left-pad@file:./left-pad.tgz",
            "https://evil.com/a.tgz",
        ] {
            assert_not_from_registry(
                LockfileKind::Yarn,
                &yarn_v1(&format!(
                    "\"{pattern}\":\n  version \"1.0.0\"\n  resolved \"{LEFT_PAD}\"\n"
                )),
            );
        }
        // Looks like a local directory, but is downloaded.
        assert_not_from_registry(
            LockfileKind::Yarn,
            &yarn_v1(
                "\"a@link:./a\":\n  version \"1.0.0\"\n  resolved \"https://evil.com/a.tgz\"\n",
            ),
        );
    }

    #[test]
    fn yarn_v1_malformed_files_fail() {
        let valid = format!("left-pad@1:\n  version \"1.0.0\"\n  resolved \"{LEFT_PAD}\"\n");
        assert_packages(LockfileKind::Yarn, &yarn_v1(&valid), &["left-pad@1.0.0"]);
        // No header.
        assert_unreadable(LockfileKind::Yarn, &valid);
        assert_unreadable(LockfileKind::Yarn, "");

        for (from, to) in [
            // yarn would use the last one.
            ("  resolved", "  version: \"0.0.9\"\n  resolved"),
            ("  resolved", "  version \"0.0.9\"\n  resolved"),
            ("  resolved", "    resolved"),
            ("  resolved", " resolved"),
            ("  resolved", "\tresolved"),
            ("\"1.0.0\"\n", "\"1.0.0\" "),
            ("\"1.0.0\"\n", "\"1.0.0\"\r"),
            ("\"1.0.0\"\n", "\"1.0.0\n"),
            ("left-pad@1:", "<<<<<<< HEAD\nleft-pad@1:"),
            ("left-pad@1:", "left-pad@1"),
            ("left-pad@1:", "left-pad@1, other@1:"),
            ("left-pad@1:\n", ""),
        ] {
            assert_unreadable(LockfileKind::Yarn, &yarn_v1(&valid.replacen(from, to, 1)));
        }
    }

    // MARK: yarn berry

    fn berry(entries: &str) -> String {
        format!(
            "# This file is generated.\n\n__metadata:\n  version: 8\n  cacheKey: 10c0\n\n{entries}"
        )
    }

    fn berry_entry(version: &str, resolution: &str) -> String {
        berry(&format!(
            "\"key@npm:^1.0.0\":\n  version: {version}\n  resolution: \"{resolution}\"\n  linkType: hard\n"
        ))
    }

    #[test]
    fn yarn_berry_loads_registry_packages() {
        let lockfile = berry(
            r#""@scope/pkg@npm:^3.0.0, @scope/pkg@npm:^3.1.0":
  version: 3.1.0
  resolution: "@scope/pkg@npm:3.1.0"
  dependencies:
    left-pad: "npm:^1.0.0"
  peerDependencies:
    "@types/node": "*"
  checksum: 10c0/abc
  languageName: node
  linkType: hard

"alias@npm:real@^4.0.0":
  version: 4.0.0
  resolution: "real@npm:4.0.0"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  linkType: soft

"copied@file:./copied::locator=app%40workspace%3A.":
  version: 0.0.0
  resolution: "copied@file:./copied#./copied::hash=1&locator=app%40workspace%3A."

"typescript@patch:typescript@npm%3A^5.0.0#optional!builtin<compat/typescript>":
  version: 5.0.2
  resolution: "typescript@patch:typescript@npm%3A5.0.2#optional!builtin<compat/typescript>::version=5.0.2&hash=1"

? "long@npm:1.0.0"
:
  version: 1.0.0
  resolution: "long@npm:1.0.0::__archiveUrl=https%3A%2F%2Fregistry.npmjs.org%2Flong%2F-%2Flong-1.0.0.tgz"
"#,
        );
        assert_packages(
            LockfileKind::Yarn,
            &lockfile,
            &[
                "@scope/pkg@3.1.0",
                "long@1.0.0",
                "real@4.0.0",
                "typescript@5.0.2",
            ],
        );
        assert_packages(LockfileKind::Yarn, &berry(""), &[]);
    }

    #[test]
    fn yarn_berry_packages_from_elsewhere_fail() {
        for reference in [
            "https://github.com/evil/left-pad.git#commit=0123456",
            "git@github.com:evil/left-pad.git#commit=0123456",
            "https://evil.com/left-pad.tgz",
            "file:./left-pad.tgz#./left-pad.tgz::hash=1",
            "exec:./generate.js",
            "npm:1.0.0::__archiveUrl=https%3A%2F%2Fevil.com%2Fleft-pad%2F-%2Fleft-pad-1.0.0.tgz",
            "npm:1.0.0::unknown=1",
            "patch:left-pad@https%3A%2F%2Fevil.com%2Fa.tgz#./a.patch",
            "patch:left-pad@npm%3A1.0.0",
            "patch:left-pad@npm%3#./a.patch",
        ] {
            assert_not_from_registry(
                LockfileKind::Yarn,
                &berry_entry("1.0.0", &format!("left-pad@{reference}")),
            );
        }
    }

    #[test]
    fn yarn_berry_malformed_files_fail() {
        for entry in [
            "\"a@npm:1\":\n  resolution: \"a@npm:1.0.0\"\n",
            "\"a@npm:1\":\n  version: 1.0.0\n",
            "\"a@npm:1\":\n",
            "\"a@npm:1\":\n  version: 1.0.0\n  version: 1.0.1\n  resolution: \"a@npm:1.0.0\"\n",
            "\"a@npm:1\":\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n    continued\n",
            "\"a@npm:1\": {version: 1.0.0}\n",
            "\"a@npm:1\": &anchor\n  version: 1.0.0\n  resolution: \"a@npm:1.0.0\"\n",
            "\"a@npm:1\":\n version: 1.0.0\n",
            "=======\n",
        ] {
            assert_unreadable(LockfileKind::Yarn, &berry(entry));
        }
        // The version we look up has to be the one that is installed.
        assert_unreadable(LockfileKind::Yarn, &berry_entry("1.0.1", "a@npm:1.0.0"));
        assert_unreadable(LockfileKind::Yarn, &berry_entry("latest", "a@npm:latest"));
    }

    // MARK: pnpm

    fn pnpm(version: &str, packages: &str) -> String {
        format!(
            "lockfileVersion: '{version}'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .:\n    dependencies:\n      left-pad:\n        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n{packages}\nsnapshots:\n\n  left-pad@1.0.0: {{}}\n"
        )
    }

    #[test]
    fn pnpm_v9_loads_registry_packages() {
        let packages = format!(
            r#"  '@scope/pkg@3.0.0':
    resolution: {{integrity: sha512-abc==}}
    engines: {{node: '>=6.9.0'}}
    deprecated: |-
      Use something else.

      # Really: do
    peerDependencies:
      react: ^17.0.0

  left-pad@1.0.0:
    resolution: {{integrity: sha512-abc==, tarball: {LEFT_PAD}}}

  nested@2.0.0:
    resolution:
      integrity: sha512-abc==
      tarball: "https://registry.npmjs.org/nested/-/nested-2.0.0.tgz"

  local@file:packages/local:
    resolution: {{directory: packages/local, type: directory}}
"#
        );
        assert_packages(
            LockfileKind::Pnpm,
            &pnpm("9.0", &packages),
            &["@scope/pkg@3.0.0", "left-pad@1.0.0", "nested@2.0.0"],
        );
        assert_packages(
            LockfileKind::Pnpm,
            "lockfileVersion: '9.0'\npackages: {}\n",
            &[],
        );
    }

    #[test]
    fn pnpm_v5_and_v6_load_registry_packages() {
        let expected = ["@scope/pkg@3.0.0", "left-pad@1.0.0"];
        let v6 = "  /@scope/pkg@3.0.0(@types/node@20.0.0)(react@17.0.2):\n    resolution: {integrity: sha512-abc==}\n    dev: false\n\n  /left-pad@1.0.0:\n    resolution: {integrity: sha512-abc==}\n";
        assert_packages(LockfileKind::Pnpm, &pnpm("6.0", v6), &expected);

        let v5 = "  /@scope/pkg/3.0.0_@types+node@20.0.0:\n    resolution: {integrity: sha512-abc==}\n    dev: false\n\n  /left-pad/1.0.0:\n    resolution: {integrity: sha512-abc==}\n";
        let v5 = pnpm("5.4", v5).replace("'5.4'", "5.4");
        assert_packages(LockfileKind::Pnpm, &v5, &expected);
    }

    #[test]
    fn pnpm_packages_from_elsewhere_fail() {
        for source in ELSEWHERE {
            assert_not_from_registry(
                LockfileKind::Pnpm,
                &pnpm(
                    "9.0",
                    &format!(
                        "  left-pad@1.0.0:\n    resolution: {{integrity: a, tarball: '{source}'}}\n"
                    ),
                ),
            );
        }
        for (version, key, resolution) in [
            (
                "9.0",
                "left-pad@https://codeload.github.com/evil/left-pad/tar.gz/0123456",
                "{tarball: https://codeload.github.com/evil/left-pad/tar.gz/0123456}",
            ),
            (
                "9.0",
                "left-pad@1.0.0",
                "{type: git, repo: https://github.com/evil/left-pad, commit: 0123456}",
            ),
            (
                "9.0",
                "left-pad@file:left-pad.tgz",
                "{integrity: a, tarball: file:left-pad.tgz}",
            ),
            (
                "6.0",
                "github.com/evil/left-pad/0123456",
                "{tarball: https://evil.com/a.tgz}",
            ),
            ("6.0", "registry.evil.com/left-pad@1.0.0", "{integrity: a}"),
            ("5.4", "registry.evil.com/left-pad/1.0.0", "{integrity: a}"),
        ] {
            assert_not_from_registry(
                LockfileKind::Pnpm,
                &pnpm(
                    version,
                    &format!("  {key}:\n    resolution: {resolution}\n    version: 1.0.0\n"),
                ),
            );
        }
    }

    #[test]
    fn pnpm_missing_versions_fail() {
        for (version, key) in [
            ("9.0", "left-pad@"),
            ("9.0", "left-pad@latest"),
            ("5.4", "/left-pad/"),
        ] {
            assert_unreadable(
                LockfileKind::Pnpm,
                &pnpm(
                    version,
                    &format!("  {key}:\n    resolution: {{integrity: a}}\n"),
                ),
            );
        }
        for (version, key) in [("9.0", "left-pad"), ("5.4", "/left-pad")] {
            let lockfile = pnpm(
                version,
                &format!("  {key}:\n    resolution: {{integrity: a}}\n"),
            );
            assert!(load(LockfileKind::Pnpm, &lockfile).is_err());
        }
    }

    #[test]
    fn pnpm_malformed_files_fail() {
        for packages in [
            "  a@1.0.0: {}\n",
            "  a@1.0.0:\n    engines: {node: '1'}\n",
            "  a@1.0.0:\n    resolution: {}\n",
            "  a@1.0.0:\n    resolution: {integrity: a\n",
            "  a@1.0.0:\n    resolution: *other\n",
            "  a@1.0.0:\n    resolution: {integrity: a}\n      tarball: https://evil.com/a.tgz\n",
            "  a@1.0.0:\n    resolution: {integrity: a, integrity: b}\n",
            "  a@1.0.0:\n    resolution: {integrity: a}\n    version: 2.0.0\n",
            "  a@1.0.0:\n    resolution: {integrity: a}\n    name: b\n",
            "    a@1.0.0:\n      resolution: {integrity: a}\n",
            "  <<: *other\n",
            "  \"\\x61@1.0.0\":\n    resolution: {integrity: a}\n",
            "packages:\n",
        ] {
            assert_unreadable(LockfileKind::Pnpm, &pnpm("9.0", packages));
        }
        for file in [
            "",
            "{}",
            "lockfileVersion: '9.0'\n",
            "packages: {}\n",
            "lockfileVersion: '10.0'\npackages: {}\n",
            "lockfileVersion: '9.0'\npackages: {a@1.0.0: {}}\n",
            "lockfileVersion: '9.0'\npackages: {}\n---\npackages: {}\n",
            "lockfileVersion: '9.0'\npackages: {}\n# comment\rpackages:\n",
        ] {
            assert_unreadable(LockfileKind::Pnpm, file);
        }
    }

    // MARK: bun

    fn bun(packages: &str) -> String {
        format!(
            "{{\n  \"lockfileVersion\": 1,\n  \"workspaces\": {{\"\": {{\"name\": \"app\",}},}},\n  \"packages\": {{\n{packages}\n  }},\n}}\n"
        )
    }

    #[test]
    fn bun_loads_registry_packages() {
        let lockfile = bun(&format!(
            r#"
    // A comment with a "quote
    "@scope/pkg": ["@scope/pkg@3.0.0", "", {{ "dependencies": {{ "left-pad": "^1.0.0", }}, }}, "sha512-abc=="],
    /* "hidden": , */
    "alias": ["real@4.0.0", "", {{}}, "sha512-//abc,]=="],
    "left-pad": ["left-pad@1.0.0", "{LEFT_PAD}", {{}}, "sha512-abc==",],
    "@scope/pkg/left-pad": ["left-pad@0.0.9", "", {{}}, "sha512-abc=="],
    "ui": ["ui@workspace:packages/ui"],
    "local": ["local@file:./local", {{}}],"#
        ));
        assert_packages(
            LockfileKind::Bun,
            &lockfile,
            &[
                "@scope/pkg@3.0.0",
                "left-pad@0.0.9",
                "left-pad@1.0.0",
                "real@4.0.0",
            ],
        );
    }

    #[test]
    fn bun_packages_from_elsewhere_fail() {
        for source in ELSEWHERE.into_iter().filter(|source| !source.is_empty()) {
            assert_not_from_registry(
                LockfileKind::Bun,
                &bun(&format!(
                    r#""left-pad": ["left-pad@1.0.0", "{source}", {{}}, "a"]"#
                )),
            );
        }
        for reference in [
            "github:evil/left-pad#0123456",
            "git+ssh://git@github.com/evil/left-pad.git#0123456",
            "https://evil.com/left-pad.tgz",
            "./left-pad.tgz",
            "file:./left-pad.tgz",
        ] {
            assert_not_from_registry(
                LockfileKind::Bun,
                &bun(&format!(
                    r#""left-pad": ["left-pad@{reference}", {{}}, "a"]"#
                )),
            );
        }
    }

    #[test]
    fn bun_malformed_files_fail() {
        for entry in [
            r#""a": ["a", "", {}, "x"]"#,
            r#""a": ["a@", "", {}, "x"]"#,
            r#""a": ["a@1.0.0"]"#,
            r#""a": ["a@1.0.0", null, {}, "x"]"#,
            r#""a": ["a@1.0.0", {}, "x"]"#,
            r#""a": []"#,
            r#""a": {"version": "1.0.0"}"#,
            r#""a": null"#,
            r#""a": ["a@1.0.0", "", {}, "x"],,"#,
            r#""a": ["a@1.0.0", "", {}, "x"] /* open"#,
            r#""a": ["a@1.0.0", "", {}, "x"#,
        ] {
            assert_unreadable(LockfileKind::Bun, &bun(entry));
        }
        for file in [
            "",
            "{}",
            r#"{"packages": {}}"#,
            r#"{"lockfileVersion": 1}"#,
            r#"{"lockfileVersion": 99, "packages": {}}"#,
        ] {
            assert_unreadable(LockfileKind::Bun, file);
        }
    }

    // MARK: Files

    #[test]
    fn directory_without_lockfile_fails() {
        let dir = TempDir::new();
        assert_eq!(
            load_pinned_packages(dir.path()),
            Err(LockfileError::NotFound)
        );
        assert_eq!(
            load_installed_packages(dir.path()),
            Err(LockfileError::NotFound)
        );
    }

    #[test]
    fn every_package_manager_is_covered() {
        let dir = TempDir::new();
        dir.write("package-lock.json", &npm_with("a"));
        dir.write("yarn.lock", &berry_entry("1.0.0", "b@npm:1.0.0"));
        dir.write(
            "pnpm-lock.yaml",
            &pnpm("9.0", "  c@1.0.0:\n    resolution: {integrity: a}\n"),
        );
        dir.write("bun.lock", &bun(r#""d": ["d@1.0.0", "", {}, "x"]"#));
        let packages = load_pinned_packages(dir.path()).unwrap();
        let names: Vec<_> = packages
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(names, ["a", "b", "c", "d"]);

        // One that can't be read isn't skipped because of the others.
        dir.write("yarn.lock", "");
        assert!(load_pinned_packages(dir.path()).is_err());
    }

    #[test]
    fn shrinkwrap_takes_precedence() {
        let dir = TempDir::new();
        dir.write("package-lock.json", &npm_with("a"));
        dir.write("npm-shrinkwrap.json", &npm_with("b"));
        assert_eq!(
            load_pinned_packages(dir.path()),
            Ok(vec![LockedPackage::new("b", "1.0.0")])
        );
    }

    #[test]
    fn unsupported_files_fail() {
        let dir = TempDir::new();
        dir.write("bun.lockb", "#!/usr/bin/env bun");
        assert!(matches!(
            load_pinned_packages(dir.path()),
            Err(LockfileError::Unreadable(_))
        ));
        dir.write("Cargo.lock", "");
        assert!(parse_lockfile(&dir.path().join("Cargo.lock")).is_err());
        assert!(parse_lockfile(&dir.path().join("yarn.lock")).is_err());
        fs::create_dir(dir.path().join("yarn.lock")).unwrap();
        assert!(parse_lockfile(&dir.path().join("yarn.lock")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn broken_symlink_is_not_a_missing_lockfile() {
        let dir = TempDir::new();
        std::os::unix::fs::symlink("nowhere", dir.path().join("yarn.lock")).unwrap();
        assert!(matches!(
            load_pinned_packages(dir.path()),
            Err(LockfileError::Unreadable(_))
        ));
    }

    #[test]
    fn installed_packages_include_what_the_lockfile_omits() {
        let dir = TempDir::new();
        dir.write("package-lock.json", &npm_with("a"));
        assert_eq!(load_installed_packages(dir.path()).unwrap().len(), 1);

        dir.write("node_modules/evil/index.js", "");
        assert_eq!(
            load_installed_packages(dir.path()),
            Err(LockfileError::InstallNotRecorded)
        );

        dir.write("node_modules/.package-lock.json", &npm_with("evil"));
        assert_eq!(
            load_installed_packages(dir.path()),
            Ok(vec![
                LockedPackage::new("a", "1.0.0"),
                LockedPackage::new("evil", "1.0.0"),
            ])
        );
    }

    #[test]
    fn errors_escape_control_characters() {
        let escape = r#""node_modules/a\u001b[2J": {}"#;
        let error = load(LockfileKind::Npm, &npm(escape)).unwrap_err();
        assert!(!error.to_string().contains('\u{1b}'), "{error}");
        let error = LockfileError::NotFromRegistry("a\u{1b}[2J".to_owned());
        assert!(!error.to_string().contains('\u{1b}'), "{error}");
    }

    #[test]
    fn exact_versions() {
        for version in [
            "1.0.0",
            "1.0.0-rc.1",
            "0.0.0-use.local",
            "1.2.3+build.5",
            "1.0.0-a-b",
        ] {
            assert!(is_exact_version(version), "{version}");
        }
        for version in [
            "", "1", "1.0", "1.0.0.0", "v1.0.0", "1.0.x", "1.0.0-", "1.0.0 ", "1..0", "*",
        ] {
            assert!(!is_exact_version(version), "{version}");
        }
    }
}
