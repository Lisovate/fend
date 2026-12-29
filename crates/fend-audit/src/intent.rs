//! Recognizes commands that install packages, and rewrites those of npm so that
//! no package code runs before the audit.
//!
//! Arguments are never joined, split or reordered: an option's value that gets
//! separated from it would change what the package manager does.

use std::path::Path;

use crate::lockfile::{is_package_name, split_descriptor};

/// Passed explicitly as `=true`, so npm can't take the next argument for its
/// value.
const IGNORE_SCRIPTS: &str = "--ignore-scripts=true";

// MARK: Package managers

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackageManager {
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

impl PackageManager {
    /// `executable` may be a path.
    fn from_executable(executable: &str) -> Option<Self> {
        match Path::new(executable).file_name()?.to_str()? {
            "npm" => Some(Self::Npm),
            "pnpm" => Some(Self::Pnpm),
            "yarn" => Some(Self::Yarn),
            "bun" => Some(Self::Bun),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
        }
    }

    /// The full name of the install command that `command` stands for.
    fn install_command(self, command: &str) -> Option<&'static str> {
        let commands = match self {
            Self::Npm => NPM_COMMANDS,
            Self::Pnpm => PNPM_COMMANDS,
            Self::Yarn => YARN_COMMANDS,
            Self::Bun => BUN_COMMANDS,
        };
        let exact = |command: &str| commands.iter().copied().find(|&c| c == command);
        if self != Self::Npm {
            return exact(command);
        }
        // npm also accepts camel case and unambiguous abbreviations. The single
        // letters that are commands but not listed don't install anything.
        let command = kebab_case(command);
        exact(&command).or_else(|| {
            let mut matches = commands.iter().filter(|c| c.starts_with(&command));
            match (matches.next(), matches.next()) {
                (Some(&only), None) if command.len() > 1 => Some(only),
                _ => None,
            }
        })
    }

    /// Whether `next` is the value of `option`, rather than an argument of its
    /// own.
    fn takes_value(self, option: &str, next: &str) -> bool {
        // npm might take an option as the value of the one before it, but that
        // depends on the type of the latter. Always look at it as an option, so
        // an `--ignore-scripts=false` can't hide there.
        if option.contains('=') || next.starts_with('-') {
            return false;
        }
        // Booleans accept only these as a separate value.
        if matches!(self, Self::Npm | Self::Pnpm) && matches!(next, "true" | "false") {
            return true;
        }
        let (name, is_negated) = option_name(option);
        if is_negated {
            return false;
        }
        let options = match self {
            Self::Npm => NPM_VALUE_OPTIONS,
            Self::Pnpm => PNPM_VALUE_OPTIONS,
            Self::Yarn => YARN_VALUE_OPTIONS,
            Self::Bun => BUN_VALUE_OPTIONS,
        };
        options.contains(&name)
            || self == Self::Npm
                && (name == "color" && next == "always"
                    || combined_shorthands(name).ends_with(['C', 'L', 'c', 'm', 'w']))
    }
}

const NPM_COMMANDS: &[&str] = &[
    "install",
    "i",
    "in",
    "ins",
    "inst",
    "insta",
    "instal",
    "add",
    "isnt",
    "isnta",
    "isntal",
    "isntall",
    "ci",
    "ic",
    "clean-install",
    "install-clean",
    "isntall-clean",
    "update",
    "upgrade",
    "up",
    "u",
    "udpate",
    "install-test",
    "it",
    "install-ci-test",
    "cit",
    "clean-install-test",
    "sit",
];
const PNPM_COMMANDS: &[&str] = &[
    "install",
    "i",
    "add",
    "ci",
    "update",
    "upgrade",
    "up",
    "install-test",
    "it",
];
const YARN_COMMANDS: &[&str] = &["install", "i", "add", "ci", "update", "upgrade", "up"];
const BUN_COMMANDS: &[&str] = &["install", "i", "add", "a", "ci", "update", "upgrade", "up"];

/// npm options that take a value. npm treats all others, including ones it
/// doesn't know, as booleans.
#[rustfmt::skip]
const NPM_VALUE_OPTIONS: &[&str] = &[
    "_auth", "access", "also", "audit-level", "auth-type", "before", "browser", "ca", "cache",
    "cache-max", "cache-min", "cafile", "call", "cert", "cidr", "cpu", "depth", "diff",
    "diff-dst-prefix", "diff-src-prefix", "diff-unified", "editor", "expect-result-count",
    "expires", "fetch-retries", "fetch-retry-factor", "fetch-retry-maxtimeout",
    "fetch-retry-mintimeout", "fetch-timeout", "git", "globalconfig", "heading", "https-proxy",
    "include", "init-author-email", "init-author-name", "init-author-url", "init-license",
    "init-module", "init-type", "init-version", "install-strategy", "key", "libc",
    "local-address", "location", "lockfile-version", "loglevel", "logs-dir", "logs-max",
    "maxsockets", "message", "min-release-age", "node-gyp", "node-options", "noproxy", "omit",
    "only", "os", "otp", "pack-destination", "package", "prefix", "preid", "provenance-file",
    "proxy", "reg", "registry", "replace-registry-host", "save-prefix", "sbom-format",
    "sbom-type", "scope", "script-shell", "searchexclude", "searchlimit", "searchopts",
    "searchstaleness", "shell", "tag", "tag-version-prefix", "umask", "user-agent", "userconfig",
    "viewer", "which", "workspace",
    // Shorthands
    "C", "L", "c", "m", "w",
];

// Commands of the others are never rewritten. For them it only matters that a
// value in front of the command isn't mistaken for the command.

#[rustfmt::skip]
const PNPM_VALUE_OPTIONS: &[&str] = &[
    "C", "F", "child-concurrency", "dir", "filter", "filter-prod", "lockfile-dir", "loglevel",
    "modules-dir", "network-concurrency", "node-linker", "package-import-method", "registry",
    "reporter", "store-dir", "virtual-store-dir", "workspace-concurrency",
];
#[rustfmt::skip]
const YARN_VALUE_OPTIONS: &[&str] = &[
    "cache-folder", "cwd", "global-folder", "https-proxy", "link-folder", "mode",
    "modules-folder", "mutex", "network-concurrency", "network-timeout", "otp",
    "preferred-cache-folder", "proxy", "registry", "use-yarnrc",
];
#[rustfmt::skip]
const BUN_VALUE_OPTIONS: &[&str] = &[
    "F", "backend", "ca", "cache-dir", "cafile", "concurrent-scripts", "cwd", "filter", "linker",
    "network-concurrency", "omit", "registry",
];

/// `cleanInstall` to `clean-install`
fn kebab_case(command: &str) -> String {
    let mut kebab = String::with_capacity(command.len());
    for c in command.chars() {
        if c.is_ascii_uppercase() {
            kebab.push('-');
        }
        kebab.push(c.to_ascii_lowercase());
    }
    kebab
}

// MARK: Options

/// An option's name and whether it is negated, read the way npm does: after any
/// number of dashes, and `no-` prefixes that each negate it.
fn option_name(option: &str) -> (&str, bool) {
    let option = option.trim_start_matches('-');
    let mut name = option.split('=').next().unwrap_or_default();
    let mut is_negated = false;
    while name
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("no-"))
    {
        name = &name[3..];
        is_negated = !is_negated;
    }
    (name, is_negated)
}

/// npm reads `-gD` as `-g -D`. Returns the letters, or nothing if `name` isn't
/// such a combination.
fn combined_shorthands(name: &str) -> &str {
    let is_shorthand = |c| "?BCDEHLOPSacdfghlmnpqsvwy".contains(c);
    if name.len() > 1 && name.chars().all(is_shorthand) {
        name
    } else {
        ""
    }
}

/// npm accepts unambiguous abbreviations of option names. No other option starts
/// with "ig".
fn is_ignore_scripts(name: &str) -> bool {
    name.len() >= 2 && "ignore-scripts".starts_with(name)
}

fn is_location(name: &str) -> bool {
    matches!(name, "global" | "g" | "C" | "L")
        // The shortest unambiguous abbreviations have five letters.
        || name.len() >= 5 && ("prefix".starts_with(name) || "location".starts_with(name))
        || combined_shorthands(name).contains(['g', 'C', 'L'])
}

// MARK: Package specs

/// A package given on the command line, such as `left-pad@^1.0.0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSpec {
    /// The argument as it was given.
    pub raw: String,
    /// The package in the registry. `None` for anything else, such as a path, a
    /// URL or a git repository.
    pub name: Option<String>,
    /// The version, range or tag, if there is one.
    pub version: Option<String>,
    /// The name it is installed as, if that was given as `alias@npm:name`.
    pub alias: Option<String>,
}

impl PackageSpec {
    pub fn parse(spec: &str) -> Self {
        let aliased = split_descriptor(spec)
            .filter(|(alias, _)| is_package_name(alias))
            .and_then(|(alias, reference)| Some((alias, alias_target(reference)?)));
        let (alias, target) = match (alias_target(spec), aliased) {
            (Some(target), _) => (None, target),
            (None, Some((alias, target))) => (Some(alias), target),
            (None, None) => (None, spec),
        };
        let (name, version) = registry_target(target).unzip();
        Self {
            raw: spec.to_owned(),
            name: name.map(str::to_owned),
            version: version
                .filter(|version| !version.is_empty())
                .map(str::to_owned),
            alias: alias.map(str::to_owned),
        }
    }
}

/// What follows `npm:`.
fn alias_target(reference: &str) -> Option<&str> {
    let (protocol, target) = reference.split_at_checked(4)?;
    protocol.eq_ignore_ascii_case("npm:").then_some(target)
}

/// Split `name@version` of a package in the registry. The version may be empty.
fn registry_target(target: &str) -> Option<(&str, &str)> {
    let (name, version) = split_descriptor(target).unwrap_or((target, ""));
    let is_tarball = |text: &str| {
        let text = text.to_ascii_lowercase();
        [".tgz", ".tar.gz", ".tar"]
            .iter()
            .any(|extension| text.ends_with(extension))
    };
    let is_elsewhere = version.contains([':', '/', '\\'])
        || version.starts_with('.')
        || is_tarball(name)
        || is_tarball(version);
    (is_package_name(name) && !is_elsewhere).then_some((name, version))
}

// MARK: Intent

#[derive(Debug, Clone, PartialEq, Eq)]
enum Argument {
    /// An option, followed by its value if that is a separate argument.
    Option(Vec<String>),
    Positional(String),
    /// `--`, after which everything is positional.
    Separator,
}

fn parse_arguments(manager: PackageManager, arguments: &[String]) -> Vec<Argument> {
    let mut parsed = Vec::new();
    let mut rest = arguments.iter().peekable();
    while let Some(argument) = rest.next() {
        if argument == "--" {
            parsed.push(Argument::Separator);
            parsed.extend(rest.cloned().map(Argument::Positional));
            break;
        }
        if !argument.starts_with('-') || argument == "-" {
            parsed.push(Argument::Positional(argument.clone()));
            continue;
        }
        let mut option = vec![argument.clone()];
        option.extend(
            rest.next_if(|next| manager.takes_value(argument, next))
                .cloned(),
        );
        parsed.push(Argument::Option(option));
    }
    parsed
}

/// A command that installs packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallIntent {
    manager: PackageManager,
    argv: Vec<String>,
    /// As given, or `install` if that is implied.
    subcommand: String,
    /// The full name of `subcommand`.
    command: &'static str,
    /// Options in front of the subcommand.
    leading: Vec<Argument>,
    /// Everything after the subcommand.
    arguments: Vec<Argument>,
}

/// Detects an install from the arguments of a command, starting with the
/// executable. `None` if the command doesn't install anything.
///
/// Doesn't look inside of other commands, such as `sh -c "npm install"`.
pub fn parse_install_intent<S: AsRef<str>>(argv: &[S]) -> Option<InstallIntent> {
    let argv: Vec<String> = argv.iter().map(|arg| arg.as_ref().to_owned()).collect();
    let (executable, rest) = argv.split_first()?;
    let manager = PackageManager::from_executable(executable)?;

    let mut leading = parse_arguments(manager, rest);
    let position = leading
        .iter()
        .position(|argument| matches!(argument, Argument::Positional(_)));
    let mut arguments = match position {
        Some(position) => leading.split_off(position),
        // yarn installs if it isn't given a command.
        None if manager == PackageManager::Yarn => {
            let is_informational =
                |arg: &String| matches!(arg.as_str(), "--version" | "-v" | "--help" | "-h");
            if rest.iter().any(is_informational) {
                return None;
            }
            return Some(InstallIntent {
                manager,
                subcommand: "install".to_owned(),
                command: "install",
                leading: Vec::new(),
                arguments: leading,
                argv,
            });
        }
        None => return None,
    };
    let Argument::Positional(subcommand) = arguments.remove(0) else {
        return None;
    };
    let command = manager.install_command(&subcommand)?;
    // `npm -- install` works too. Keep options that follow the subcommand from
    // becoming packages.
    if leading.last() == Some(&Argument::Separator) {
        leading.pop();
        arguments.insert(0, Argument::Separator);
    }
    Some(InstallIntent {
        manager,
        subcommand,
        command,
        leading,
        arguments,
        argv,
    })
}

impl InstallIntent {
    pub fn package_manager(&self) -> PackageManager {
        self.manager
    }

    /// The subcommand as it was given, or `install` for a bare `yarn`.
    pub fn subcommand(&self) -> &str {
        &self.subcommand
    }

    /// The whole command, exactly as it was given.
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// Packages given on the command line. Empty for a plain `npm install`.
    pub fn packages(&self) -> Vec<PackageSpec> {
        self.arguments
            .iter()
            .filter_map(|argument| match argument {
                Argument::Positional(spec) => Some(PackageSpec::parse(spec)),
                _ => None,
            })
            .collect()
    }

    /// Options given on the command line, including their values.
    pub fn options(&self) -> Vec<&str> {
        self.option_groups().flatten().map(String::as_str).collect()
    }

    /// Only npm installs can be audited before package code runs. The others
    /// don't all have `--ignore-scripts`, or read its `=true` as a package.
    pub fn supports_audit(&self) -> bool {
        self.manager == PackageManager::Npm
    }

    // MARK: Commands

    /// Installs the requested packages without running any of their code. `None`
    /// unless [`Self::supports_audit`].
    ///
    /// Our `--ignore-scripts` directly follows the subcommand, where no option
    /// can consume it as a value. npm uses the last occurrence, so the user's
    /// own ones are replaced too. Everything else is passed on unchanged, except
    /// that subcommands which also run tests are replaced by ones that don't.
    pub fn fetch_command(&self) -> Option<Vec<String>> {
        if !self.supports_audit() {
            return None;
        }
        let subcommand = match self.command {
            "install-test" | "it" => "install",
            "install-ci-test" | "cit" | "clean-install-test" | "sit" => "ci",
            _ => &self.subcommand,
        };
        let mut command = vec![self.argv[0].clone()];
        push_without_scripts(&mut command, &self.leading);
        command.extend([subcommand.to_owned(), IGNORE_SCRIPTS.to_owned()]);
        push_without_scripts(&mut command, &self.arguments);
        Some(command)
    }

    /// Runs the scripts that the fetch skipped. Covers the whole tree, because
    /// dependencies of the requested packages can have scripts too. `None`
    /// unless [`Self::supports_audit`].
    pub fn rebuild_command(&self) -> Option<Vec<String>> {
        self.supports_audit()
            .then(|| vec![self.argv[0].clone(), "rebuild".to_owned()])
    }

    /// Runs the tests of `npm install-test` and `npm install-ci-test`, which
    /// have to wait for the audit. `None` for other installs.
    pub fn test_command(&self) -> Option<Vec<String>> {
        let runs_tests = matches!(
            self.command,
            "install-test" | "it" | "install-ci-test" | "cit" | "clean-install-test" | "sit"
        );
        (self.supports_audit() && runs_tests).then(|| {
            let mut command = vec![self.argv[0].clone(), "test".to_owned()];
            command.extend(self.option_groups().flatten().cloned());
            command
        })
    }

    // MARK: Options that change the audited flow of npm

    /// False if the user asked for an install that doesn't run scripts.
    pub fn wants_scripts(&self) -> bool {
        !(self.is_enabled(is_ignore_scripts)
            || self.is_enabled(|name| name == "dry-run")
            || self.is_enabled(|name| name == "package-lock-only"))
    }

    /// True if npm may install somewhere other than the current directory, where
    /// an audit of it wouldn't see the packages.
    pub fn targets_other_directory(&self) -> bool {
        self.option_groups()
            .any(|option| is_location(option_name(&option[0]).0))
    }

    // MARK: Private

    fn option_groups(&self) -> impl DoubleEndedIterator<Item = &Vec<String>> {
        self.leading
            .iter()
            .chain(&self.arguments)
            .filter_map(|argument| match argument {
                Argument::Option(option) => Some(option),
                _ => None,
            })
    }

    /// Whether a boolean option is on. The last occurrence counts.
    fn is_enabled(&self, matches: impl Fn(&str) -> bool) -> bool {
        self.option_groups()
            .rev()
            .find(|option| matches(option_name(&option[0]).0))
            .is_some_and(|option| {
                let inline = option[0].split_once('=').map(|(_, value)| value);
                let value = option.get(1).map(String::as_str).or(inline);
                (value != Some("false")) != option_name(&option[0]).1
            })
    }
}

fn push_without_scripts(command: &mut Vec<String>, arguments: &[Argument]) {
    for argument in arguments {
        match argument {
            Argument::Option(option) if is_ignore_scripts(option_name(&option[0]).0) => {
                command.push(IGNORE_SCRIPTS.to_owned());
            }
            Argument::Option(option) => command.extend(option.iter().cloned()),
            Argument::Positional(value) => command.push(value.clone()),
            Argument::Separator => command.push("--".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn intent(argv: &[&str]) -> InstallIntent {
        parse_install_intent(argv).unwrap_or_else(|| panic!("no install: {argv:?}"))
    }

    fn npm_install(arguments: &[&str]) -> InstallIntent {
        intent(&[&["npm", "install"], arguments].concat())
    }

    fn raw_packages(intent: &InstallIntent) -> Vec<String> {
        intent.packages().into_iter().map(|p| p.raw).collect()
    }

    // MARK: Detection

    #[test]
    fn detects_installs_of_every_package_manager() {
        for (argv, manager, subcommand) in [
            (&["npm", "install"][..], PackageManager::Npm, "install"),
            (&["/usr/bin/npm", "ci"], PackageManager::Npm, "ci"),
            (&["pnpm", "add", "a"], PackageManager::Pnpm, "add"),
            (&["pnpm", "--filter", "web", "i"], PackageManager::Pnpm, "i"),
            (&["yarn", "add", "a"], PackageManager::Yarn, "add"),
            (
                &["yarn", "--cwd", "web", "install"],
                PackageManager::Yarn,
                "install",
            ),
            (&["bun", "a", "b"], PackageManager::Bun, "a"),
            (&["bun", "install"], PackageManager::Bun, "install"),
        ] {
            let intent = intent(argv);
            assert_eq!(intent.package_manager(), manager, "{argv:?}");
            assert_eq!(intent.subcommand(), subcommand, "{argv:?}");
            assert_eq!(intent.argv(), argv);
            assert_eq!(intent.supports_audit(), manager == PackageManager::Npm);
        }
    }

    #[test]
    fn ignores_other_commands() {
        for argv in [
            &[][..],
            &[""],
            &["npm"],
            &["npm", "--global"],
            &["npm", "test"],
            &["npm", "run", "install"],
            &["npm", "uninstall", "a"],
            // Aliases of `config` and `search`, not abbreviations.
            &["npm", "c", "get", "registry"],
            &["npm", "s", "left-pad"],
            // `install` is a value here.
            &["npm", "--loglevel", "install"],
            &["node", "install"],
            &["pnpm", "test"],
            &["pnpm", "upd"],
            &["bun", "run", "install"],
            &["yarn", "test"],
            &["yarn", "--version"],
            &["yarn", "-h"],
        ] {
            assert_eq!(parse_install_intent(argv), None, "{argv:?}");
        }
    }

    #[test]
    fn detects_npm_aliases_and_abbreviations() {
        for command in NPM_COMMANDS {
            assert!(parse_install_intent(&["npm", command]).is_some());
        }
        for (command, full) in [
            ("upd", "update"),
            ("cleanInstall", "clean-install"),
            ("install-t", "install-test"),
            ("si", "sit"),
        ] {
            assert_eq!(intent(&["npm", command]).command, full);
        }
        // Ambiguous, so npm rejects it.
        assert_eq!(parse_install_intent(&["npm", "clean-i"]), None);
    }

    #[test]
    fn bare_yarn_is_an_install() {
        for argv in [
            &["yarn"][..],
            &["yarn", "--frozen-lockfile"],
            &["yarn", "--cwd", "web"],
        ] {
            let intent = intent(argv);
            assert_eq!(intent.subcommand(), "install");
            assert_eq!(intent.argv(), argv);
            assert_eq!(intent.options(), argv[1..]);
        }
    }

    #[test]
    fn only_options_with_values_consume_arguments() {
        // --install-links and options npm doesn't know are booleans.
        let intent = npm_install(&[
            "--loglevel",
            "verbose",
            "--install-links",
            "a",
            "--unknown",
            "b",
            "--save",
            "false",
            "--tag=next",
            "c",
            "--no-tag",
            "d",
            "--color",
            "always",
            "-Dw",
            "packages/app",
            "--",
            "-e",
        ]);
        assert_eq!(raw_packages(&intent), ["a", "b", "c", "d", "-e"]);
        assert_eq!(
            intent.options(),
            [
                "--loglevel",
                "verbose",
                "--install-links",
                "--unknown",
                "--save",
                "false",
                "--tag=next",
                "--no-tag",
                "--color",
                "always",
                "-Dw",
                "packages/app",
            ]
        );
    }

    // MARK: Package specs

    #[test]
    fn package_specs() {
        for (spec, name, version, alias) in [
            ("left-pad", "left-pad", None, None),
            ("left-pad@", "left-pad", None, None),
            ("left-pad@1.0.0", "left-pad", Some("1.0.0"), None),
            ("left-pad@>=1 <2", "left-pad", Some(">=1 <2"), None),
            ("@scope/pkg", "@scope/pkg", None, None),
            ("@scope/pkg@next", "@scope/pkg", Some("next"), None),
            ("npm:real@4.0.0", "real", Some("4.0.0"), None),
            ("npm:@scope/real", "@scope/real", None, None),
            ("a@npm:real@4.0.0", "real", Some("4.0.0"), Some("a")),
            ("a@npm:real", "real", None, Some("a")),
            ("a@NPM:real@^4", "real", Some("^4"), Some("a")),
            (
                "@my/a@npm:@scope/real@^4.0.0",
                "@scope/real",
                Some("^4.0.0"),
                Some("@my/a"),
            ),
        ] {
            assert_eq!(
                PackageSpec::parse(spec),
                PackageSpec {
                    raw: spec.to_owned(),
                    name: Some(name.to_owned()),
                    version: version.map(str::to_owned),
                    alias: alias.map(str::to_owned),
                }
            );
        }
    }

    #[test]
    fn specs_from_elsewhere_have_no_name() {
        for spec in [
            "",
            ".",
            "./left-pad",
            "../left-pad@npm:real",
            "/tmp/left-pad",
            "left-pad.tgz",
            "left-pad@left-pad-1.0.0.TGZ",
            "left-pad@./left-pad",
            "left-pad@file:left-pad",
            "evil/left-pad",
            "left-pad@evil/left-pad",
            "github:evil/left-pad",
            "git+ssh://git@github.com/evil/left-pad.git",
            "https://evil.com/left-pad.tgz",
            "left-pad@https://evil.com/left-pad",
            "left-pad@workspace:*",
            "a@npm:npm:real",
            "a@npm:https://evil.com/a.tgz",
            "a@npm:",
        ] {
            let parsed = PackageSpec::parse(spec);
            assert_eq!(parsed.raw, spec);
            assert_eq!((parsed.name, parsed.version), (None, None), "{spec}");
        }
    }

    // MARK: Commands

    #[test]
    fn fetch_command_keeps_arguments_in_order() {
        // Moving "verbose" away from its option would make npm use the next
        // argument, which could be our --ignore-scripts, as the log level.
        let arguments = [
            "--loglevel",
            "verbose",
            "alias@npm:left-pad@1.0.0",
            "--unknown",
            "@scope/pkg;touch /tmp/pwn",
            "",
            "--registry",
            "https://registry.npmjs.org/?q=a b",
            "-D",
            "--",
            "-x",
            "--ignore-scripts=false",
        ];
        let command = npm_install(&arguments).fetch_command().unwrap();
        assert_eq!(command[..3], ["npm", "install", IGNORE_SCRIPTS]);
        assert_eq!(command[3..], arguments);
    }

    #[test]
    fn fetch_command_keeps_what_precedes_the_subcommand() {
        let intent = intent(&[
            "/opt/bin/npm",
            "--ignore-scripts=false",
            "--loglevel",
            "silent",
            "upd",
            "a",
        ]);
        assert_eq!(
            intent.fetch_command().unwrap(),
            [
                "/opt/bin/npm",
                IGNORE_SCRIPTS,
                "--loglevel",
                "silent",
                "upd",
                IGNORE_SCRIPTS,
                "a",
            ]
        );
    }

    #[test]
    fn separator_cannot_turn_our_flag_into_a_package() {
        let intent = intent(&["npm", "-D", "--", "install", "-x"]);
        assert_eq!(
            intent.fetch_command().unwrap(),
            ["npm", "-D", "install", IGNORE_SCRIPTS, "--", "-x"]
        );
        assert_eq!(raw_packages(&intent), ["-x"]);
    }

    #[test]
    fn fetch_command_overrides_every_ignore_scripts_setting() {
        for setting in [
            &["--ignore-scripts=false"][..],
            &["--ignore-scripts", "false"],
            &["--no-ignore-scripts"],
            &["--ignore-scr=false"],
            &["-ignore-scripts=false"],
            &["--NO-ignore-scripts"],
        ] {
            // After an option that takes a value, where it is easily missed.
            let intent = npm_install(&[&["--tag"], setting, &["a"]].concat());
            assert_eq!(
                intent.fetch_command().unwrap(),
                [
                    "npm",
                    "install",
                    IGNORE_SCRIPTS,
                    "--tag",
                    IGNORE_SCRIPTS,
                    "a"
                ],
                "{setting:?}"
            );
            assert!(intent.wants_scripts(), "{setting:?}");
        }
    }

    #[test]
    fn tests_are_not_run_by_the_fetch() {
        for command in ["it", "install-test", "installTest", "install-t"] {
            let intent = intent(&["npm", command, "left-pad", "-w", "app"]);
            assert_eq!(
                intent.fetch_command().unwrap(),
                ["npm", "install", IGNORE_SCRIPTS, "left-pad", "-w", "app"]
            );
            assert_eq!(intent.test_command().unwrap(), ["npm", "test", "-w", "app"]);
        }
        for command in ["cit", "sit", "install-ci-test", "clean-install-test"] {
            let intent = intent(&["npm", command]);
            assert_eq!(
                intent.fetch_command().unwrap(),
                ["npm", "ci", IGNORE_SCRIPTS]
            );
            assert_eq!(intent.test_command().unwrap(), ["npm", "test"]);
        }
        assert_eq!(npm_install(&[]).test_command(), None);
    }

    #[test]
    fn rebuild_covers_the_whole_tree() {
        assert_eq!(
            npm_install(&["left-pad"]).rebuild_command().unwrap(),
            ["npm", "rebuild"]
        );
    }

    #[test]
    fn commands_of_other_package_managers_are_not_rewritten() {
        for argv in [
            &["pnpm", "it"][..],
            &["yarn", "add", "a"],
            &["bun", "install"],
        ] {
            let intent = intent(argv);
            assert_eq!(intent.fetch_command(), None);
            assert_eq!(intent.rebuild_command(), None);
            assert_eq!(intent.test_command(), None);
        }
    }

    // MARK: Options

    #[test]
    fn wants_scripts_unless_opted_out() {
        for options in [
            &[][..],
            &["--no-dry-run"],
            &["--ignore-scripts", "--no-ignore-scripts"],
            &["--", "--ignore-scripts"],
        ] {
            assert!(npm_install(options).wants_scripts(), "{options:?}");
        }
        for options in [
            &["--ignore-scripts"][..],
            &["--ignore-scripts=true"],
            &["--ignore-scripts", "true"],
            &["--no-ignore-scripts=false"],
            // The last one counts.
            &["--ignore-scripts=false", "--ignore-scripts"],
            &["--dry-run"],
            &["--package-lock-only"],
        ] {
            assert!(!npm_install(options).wants_scripts(), "{options:?}");
        }
        assert!(!intent(&["npm", "--ignore-scripts", "ci"]).wants_scripts());
    }

    #[test]
    fn recognizes_installs_into_other_directories() {
        for options in [&[][..], &["-D"], &["--globalconfig", "x"], &["--", "-g"]] {
            assert!(
                !npm_install(options).targets_other_directory(),
                "{options:?}"
            );
        }
        for options in [
            &["--prefix", "/tmp/x"][..],
            &["--prefix=/tmp/x"],
            &["--prefi=/tmp/x"],
            &["-C", "/tmp/x"],
            &["-g"],
            &["-fg"],
            &["--global"],
            &["--location=global"],
        ] {
            assert!(
                npm_install(options).targets_other_directory(),
                "{options:?}"
            );
        }
        assert!(intent(&["npm", "-g", "install", "a"]).targets_other_directory());
    }
}
