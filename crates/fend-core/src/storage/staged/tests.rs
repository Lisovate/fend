use super::super::test_dir::TestDir;
use super::*;
use std::fs;
use std::os::unix::fs::symlink;

struct Fixture {
    root: TestDir,
    workspace: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = TestDir::new();
        let workspace = root.path().join("project");
        fs::create_dir(&workspace).unwrap();
        Self { root, workspace }
    }

    fn guest(&self) -> Guest {
        Guest {
            collector: ExportCollector::new(&self.root.path().join("home")).unwrap(),
            entries: 0,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.workspace.join(name)
    }

    fn dir(&self, name: &str) {
        fs::create_dir(self.path(name)).unwrap();
        set_mode(&self.path(name), 0o755);
    }

    fn file(&self, name: &str, content: &str) {
        fs::write(self.path(name), content).unwrap();
        set_mode(&self.path(name), 0o644);
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.path(name)).unwrap()
    }

    /// Everything below the workspace, sorted.
    fn names(&self) -> Vec<String> {
        fn visit(dir: &Path, root: &Path, names: &mut Vec<String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.path().strip_prefix(root).unwrap().to_owned();
                names.push(name.to_str().unwrap().to_string());
                if entry.file_type().unwrap().is_dir() {
                    visit(&entry.path(), root, names);
                }
            }
        }
        let mut names = Vec::new();
        visit(&self.workspace, &self.workspace, &mut names);
        names.sort();
        names
    }

    /// Apply what `guest` sent. Checks that a diff reports the same changes, and
    /// that nothing is left to do afterwards except for what is blocked.
    fn apply(&self, guest: Guest) -> Vec<String> {
        let export = guest.finish();
        let before = self.names();
        let announced = render(export.diff(&self.workspace).unwrap());
        assert_eq!(self.names(), before);
        let applied = render(export.apply(&self.workspace).unwrap());
        assert_eq!(applied, announced);
        let left = render(export.diff(&self.workspace).unwrap());
        assert!(left.iter().all(|c| c.starts_with("blocked")), "{left:?}");
        applied
    }
}

/// Sends an export like the guest agent, but whatever it is told to.
struct Guest {
    collector: ExportCollector,
    entries: usize,
}

impl Guest {
    fn send(mut self, message: ExportMessage) -> Self {
        assert!(!self.collector.message(message).unwrap());
        self.entries += 1;
        self
    }

    fn file(self, path: &str, mode: u32, content: &str) -> Self {
        let mut guest = self.send(file(path, mode, content.len() as u64));
        for part in content.as_bytes().chunks(3) {
            guest.collector.data(part).unwrap();
        }
        guest
    }

    fn dir(self, path: &str, mode: u32) -> Self {
        self.send(dir(path, mode, false))
    }

    fn opaque(self, path: &str) -> Self {
        self.send(dir(path, 0o755, true))
    }

    fn link(self, path: &str, target: &str) -> Self {
        self.send(link(path, target))
    }

    fn whiteout(self, path: &str) -> Self {
        self.send(ExportMessage::Whiteout { path: path.into() })
    }

    fn unsupported(self, path: &str, reason: &str) -> Self {
        self.send(ExportMessage::Unsupported {
            path: path.into(),
            reason: reason.into(),
        })
    }

    fn finish(mut self) -> StagedExport {
        let entries = self.entries;
        assert!(self.collector.message(end(entries)).unwrap());
        self.collector.finish()
    }

    #[track_caller]
    fn assert_refused(mut self, message: ExportMessage, expected: &str) {
        let error = self.collector.message(message).unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }
}

fn file(path: &str, mode: u32, size: u64) -> ExportMessage {
    ExportMessage::File {
        path: path.into(),
        mode,
        size,
    }
}

fn dir(path: &str, mode: u32, opaque: bool) -> ExportMessage {
    ExportMessage::Directory {
        path: path.into(),
        mode,
        opaque,
    }
}

fn link(path: &str, target: &str) -> ExportMessage {
    ExportMessage::Symlink {
        path: path.into(),
        target: target.into(),
    }
}

fn end(entries: usize) -> ExportMessage {
    ExportMessage::End { entries }
}

/// As `kind path` or `kind path: detail`, sorted.
fn render(changes: Vec<StagedChange>) -> Vec<String> {
    let mut lines: Vec<String> = changes
        .into_iter()
        .map(|change| {
            let kind = change.kind.as_str();
            match change.detail {
                Some(detail) => format!("{kind} {}: {detail}", change.path),
                None => format!("{kind} {}", change.path),
            }
        })
        .collect();
    lines.sort();
    lines
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

#[test]
fn malformed_paths_end_the_export() {
    let fixture = Fixture::new();
    let long_name = "x".repeat(256);
    let long_path = ["x"; 2049].join("/");
    for (path, expected) in [
        ("", "is empty"),
        (long_path.as_str(), "too long"),
        (&long_name, "name that is too long"),
        ("a\0b", "contains a NUL"),
        ("/etc/passwd", "is absolute"),
        ("..", "not a plain path"),
        ("known/../../x", "not a plain path"),
        ("./a", "not a plain path"),
        ("known//a", "not a plain path"),
        ("known/", "not a plain path"),
        ("unknown/a", "not in a known directory"),
        ("link/a", "not in a known directory"),
        ("file/a", "not in a known directory"),
        ("known", "occurs twice"),
        ("link", "occurs twice"),
    ] {
        let guest = fixture
            .guest()
            .dir("known", 0o755)
            .link("link", "known")
            .file("file", 0o644, "");
        guest.assert_refused(dir(path, 0o755, false), expected);
    }
}

#[test]
fn malformed_entries_end_the_export() {
    let fixture = Fixture::new();
    let long = "x".repeat(MAX_PATH_LEN + 1);
    for target in ["", "a\0b", &long] {
        let guest = fixture.guest();
        guest.assert_refused(link("a", target), "invalid target");
    }
    let unsupported = ExportMessage::Unsupported {
        path: "a".into(),
        reason: long,
    };
    fixture.guest().assert_refused(unsupported, "reason");

    let guest = fixture.guest().dir("a", 0o755);
    guest.assert_refused(end(2), "entries are missing");
    let error = ExportMessage::Error {
        message: "disk is broken".into(),
    };
    fixture.guest().assert_refused(error, "disk is broken");
}

#[test]
fn files_have_the_announced_size() {
    let fixture = Fixture::new();
    let guest = fixture.guest().send(file("a", 0o644, 3));
    guest.assert_refused(end(1), "incomplete");

    let mut guest = fixture.guest().send(file("a", 0o644, 3));
    guest.collector.data(b"ab").unwrap();
    for data in [b"cd".as_slice(), b""] {
        let error = guest.collector.data(data).unwrap_err().to_string();
        assert!(error.contains("another size"), "{error}");
    }
    let error = fixture.guest().collector.data(b"x").unwrap_err();
    assert!(error.to_string().contains("another size"), "{error}");
}

#[test]
fn exports_are_bounded() {
    let fixture = Fixture::new();
    let guest = fixture.guest().file("a", 0o644, "content");
    for size in [MAX_CONTENT_BYTES, u64::MAX] {
        let guest = Guest {
            collector: ExportCollector {
                spooled: 1,
                ..fixture.guest().collector
            },
            entries: 0,
        };
        guest.assert_refused(file("b", 0o644, size), "more than 4096 MiB");
    }
    drop(guest);

    let mut guest = fixture.guest();
    for index in 0..MAX_ENTRIES {
        guest = guest.whiteout(&index.to_string());
    }
    guest.assert_refused(dir("a", 0o755, false), "more than 200000");

    let mut guest = fixture.guest();
    guest.collector.text_bytes = MAX_TEXT_BYTES - 4;
    guest = guest.link("a", "abc");
    guest.assert_refused(dir("b", 0o755, false), "names are too long");
}

#[test]
fn spooled_content_is_private_and_leaves_nothing_behind() {
    let fixture = Fixture::new();
    let guest = fixture.guest().file("a", 0o644, "secret");
    let spool = fixture.root.path().join("home").join(SPOOL_DIR);
    assert_eq!(mode(&spool), 0o700);
    assert!(fs::read_dir(&spool).unwrap().next().is_none());
    drop(guest);
}

#[test]
fn all_kinds_of_changes_are_applied() {
    let fixture = Fixture::new();
    fixture.dir("src");
    fixture.dir("old");
    fixture.file("old/file", "x");
    fixture.file("src/changed", "before");
    fixture.file("src/longer", "abc");
    fixture.file("src/mode", "same");
    fixture.file("src/same", "same");
    fixture.file("src/gone", "x");
    let guest = fixture
        .guest()
        .dir("src", 0o755)
        .file("src/changed", 0o644, "after!")
        .file("src/longer", 0o644, "abcdef")
        .file("src/mode", 0o755, "same")
        .file("src/same", 0o644, "same")
        .file("src/new", 0o600, "new")
        .link("src/link", "new")
        .whiteout("src/gone")
        .whiteout("src/never-was-there")
        .whiteout("old")
        .dir("empty", 0o700)
        .dir("read-only", 0o555)
        .file("read-only/file", 0o444, "x");

    assert_eq!(
        fixture.apply(guest),
        [
            "added empty: directory",
            "added read-only/file",
            "added read-only: directory",
            "added src/new",
            "deleted old: directory",
            "deleted src/gone",
            "modified src/changed",
            "modified src/longer",
            "modified src/mode: mode 644 -> 755",
            "symlink src/link: -> new",
        ]
    );
    assert_eq!(
        fixture.names(),
        [
            "empty",
            "read-only",
            "read-only/file",
            "src",
            "src/changed",
            "src/link",
            "src/longer",
            "src/mode",
            "src/new",
            "src/same",
        ]
    );
    assert_eq!(fixture.read("src/changed"), "after!");
    assert_eq!(fixture.read("src/longer"), "abcdef");
    assert_eq!(fixture.read("src/link"), "new");
    for (name, expected) in [
        ("empty", 0o700),
        ("read-only", 0o555),
        ("read-only/file", 0o444),
        ("src/mode", 0o755),
        ("src/new", 0o600),
    ] {
        assert_eq!(mode(&fixture.path(name)), expected, "{name}");
    }
    // Or it cannot be deleted.
    set_mode(&fixture.path("read-only"), 0o755);
}

#[test]
fn everything_can_replace_everything() {
    let fixture = Fixture::new();
    for name in ["dir-to-file", "dir-to-link"] {
        fixture.dir(name);
        fixture.file(&format!("{name}/x"), "x");
    }
    fixture.file("file-to-dir", "x");
    fixture.file("file-to-link", "x");
    symlink("/etc", fixture.path("link-to-dir")).unwrap();
    symlink("/etc/passwd", fixture.path("link-to-file")).unwrap();
    symlink("a", fixture.path("link-to-link")).unwrap();
    symlink("a", fixture.path("same-link")).unwrap();
    let guest = fixture
        .guest()
        .file("dir-to-file", 0o644, "new")
        .link("dir-to-link", "x")
        .dir("file-to-dir", 0o755)
        .file("file-to-dir/x", 0o644, "new")
        .link("file-to-link", "x")
        .dir("link-to-dir", 0o755)
        .file("link-to-dir/x", 0o644, "new")
        .file("link-to-file", 0o644, "new")
        .link("link-to-link", "b")
        .link("same-link", "a");

    assert_eq!(
        fixture.apply(guest),
        [
            "added file-to-dir/x",
            "added link-to-dir/x",
            "modified dir-to-file: replaces a directory",
            "modified file-to-dir: directory, replaces a file",
            "modified link-to-dir: directory, replaces a symlink",
            "modified link-to-file: replaces a symlink",
            "symlink dir-to-link: -> x, replaces a directory",
            "symlink file-to-link: -> x, replaces a file",
            "symlink link-to-link: -> b, replaces a symlink",
        ]
    );
    for name in [
        "dir-to-file",
        "file-to-dir/x",
        "link-to-dir/x",
        "link-to-file",
    ] {
        assert_eq!(fixture.read(name), "new", "{name}");
    }
    let target = fs::read_link(fixture.path("link-to-link")).unwrap();
    assert_eq!(target, Path::new("b"));
}

#[test]
fn opaque_directories_hide_what_was_there() {
    let fixture = Fixture::new();
    for dir in ["d", "d/sub", "d/gone", "merged"] {
        fixture.dir(dir);
        fixture.file(&format!("{dir}/old"), "x");
        fixture.file(&format!("{dir}/kept"), "x");
    }
    let guest = fixture
        .guest()
        .opaque("d")
        .file("d/kept", 0o644, "new")
        // Everything above is hidden, so this is too.
        .dir("d/sub", 0o755)
        .file("d/sub/kept", 0o644, "x")
        .dir("merged", 0o755)
        .file("merged/kept", 0o644, "new");

    assert_eq!(
        fixture.apply(guest),
        [
            "deleted d/gone",
            "deleted d/old",
            "deleted d/sub/old",
            "modified d/kept",
            "modified merged/kept",
        ]
    );
    assert!(fixture.path("merged/old").exists());
}

#[test]
fn modes_of_directories_can_change() {
    let fixture = Fixture::new();
    fixture.dir("d");
    let guest = fixture
        .guest()
        .dir("d", 0o1500)
        .file("d/file", 0o644, "inside");
    assert_eq!(
        fixture.apply(guest),
        ["added d/file", "modified d: directory, mode 755 -> 500"]
    );
    assert_eq!(mode(&fixture.path("d")), 0o500);
    set_mode(&fixture.path("d"), 0o755);
}

#[test]
fn setuid_setgid_and_sticky_bits_are_removed() {
    let fixture = Fixture::new();
    fixture.file("existing", "x");
    let guest = fixture
        .guest()
        .file("suid", 0o104755, "x")
        .file("existing", 0o102755, "x")
        .dir("d", 0o47777);
    fixture.apply(guest);
    assert_eq!(mode(&fixture.path("suid")), 0o755);
    assert_eq!(mode(&fixture.path("existing")), 0o755);
    // A directory can inherit setgid from the workspace.
    assert_eq!(mode(&fixture.path("d")) & 0o5777, 0o777);
}

#[test]
fn symlinks_must_stay_in_the_workspace() {
    let fixture = Fixture::new();
    for (path, target, expected) in [
        ("a", "b", None),
        ("a", "./b//c/", None),
        ("d/a", "../b", None),
        ("d/a", "..", None),
        ("a", "/etc/passwd", Some("absolute path")),
        ("a", "..", Some("out of the workspace")),
        ("d/a", "../../b", Some("out of the workspace")),
        ("d/a", ".././../b", Some("out of the workspace")),
        ("d/a", "b/../../..", Some("after a name")),
        ("a", "b/..", Some("after a name")),
        ("a", ".git/config", Some("protected file")),
        ("d/a", "../.GIT", Some("protected file")),
        ("a", ".fend.toml", Some("protected file")),
        ("a", "d/.g\u{200c}it", Some("protected file")),
    ] {
        let guest = fixture.guest().dir("d", 0o755).link(path, target);
        let changes = guest.finish().diff(&fixture.workspace).unwrap();
        let change = changes.last().unwrap();
        match expected {
            None => assert_eq!(change.kind, ChangeKind::Symlink, "{path} -> {target}"),
            Some(expected) => {
                assert_eq!(change.kind, ChangeKind::Blocked, "{path} -> {target}");
                let detail = change.detail.as_deref().unwrap();
                assert!(detail.contains(expected), "{detail}");
            }
        }
    }

    let guest = fixture.guest().link("a", "/etc/passwd").link("b", "c");
    fixture.apply(guest);
    assert_eq!(fixture.names(), ["b"]);
}

#[test]
fn protected_files_are_always_blocked() {
    let fixture = Fixture::new();
    fixture.dir(".git");
    fixture.file(".git/config", "mine");
    let guest = fixture
        .guest()
        .dir(".git", 0o755)
        .file(".git/config", 0o644, "evil")
        .dir(".git/hooks", 0o755)
        .file(".git/hooks/pre-commit", 0o755, "evil")
        .file(".fend.toml", 0o644, "evil")
        .dir(".Git", 0o755)
        .link(".FEND.toml", "good")
        .dir("module", 0o755)
        .file("module/.git", 0o644, "gitdir: ../good")
        .file("module/.g\u{200d}it", 0o644, "evil")
        .file("module/.gitignore", 0o644, "good")
        .file("good", 0o644, "good");

    let changes = fixture.apply(guest);
    let (blocked, others): (Vec<_>, Vec<_>) =
        changes.iter().partition(|c| c.starts_with("blocked "));
    assert_eq!(
        others,
        [
            "added good",
            "added module/.gitignore",
            "added module: directory"
        ]
    );
    // What is below a blocked directory is not reported again.
    assert_eq!(blocked.len(), 6, "{blocked:?}");
    assert!(blocked.iter().all(|c| c.contains("never taken")));
    assert_eq!(
        fixture.names(),
        [".git", ".git/config", "good", "module", "module/.gitignore"]
    );
    assert_eq!(fixture.read(".git/config"), "mine");
}

#[test]
fn protected_files_are_never_deleted() {
    let fixture = Fixture::new();
    fixture.dir(".git");
    fixture.file(".fend.toml", "mine");
    for dir in ["gone", "file", "link", "opaque", "opaque/sub"] {
        fixture.dir(dir);
    }
    for dir in ["gone", "file", "link", "opaque/sub"] {
        fixture.dir(&format!("{dir}/module"));
        fixture.dir(&format!("{dir}/module/.git"));
    }
    let before = fixture.names();
    let guest = fixture
        .guest()
        .whiteout(".git")
        .whiteout(".fend.toml")
        .whiteout("gone")
        .file("file", 0o644, "x")
        .link("link", "x")
        .opaque("opaque");

    assert_eq!(
        fixture.apply(guest),
        [
            "blocked .fend.toml: .fend.toml is never taken from a sandbox",
            "blocked .git: .git is never taken from a sandbox",
            "blocked file: would delete file/module/.git",
            "blocked gone: would delete gone/module/.git",
            "blocked link: would delete link/module/.git",
            "blocked opaque/sub: would delete opaque/sub/module/.git",
        ]
    );
    assert_eq!(fixture.names(), before);
}

#[test]
fn symlinks_in_the_workspace_are_not_followed() {
    let fixture = Fixture::new();
    let outside = fixture.root.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("file"), "mine").unwrap();
    for name in ["dir", "gone", "opaque"] {
        symlink(&outside, fixture.path(name)).unwrap();
    }
    symlink(outside.join("file"), fixture.path("file")).unwrap();
    let guest = fixture
        .guest()
        .dir("dir", 0o755)
        .file("dir/file", 0o644, "guest")
        .whiteout("dir/other")
        .whiteout("gone")
        .opaque("opaque")
        .file("file", 0o644, "guest");
    fixture.apply(guest);

    assert_eq!(fixture.names(), ["dir", "dir/file", "file", "opaque"]);
    assert_eq!(fixture.read("file"), "guest");
    let kept: Vec<_> = fs::read_dir(&outside).unwrap().collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(fs::read(outside.join("file")).unwrap(), b"mine");
}

#[test]
fn what_the_guest_cannot_send_is_reported() {
    let fixture = Fixture::new();
    let guest = fixture
        .guest()
        .unsupported("a\u{fffd}", "its name is not UTF-8")
        // Two such names can look the same.
        .unsupported("a\u{fffd}", "its name is not UTF-8")
        .unsupported("socket", "is a socket");
    assert_eq!(
        fixture.apply(guest),
        [
            "blocked a\u{fffd}: its name is not UTF-8",
            "blocked a\u{fffd}: its name is not UTF-8",
            "blocked socket: is a socket",
        ]
    );
    assert!(fixture.names().is_empty());
}

#[test]
fn a_failure_names_the_file_and_leaves_no_temporary_files() {
    // SAFETY: geteuid() cannot fail and touches no memory.
    if unsafe { libc::geteuid() } == 0 {
        return; // Permissions do not stop root.
    }
    let fixture = Fixture::new();
    fixture.dir("locked");
    set_mode(&fixture.path("locked"), 0o555);
    let export = fixture
        .guest()
        .file("first", 0o644, "x")
        .dir("locked", 0o555)
        .file("locked/second", 0o644, "x")
        .file("third", 0o644, "x")
        .finish();
    let error = export.apply(&fixture.workspace).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let error = error.to_string();
    assert!(error.contains("only applied in part"), "{error}");
    assert!(error.contains("locked/second"), "{error}");
    assert_eq!(fixture.names(), ["first", "locked"]);

    // Doing it again finishes the job.
    set_mode(&fixture.path("locked"), 0o755);
    export.apply(&fixture.workspace).unwrap();
    assert_eq!(
        fixture.names(),
        ["first", "locked", "locked/second", "third"]
    );
    set_mode(&fixture.path("locked"), 0o755);
}

#[test]
fn a_missing_workspace_is_an_error() {
    let fixture = Fixture::new();
    let export = fixture.guest().file("a", 0o644, "x").finish();
    fs::remove_dir(&fixture.workspace).unwrap();
    assert!(export.diff(&fixture.workspace).is_err());
    assert!(export.apply(&fixture.workspace).is_err());
}
