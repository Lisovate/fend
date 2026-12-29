//! Central child reaper for PID 1.
//!
//! As init, fendd inherits every orphan in the VM and has to reap it, but a
//! blanket `waitpid(-1)` would race with `Child::wait()` on its own children.
//! So all reaping happens on one thread, and commands are spawned through
//! [`spawn`], which holds the same lock across fork and registration. A child
//! therefore can't be reaped before it is tracked.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Time between SIGTERM and SIGKILL when cleaning up a command.
const TERMINATE_GRACE: Duration = Duration::from_millis(500);

/// How long to keep re-sending SIGKILL to processes that are still visible.
const KILL_TIMEOUT: Duration = Duration::from_millis(500);

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Exit code reported when a child has no regular exit code.
const NO_EXIT_CODE: i32 = -1;

struct Reaper {
    /// Children that have been spawned but not reaped yet.
    running: Mutex<BTreeMap<libc::pid_t, Arc<ExitSlot>>>,
    spawned: Condvar,
}

#[derive(Default)]
struct ExitSlot {
    code: Mutex<Option<i32>>,
    exited: Condvar,
}

impl ExitSlot {
    fn complete(&self, code: i32) {
        *self.code.lock().unwrap() = Some(code);
        self.exited.notify_all();
    }
}

static REAPER: Reaper = Reaper {
    running: Mutex::new(BTreeMap::new()),
    spawned: Condvar::new(),
};

/// Start reaping. From here on, children must only be created via [`spawn`].
pub fn start() -> io::Result<()> {
    std::thread::Builder::new()
        .name("reaper".to_string())
        .spawn(reap_loop)
        .map(drop)
}

/// Spawn a command and register it with the reaper as one atomic step.
///
/// The returned `Child` is only for taking stdio handles; waiting on it would
/// race with the reaper, so use the `TrackedChild` instead.
pub fn spawn(mut command: Command) -> io::Result<(Child, TrackedChild)> {
    let mut running = REAPER.running.lock().unwrap();
    // On exec failure std waits for the forked child itself. The lock keeps the
    // reaper from stealing that status.
    let child = command.spawn()?;
    let pid = child.id() as libc::pid_t;
    let slot = Arc::new(ExitSlot::default());
    running.insert(pid, slot.clone());
    REAPER.spawned.notify_one();
    Ok((child, TrackedChild { pid, slot }))
}

/// Run `f` while no command can be forked, for setting up descriptors that
/// can't be created close-on-exec atomically.
pub fn without_forks<T>(f: impl FnOnce() -> T) -> T {
    let _running = REAPER.running.lock().unwrap();
    f()
}

fn reap_loop() {
    loop {
        let has_children = wait_for_exit();
        let mut running = REAPER.running.lock().unwrap();
        reap_exited(&mut running);
        if !has_children {
            // Orphans only come from our own descendants, so with no children
            // left there is nothing to do until the next spawn.
            drop(
                REAPER
                    .spawned
                    .wait_while(running, |running| running.is_empty())
                    .unwrap(),
            );
        }
    }
}

/// Block until some child can be reaped, without reaping it. Returns false if
/// there are no children at all.
fn wait_for_exit() -> bool {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let ret = unsafe {
            libc::waitid(
                libc::P_ALL,
                0,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if ret == 0 {
            return true;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return false;
        }
    }
}

/// Reap everything that has exited: tracked children get their status
/// delivered, orphans are discarded.
fn reap_exited(running: &mut BTreeMap<libc::pid_t, Arc<ExitSlot>>) {
    loop {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid > 0 {
            if let Some(slot) = running.remove(&pid) {
                slot.complete(ExitStatus::from_raw(status).code().unwrap_or(NO_EXIT_CODE));
            }
            continue;
        }
        if pid == 0 {
            return;
        }
        match io::Error::last_os_error().raw_os_error() {
            Some(libc::EINTR) => continue,
            _ => {
                // No children exist, so anything still tracked is already gone.
                while let Some((_, slot)) = running.pop_first() {
                    slot.complete(NO_EXIT_CODE);
                }
                return;
            }
        }
    }
}

/// A spawned command leading its own process group.
#[derive(Clone)]
pub struct TrackedChild {
    pid: libc::pid_t,
    slot: Arc<ExitSlot>,
}

impl TrackedChild {
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Block until the command itself exits and return its exit code.
    pub fn wait(&self) -> i32 {
        let code = self.slot.code.lock().unwrap();
        let code = self
            .slot
            .exited
            .wait_while(code, |code| code.is_none())
            .unwrap();
        code.unwrap_or(NO_EXIT_CODE)
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let code = self.slot.code.lock().unwrap();
        let (code, _) = self
            .slot
            .exited
            .wait_timeout_while(code, timeout, |code| code.is_none())
            .unwrap();
        code.is_some()
    }

    /// Signal the whole process group. Does nothing once the command has been
    /// reaped, since its PID may have been reused by then.
    pub fn signal_group(&self, signal: i32) {
        let running = REAPER.running.lock().unwrap();
        let is_current = running
            .get(&self.pid)
            .is_some_and(|slot| Arc::ptr_eq(slot, &self.slot));
        if is_current {
            unsafe { libc::kill(-self.pid, signal) };
        }
    }

    /// Stop a command that may still be running.
    pub fn terminate(&self) {
        self.signal_group(libc::SIGTERM);
        if !self.wait_timeout(TERMINATE_GRACE) {
            self.signal_group(libc::SIGKILL);
        }
    }

    /// Kill whatever the command left behind. Call only after [`wait`].
    ///
    /// [`wait`]: TrackedChild::wait
    pub fn terminate_descendants(&self) {
        if self.signal_until_gone(libc::SIGTERM, TERMINATE_GRACE, false) {
            return;
        }
        if !self.signal_until_gone(libc::SIGKILL, KILL_TIMEOUT, true) {
            eprintln!("fendd: processes of command {} survived SIGKILL", self.pid);
        }
    }

    fn signal_until_gone(&self, signal: i32, timeout: Duration, repeat: bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut send = true;
        loop {
            let groups = remaining_groups(self.pid);
            if groups.is_empty() {
                return true;
            }
            if send {
                for group in groups {
                    unsafe { libc::kill(-group, signal) };
                }
                send = repeat;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }
}

/// Process groups still alive from the command led by `leader`: its own group,
/// plus job-control groups in its session if it was a PTY session leader.
fn remaining_groups(leader: libc::pid_t) -> BTreeSet<libc::pid_t> {
    let mut groups = session_groups(leader);
    if unsafe { libc::kill(-leader, 0) } == 0 {
        groups.insert(leader);
    }
    groups
}

fn session_groups(session: libc::pid_t) -> BTreeSet<libc::pid_t> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return BTreeSet::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .as_encoded_bytes()
                .iter()
                .all(u8::is_ascii_digit)
        })
        .filter_map(|entry| std::fs::read(entry.path().join("stat")).ok())
        .filter_map(|stat| parse_group_and_session(&String::from_utf8_lossy(&stat)))
        .filter_map(|(group, member_of)| (member_of == session).then_some(group))
        .collect()
}

/// Extract (pgrp, session) from /proc/<pid>/stat, ignoring zombies.
fn parse_group_and_session(stat: &str) -> Option<(libc::pid_t, libc::pid_t)> {
    // The command name may itself contain spaces and parentheses.
    let (_, fields) = stat.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    if matches!(fields.next()?, "Z" | "X") {
        return None;
    }
    let _parent = fields.next()?;
    let group = fields.next()?.parse().ok()?;
    let session = fields.next()?.parse().ok()?;
    Some((group, session))
}

#[cfg(test)]
pub fn start_for_tests() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        // Inherit orphans like PID 1 does.
        #[cfg(target_os = "linux")]
        unsafe {
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
        start().unwrap();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    fn shell(script: &str) -> Command {
        start_for_tests();
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).process_group(0);
        command
    }

    #[test]
    fn delivers_exit_codes_to_concurrent_children() {
        let workers: Vec<_> = (0..32)
            .map(|code| {
                std::thread::spawn(move || {
                    let (_, child) = spawn(shell(&format!("exit {code}"))).unwrap();
                    assert_eq!(child.wait(), code);
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
    }

    #[test]
    fn exec_failure_is_reported_and_not_tracked() {
        start_for_tests();
        for _ in 0..20 {
            let error = spawn(Command::new("/nonexistent/fendd-test")).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn orphaned_grandchildren_are_reaped() {
        let mut command = shell("setsid sleep 0.05 >/dev/null 2>&1 & echo $!");
        command.stdout(Stdio::piped());
        let (mut stdio, child) = spawn(command).unwrap();
        let mut output = String::new();
        let mut stdout = stdio.stdout.take().unwrap();
        stdout.read_to_string(&mut output).unwrap();
        assert_eq!(child.wait(), 0);

        let orphan = format!("/proc/{}", output.trim());
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::path::Path::new(&orphan).exists() {
            assert!(Instant::now() < deadline, "orphan was never reaped");
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    #[test]
    fn terminate_kills_group_that_ignores_sigterm() {
        let mut command = shell("trap '' TERM; echo ready; while :; do sleep 1; done");
        command.stdout(Stdio::piped());
        let (mut stdio, child) = spawn(command).unwrap();
        let mut ready = [0u8; 6];
        let mut stdout = stdio.stdout.take().unwrap();
        stdout.read_exact(&mut ready).unwrap();

        child.terminate();
        assert_eq!(child.wait(), NO_EXIT_CODE);
        child.terminate_descendants();
        assert!(remaining_groups(child.pid()).is_empty());
    }

    #[test]
    fn parses_stat_with_hostile_command_name() {
        assert_eq!(
            parse_group_and_session("12 (a) S 1 2 (b)) S 1 34 56 0 -1"),
            Some((34, 56))
        );
        assert_eq!(parse_group_and_session("12 (sh) Z 1 34 56 0 -1"), None);
        assert_eq!(parse_group_and_session("garbage"), None);
    }
}
