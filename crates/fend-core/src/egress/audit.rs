//! The live policy, and the record of what was done with it.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::policy::{EgressPolicy, Host, PolicyDecision};

/// How many events [`EgressPolicyHandle::recent_events`] keeps.
pub const MAX_EVENTS: usize = 200;

/// Size at which an audit log stops growing. The guest decides how many
/// connections it opens, so an unbounded log would let it fill the host's disk.
pub const MAX_AUDIT_LOG_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    /// Refused by policy, by the address check or for lack of authentication.
    Deny,
    /// Malformed request, unreachable destination or exhausted limit.
    Error,
}

impl AuditDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Error => "error",
        }
    }
}

/// One finished connection. Allowed connections are recorded when they end, so
/// that the byte counts are final.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAuditEvent {
    /// When the connection was accepted, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// HTTP method, `RELAY` for an external proxy, or empty if none was read.
    pub method: String,
    /// Requested host, or empty if the connection failed before naming one.
    pub host: String,
    pub port: u16,
    pub decision: AuditDecision,
    pub reason: String,
    /// Bytes received from the destination.
    pub bytes_in: u64,
    /// Bytes sent to the destination.
    pub bytes_out: u64,
}

/// Totals since the handle was created. Byte counts include open connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStats {
    pub total_connections: u64,
    pub active_connections: u64,
    pub allowed: u64,
    pub denied: u64,
    pub errors: u64,
    /// Bytes received from destinations.
    pub bytes_in: u64,
    /// Bytes sent to destinations.
    pub bytes_out: u64,
    /// Events that could not be written to the audit log.
    pub audit_log_failures: u64,
    /// Events left out of the audit log because it is full.
    pub audit_log_dropped_lines: u64,
}

#[derive(Default)]
struct Counters {
    total_connections: AtomicU64,
    active_connections: AtomicU64,
    allowed: AtomicU64,
    denied: AtomicU64,
    errors: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    audit_log_failures: AtomicU64,
    audit_log_dropped_lines: AtomicU64,
}

fn add(counter: &AtomicU64, count: u64) {
    counter.fetch_add(count, Ordering::Relaxed);
}

/// Take a lock whose data stays consistent even if a holder panicked.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(super) struct Recorder {
    counters: Counters,
    events: Mutex<VecDeque<EgressAuditEvent>>,
    log: Option<Mutex<File>>,
}

impl Recorder {
    fn new(log: Option<File>) -> Self {
        Self {
            counters: Counters::default(),
            events: Mutex::new(VecDeque::with_capacity(MAX_EVENTS)),
            log: log.map(Mutex::new),
        }
    }

    fn record(&self, event: EgressAuditEvent) {
        if let Some(log) = &self.log {
            match append(&mut lock(log), &event) {
                Ok(true) => {}
                Ok(false) => add(&self.counters.audit_log_dropped_lines, 1),
                Err(_) => add(&self.counters.audit_log_failures, 1),
            }
        }
        let mut events = lock(&self.events);
        if events.len() == MAX_EVENTS {
            events.pop_front();
        }
        events.push_back(event);
    }
}

/// Append `event` unless that would make the log exceed
/// [`MAX_AUDIT_LOG_BYTES`]. Returns whether it was written. The size is read
/// from the file because other processes may append to the same log.
fn append(log: &mut File, event: &EgressAuditEvent) -> io::Result<bool> {
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    if log.metadata()?.len().saturating_add(line.len() as u64) > MAX_AUDIT_LOG_BYTES {
        return Ok(false);
    }
    log.write_all(&line)?;
    Ok(true)
}

/// Open an audit log for appending. It names the hosts a user talks to, so it
/// must be a regular file that only they can read.
fn open_log(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        // Neither follow a planted symlink nor block on a planted FIFO.
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid() cannot fail and touches no memory.
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a regular file you own", path.display()),
        ));
    }
    file.set_permissions(Permissions::from_mode(0o600))?;
    Ok(file)
}

/// A shared policy that can be replaced while connections are served, together
/// with their statistics. Clones refer to the same policy and statistics.
#[derive(Clone)]
pub struct EgressPolicyHandle {
    policy: Arc<RwLock<EgressPolicy>>,
    pub(super) recorder: Arc<Recorder>,
}

impl EgressPolicyHandle {
    pub fn new(policy: EgressPolicy) -> Self {
        Self::with_recorder(policy, Recorder::new(None))
    }

    /// Also append every event as a line of JSON to the file at `path`, which
    /// is created with mode `0600`. Once the file is as large as
    /// [`MAX_AUDIT_LOG_BYTES`] permits, further events are only counted.
    pub fn with_audit_log(policy: EgressPolicy, path: &Path) -> io::Result<Self> {
        let log = open_log(path)?;
        Ok(Self::with_recorder(policy, Recorder::new(Some(log))))
    }

    fn with_recorder(policy: EgressPolicy, recorder: Recorder) -> Self {
        Self {
            policy: Arc::new(RwLock::new(policy)),
            recorder: Arc::new(recorder),
        }
    }

    /// Replace the policy for all requests from now on. Connections that are
    /// already established are not interrupted.
    pub fn update_policy(&self, policy: EgressPolicy) {
        *self.policy.write().unwrap_or_else(PoisonError::into_inner) = policy;
    }

    pub fn policy(&self) -> EgressPolicy {
        self.read().clone()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, EgressPolicy> {
        self.policy.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The decision and whether private addresses are permitted, both from the
    /// same version of the policy.
    pub(super) fn evaluate(
        &self,
        host: &Host,
        port: u16,
        is_plain_http: bool,
    ) -> (PolicyDecision, bool) {
        let policy = self.read();
        let decision = policy.evaluate_host(host, port, is_plain_http);
        (decision, policy.allow_private_ips)
    }

    pub fn stats(&self) -> EgressStats {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let counters = &self.recorder.counters;
        EgressStats {
            total_connections: load(&counters.total_connections),
            active_connections: load(&counters.active_connections),
            allowed: load(&counters.allowed),
            denied: load(&counters.denied),
            errors: load(&counters.errors),
            bytes_in: load(&counters.bytes_in),
            bytes_out: load(&counters.bytes_out),
            audit_log_failures: load(&counters.audit_log_failures),
            audit_log_dropped_lines: load(&counters.audit_log_dropped_lines),
        }
    }

    /// The last [`MAX_EVENTS`] events, oldest first.
    pub fn recent_events(&self) -> Vec<EgressAuditEvent> {
        lock(&self.recorder.events).iter().cloned().collect()
    }
}

/// Accounts for one connection. Dropping it ends the connection.
pub(super) struct ConnectionRecord {
    recorder: Arc<Recorder>,
    timestamp_ms: u64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    pub(super) method: String,
    pub(super) host: String,
    pub(super) port: u16,
}

impl ConnectionRecord {
    pub(super) fn start(handle: &EgressPolicyHandle) -> Self {
        let recorder = handle.recorder.clone();
        add(&recorder.counters.total_connections, 1);
        add(&recorder.counters.active_connections, 1);
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            recorder,
            timestamp_ms: since_epoch.as_millis() as u64,
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            method: String::new(),
            host: String::new(),
            port: 0,
        }
    }

    pub(super) fn add_bytes_in(&self, count: u64) {
        add(&self.bytes_in, count);
        add(&self.recorder.counters.bytes_in, count);
    }

    pub(super) fn add_bytes_out(&self, count: u64) {
        add(&self.bytes_out, count);
        add(&self.recorder.counters.bytes_out, count);
    }

    /// Count the connection by its outcome. Call once, when that is known.
    pub(super) fn count(&self, decision: AuditDecision) {
        let counters = &self.recorder.counters;
        let counter = match decision {
            AuditDecision::Allow => &counters.allowed,
            AuditDecision::Deny => &counters.denied,
            AuditDecision::Error => &counters.errors,
        };
        add(counter, 1);
    }

    /// Emit the audit event. Call once, when the byte counts are final.
    pub(super) fn log(&self, decision: AuditDecision, reason: String) {
        self.recorder.record(EgressAuditEvent {
            timestamp_ms: self.timestamp_ms,
            method: self.method.clone(),
            host: self.host.clone(),
            port: self.port,
            decision,
            reason,
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
        });
    }

    /// Count and log a connection that got nowhere.
    pub(super) fn reject(&self, decision: AuditDecision, reason: String) {
        self.count(decision);
        self.log(decision, reason);
    }
}

impl Drop for ConnectionRecord {
    fn drop(&mut self) {
        self.recorder
            .counters
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("fend-core-{name}-{}", std::process::id()))
    }

    #[test]
    fn only_the_latest_events_are_kept() {
        let handle = EgressPolicyHandle::new(EgressPolicy::default());
        for index in 0..MAX_EVENTS + 5 {
            ConnectionRecord::start(&handle).reject(AuditDecision::Deny, index.to_string());
        }
        let events = handle.recent_events();
        assert_eq!(events.len(), MAX_EVENTS);
        assert_eq!(events[0].reason, "5");
        assert_eq!(events[MAX_EVENTS - 1].reason, (MAX_EVENTS + 4).to_string());

        let stats = handle.stats();
        assert_eq!(stats.denied, MAX_EVENTS as u64 + 5);
        assert_eq!(stats.active_connections, 0);
    }

    #[test]
    fn log_is_private_appended_to_and_one_line_per_event() {
        let path = temp_path("audit");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        for _ in 0..2 {
            let handle = EgressPolicyHandle::with_audit_log(EgressPolicy::default(), &path);
            ConnectionRecord::start(&handle.unwrap()).reject(AuditDecision::Error, "a\nb".into());
        }
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 2);
        for line in content.lines() {
            let event: EgressAuditEvent = serde_json::from_str(line).unwrap();
            assert_eq!(event.reason, "a\nb");
            assert!(line.contains(r#""decision":"error""#));
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn full_log_stops_growing_and_counts_dropped_lines() {
        let path = temp_path("audit-full");
        let _ = std::fs::remove_file(&path);
        let handle = EgressPolicyHandle::with_audit_log(EgressPolicy::default(), &path).unwrap();
        let reject =
            || ConnectionRecord::start(&handle).reject(AuditDecision::Deny, "denied".into());

        reject();
        let line_len = std::fs::metadata(&path).unwrap().len();
        // Leave room for exactly one more line.
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(MAX_AUDIT_LOG_BYTES - line_len).unwrap();
        for _ in 0..3 {
            reject();
        }

        assert_eq!(std::fs::metadata(&path).unwrap().len(), MAX_AUDIT_LOG_BYTES);
        let stats = handle.stats();
        assert_eq!(stats.audit_log_dropped_lines, 2);
        assert_eq!(stats.audit_log_failures, 0);
        assert_eq!(stats.denied, 4);
        assert_eq!(handle.recent_events().len(), 4);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn log_does_not_follow_symlinks() {
        let target = temp_path("audit-target");
        let link = temp_path("audit-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(EgressPolicyHandle::with_audit_log(EgressPolicy::default(), &link).is_err());
        assert!(!target.exists());
        std::fs::remove_file(&link).unwrap();
    }
}
