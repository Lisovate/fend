//! What a server does with the connections it accepts.

use std::fmt;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::audit::{AuditDecision, ConnectionRecord, EgressPolicyHandle};
use super::proxy::{serve_proxy, ProxyOptions};
use super::relay::{relay, Socket};
use super::tracker::Slot;
use crate::sha256::ct_eq;

pub const AUTH_TOKEN_LEN: usize = 64;

/// Time for a client to authenticate and send its request head.
pub(super) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A secret that a client sends, as is, before anything else.
#[derive(Clone)]
pub struct AuthToken([u8; AUTH_TOKEN_LEN]);

impl AuthToken {
    pub fn new(token: [u8; AUTH_TOKEN_LEN]) -> Self {
        Self(token)
    }

    /// Read the token from `client` and compare it.
    pub(super) fn verify(&self, client: &Socket, deadline: Instant) -> io::Result<()> {
        let mut received = [0u8; AUTH_TOKEN_LEN];
        let mut len = 0;
        while len < received.len() {
            match read_before(client, &mut received[len..], deadline)? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                count => len += count,
            }
        }
        if ct_eq(&received, &self.0) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong token",
            ))
        }
    }
}

impl fmt::Debug for AuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthToken(..)")
    }
}

impl TryFrom<&[u8]> for AuthToken {
    type Error = std::array::TryFromSliceError;

    fn try_from(token: &[u8]) -> Result<Self, Self::Error> {
        token.try_into().map(Self)
    }
}

/// Read once, failing at `deadline` no matter how slowly bytes trickle in.
pub(super) fn read_before(
    mut socket: &Socket,
    buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        socket.set_read_timeout(Some(remaining))?;
        match socket.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Passes connections on, unseen, to a proxy the user runs on a Unix socket.
///
/// That proxy is then in charge: the policy of the handle is not applied, only
/// its statistics and audit log are used.
#[derive(Clone)]
pub struct ExternalProxyRelay {
    target_sock: PathBuf,
    handle: EgressPolicyHandle,
    auth_token: Option<AuthToken>,
}

impl ExternalProxyRelay {
    pub fn new(target_sock: impl Into<PathBuf>, handle: EgressPolicyHandle) -> Self {
        Self {
            target_sock: target_sock.into(),
            handle,
            auth_token: None,
        }
    }

    /// Require `token` from clients. It is not passed on to the proxy.
    pub fn with_auth_token(mut self, token: AuthToken) -> Self {
        self.auth_token = Some(token);
        self
    }

    pub fn target_sock(&self) -> &Path {
        &self.target_sock
    }

    /// Serve one connected socket until it closes.
    pub fn handle_connection(&self, client: impl Into<OwnedFd>) {
        self.serve(client.into().into(), &Slot::standalone());
    }

    fn serve(&self, client: Socket, slot: &Slot) {
        let mut record = ConnectionRecord::start(&self.handle);
        record.method = "RELAY".to_string();
        record.host = self.target_sock.display().to_string();
        let Ok(client) = slot.watch(client) else {
            return;
        };
        if let Some(token) = &self.auth_token {
            if let Err(error) = token.verify(&client, Instant::now() + HANDSHAKE_TIMEOUT) {
                let reason = format!("authentication failed: {error}");
                return record.reject(AuditDecision::Deny, reason);
            }
        }
        let upstream = match Socket::connect(&self.target_sock).and_then(|s| slot.watch(s)) {
            Ok(upstream) => upstream,
            Err(error) => {
                let reason = format!("cannot reach the external proxy: {error}");
                return record.reject(AuditDecision::Error, reason);
            }
        };
        record.count(AuditDecision::Allow);
        let reason = match relay(&client, &upstream, &record) {
            Ok(()) => "passed to the external proxy".to_string(),
            Err(error) => format!("passed to the external proxy, but relaying failed: {error}"),
        };
        record.log(AuditDecision::Allow, reason);
    }
}

/// How a server handles its connections.
#[derive(Clone)]
pub enum EgressService {
    /// The built-in proxy, enforcing the policy of `handle`.
    Proxy {
        handle: EgressPolicyHandle,
        options: ProxyOptions,
    },
    External(ExternalProxyRelay),
}

impl EgressService {
    pub fn proxy(handle: EgressPolicyHandle) -> Self {
        Self::Proxy {
            handle,
            options: ProxyOptions::default(),
        }
    }

    /// Require `token` from clients, replacing any token set before.
    pub fn with_auth_token(mut self, token: AuthToken) -> Self {
        let auth_token = match &mut self {
            Self::Proxy { options, .. } => &mut options.auth_token,
            Self::External(relay) => &mut relay.auth_token,
        };
        *auth_token = Some(token);
        self
    }

    fn handle(&self) -> &EgressPolicyHandle {
        match self {
            Self::Proxy { handle, .. } => handle,
            Self::External(relay) => &relay.handle,
        }
    }

    pub(super) fn serve(&self, client: Socket, slot: &Slot) {
        match self {
            Self::Proxy { handle, options } => serve_proxy(client, handle, options, slot),
            Self::External(relay) => relay.serve(client, slot),
        }
    }

    /// Record a connection that was refused before anything was read from it.
    pub(super) fn refuse(&self, decision: AuditDecision, reason: String) {
        ConnectionRecord::start(self.handle()).reject(decision, reason);
    }
}
