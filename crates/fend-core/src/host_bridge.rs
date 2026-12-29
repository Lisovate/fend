//! Listeners on the host that a guest's tunnels end at.
//!
//! The guest agent starts every tunnel with the VM's auth token. The servers
//! here check it and take it off, so that whatever is behind them neither has
//! to know about it nor gets to see it.

use std::io;
use std::path::PathBuf;

use crate::egress::{AuthToken, EgressService, EgressUnixListener, EgressUnixServer};
#[cfg(target_os = "linux")]
use crate::egress::{EgressVsockListener, EgressVsockServer};

/// How connections from a guest reach the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeKind {
    /// Directly, on a vsock port that the kernel picks.
    #[cfg(target_os = "linux")]
    Vsock,
    /// On a Unix socket in the run directory, to which the program running the
    /// VM relays a vsock port.
    Unix,
}

impl BridgeKind {
    /// What this host's backend uses.
    pub fn native() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Vsock
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::Unix
        }
    }
}

/// A bridge of a VM that is yet to be started. It already listens, so that the
/// VM can connect from the start, but only [`serve`](Self::serve) answers.
/// Dropping it stops listening and removes its socket.
pub(crate) enum PendingBridge {
    #[cfg(target_os = "linux")]
    Vsock(EgressVsockListener),
    Unix {
        port: u32,
        listener: EgressUnixListener,
    },
}

impl PendingBridge {
    /// `port` and `socket_path` are only used for [`BridgeKind::Unix`]. There,
    /// ports belong to the VM; on vsock all VMs of the host share them.
    pub(crate) fn bind(
        kind: BridgeKind,
        guest_cid: u32,
        port: u32,
        socket_path: PathBuf,
    ) -> io::Result<Self> {
        match kind {
            #[cfg(target_os = "linux")]
            BridgeKind::Vsock => EgressVsockListener::bind(guest_cid).map(Self::Vsock),
            BridgeKind::Unix => {
                let _ = guest_cid;
                let listener = EgressUnixListener::bind(socket_path)?;
                Ok(Self::Unix { port, listener })
            }
        }
    }

    /// The host vsock port that the guest has to connect to.
    pub(crate) fn port(&self) -> u32 {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(listener) => listener.port(),
            Self::Unix { port, .. } => *port,
        }
    }

    pub(crate) fn socket_path(&self) -> Option<PathBuf> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(_) => None,
            Self::Unix { listener, .. } => Some(listener.path().to_path_buf()),
        }
    }

    /// Serve connections that start with `token`, including those that were made
    /// since [`bind`](Self::bind).
    pub(crate) fn serve(self, token: AuthToken, service: EgressService) -> io::Result<HostBridge> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Vsock(listener) => listener.serve(token, service).map(HostBridge::Vsock),
            Self::Unix { listener, .. } => listener
                .serve(service.with_auth_token(token))
                .map(HostBridge::Unix),
        }
    }
}

/// A running server. Stops when dropped.
pub(crate) enum HostBridge {
    #[cfg(target_os = "linux")]
    Vsock(#[expect(dead_code, reason = "kept for its Drop")] EgressVsockServer),
    Unix(#[expect(dead_code, reason = "kept for its Drop")] EgressUnixServer),
}
