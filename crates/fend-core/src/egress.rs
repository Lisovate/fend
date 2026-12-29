//! The host-side proxy that enforces an [`EgressPolicy`](crate::policy::EgressPolicy)
//! on guest traffic.
//!
//! A guest reaches the network only through a listener on the host:
//! [`EgressVsockServer`] on Linux or [`EgressUnixServer`]. Either one serves
//! connections with an [`EgressService`]: the built-in HTTP proxy, or an
//! [`ExternalProxyRelay`] to a proxy the user runs.
//!
//! The built-in proxy decides on host names and ports, and on the addresses the
//! names resolve to. It does not look inside `CONNECT` tunnels, so it cannot
//! tell which virtual host a TLS client asks an allowed server for.

mod audit;
mod dial;
mod http;
pub mod ip;
mod proxy;
mod relay;
mod server;
mod service;
mod tracker;
#[cfg(target_os = "linux")]
mod vsock;

pub use audit::{
    AuditDecision, EgressAuditEvent, EgressPolicyHandle, EgressStats, MAX_AUDIT_LOG_BYTES,
    MAX_EVENTS,
};
pub use http::MAX_HEAD_LEN;
pub use proxy::{handle_proxy_connection, ProxyOptions};
pub use server::{EgressUnixListener, EgressUnixServer};
pub use service::{AuthToken, EgressService, ExternalProxyRelay, AUTH_TOKEN_LEN};
pub use tracker::MAX_CONNECTIONS;
#[cfg(target_os = "linux")]
pub use vsock::{EgressVsockListener, EgressVsockServer};
