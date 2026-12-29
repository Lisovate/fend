//! What fend's host programs share: the security foundations and the VM runtime.
//!
//! Security:
//! - [`sha256`]: hashing and constant-time comparison without external tools.
//! - [`policy`]: egress rules and the layered org → user → project policy.
//! - [`egress`]: the host-side proxy that enforces the policy on guest traffic.
//! - [`auth`]: the per-boot secret that protects the guest agent.
//! - [`private_dir`]: owner-only directories.
//!
//! Running VMs:
//! - [`backend`]: starting and stopping a VM on Linux and macOS.
//! - [`transport`]: connections to a running guest.
//! - [`wire`]: the protocol spoken by the guest agent.
//! - [`session`]: running a command on the user's own terminal.
//!
//! Sharing VMs between programs:
//! - [`pool`]: the VMs that are up, and who uses them.
//! - [`daemon`]: `fend-daemon`, which owns a pool.
//! - [`ipc`]: the protocol spoken by the daemon.
//! - [`client`]: talking to the daemon.
//!
//! Setting up:
//! - [`doctor`]: what is missing on this host.
//! - [`bootstrap`]: building the guest's kernel and root filesystem.
//! - [`macos_bootstrap`]: installing the prebuilt guest runtime on macOS.
//! - [`runtime_manifest`]: which prebuilt runtime belongs to this binary.
//! - [`runtime`]: Node.js and Bun for the guest.
//! - [`tools`]: locating host programs.
//! - [`download`]: checksum-verified downloads.

pub mod auth;
pub mod backend;
pub mod bootstrap;
pub mod client;
pub mod daemon;
pub mod doctor;
pub mod download;
pub mod egress;
mod host_bridge;
pub mod ipc;
pub mod macos_bootstrap;
pub mod policy;
pub mod pool;
mod port_forward;
pub mod private_dir;
pub mod runtime;
pub mod runtime_manifest;
pub mod session;
pub mod sha256;
mod signals;
mod toml;
pub mod tools;
pub mod transport;
pub mod wire;
