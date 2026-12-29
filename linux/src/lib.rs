//! Linux host backend for fend.
//!
//! Builds QEMU launch plans, checks Linux/KVM prerequisites, supervises helper
//! processes, keeps warm VMs in a host daemon, and runs guest commands over
//! authenticated vsock connections.

pub mod app;
pub mod auth;
pub mod bootstrap;
pub mod cli;
pub mod client;
pub mod daemon;
pub mod doctor;
pub mod download;
pub mod ipc;
pub mod pool;
pub mod private_dir;
pub mod project_config;
pub mod qemu;
pub mod runtime;
pub mod session;
pub mod smoke;
pub mod supervisor;
pub mod tools;
pub mod wire;
