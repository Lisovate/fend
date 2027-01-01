mod auth;
mod ca_cert;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod cgroup;
mod connection;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod disks;
mod egress_proxy;
mod port_forward;
mod port_monitor;
mod process;
mod protocol;
mod reaper;
mod server;
mod subscribers;
mod vsock;

#[cfg(test)]
mod test_support;

#[cfg(target_os = "linux")]
mod init;
#[cfg(target_os = "linux")]
mod network_monitor;
#[cfg(target_os = "linux")]
mod staged;
#[cfg(target_os = "linux")]
mod storage;

#[cfg(not(target_os = "linux"))]
mod init {
    pub fn initialize() -> std::io::Result<()> {
        crate::auth::initialize()?;
        crate::egress_proxy::configure(Default::default())
    }
    pub fn halt() -> ! {
        std::process::exit(1)
    }
}
#[cfg(not(target_os = "linux"))]
mod network_monitor {
    pub fn start() {}
}
#[cfg(not(target_os = "linux"))]
mod staged {
    pub fn export(_host: &mut impl std::io::Write) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

fn main() {
    eprintln!("fendd: starting (pid {})", std::process::id());

    let Err(error) = run();
    eprintln!("fendd: fatal: {}", error);
    init::halt();
}

fn run() -> std::io::Result<std::convert::Infallible> {
    init::initialize()?;
    // Boot helpers use plain `Command` waits, so reaping starts after them.
    reaper::start()?;

    let listener = server::bind()?;
    eprintln!("fendd: listening on vsock port {}", protocol::VSOCK_PORT);

    egress_proxy::start()?;
    port_monitor::start();
    port_forward::start();
    network_monitor::start();

    eprintln!("fendd: ready");

    server::run(listener)
}
