mod auth;
mod ca_cert;
mod connection;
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
